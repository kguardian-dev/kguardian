use diesel::pg::PgConnection;
use diesel::r2d2::{ConnectionManager, CustomizeConnection};
use diesel::{sql_query, QueryResult, RunQueryDsl};
use dotenvy::dotenv;
use std::env;

/// Apply Postgres `statement_timeout` to a single connection's session.
/// `ms = 0` disables it (Postgres treats 0 as "no limit"). The value is
/// our own integer, never user input, so the inline format is injection-safe.
pub fn set_statement_timeout(conn: &mut PgConnection, ms: u64) -> QueryResult<()> {
    sql_query(format!("SET statement_timeout = {ms}")).execute(conn)?;
    Ok(())
}

/// r2d2 customizer that caps every pooled connection's per-statement runtime.
/// The broker runs as a single replica, so one slow or accidentally-unbounded
/// query would otherwise tie up a worker/connection indefinitely and can
/// cascade into liveness-probe failures. This is the universal backstop under
/// the whole "no unbounded read" effort: even a future unbounded query is
/// killed by Postgres at the deadline instead of wedging the broker.
///
/// NOT applied to the startup migration connection — long `CREATE INDEX`
/// builds on multi-million-row tables must not be killed (main.rs disables the
/// timeout around `run_migrations` and restores it after).
#[derive(Debug, Clone, Copy)]
pub struct StatementTimeoutCustomizer {
    timeout_ms: u64,
}

impl StatementTimeoutCustomizer {
    pub fn new(timeout_ms: u64) -> Self {
        Self { timeout_ms }
    }
}

impl CustomizeConnection<PgConnection, diesel::r2d2::Error> for StatementTimeoutCustomizer {
    fn on_acquire(&self, conn: &mut PgConnection) -> Result<(), diesel::r2d2::Error> {
        set_statement_timeout(conn, self.timeout_ms).map_err(diesel::r2d2::Error::QueryError)
    }
}

/// The Postgres URL the broker connects with.
///
/// `DATABASE_URL`, trimmed (operator-pasted URLs often carry a trailing
/// newline, which postgres would reject far later with a confusing parse
/// error). When `DB_PASSWORD_FILE` names a file, its contents become the
/// URL's password, replacing any password the URL carries: the Helm chart
/// mounts the DB Secret there instead of putting the password in the pod's
/// environment. The password is percent-encoded into the URL, so any
/// character works, including the `@`, `/` and `:` that break a password
/// pasted into the URL as text.
///
/// `Ok(None)` when `DATABASE_URL` is unset or blank. Errors never include
/// the URL, which may hold a password.
pub fn database_url() -> Result<Option<String>, String> {
    let Some(url) = env::var("DATABASE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let Some(path) = env::var("DB_PASSWORD_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return Ok(Some(url));
    };
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("DB_PASSWORD_FILE {path} could not be read: {e}"))?;
    // A Secret written with `echo` or an editor ends in a newline that is
    // not part of the password. Only the line ending is dropped: leading or
    // inner spaces may be part of it.
    let password = raw
        .strip_suffix('\n')
        .map(|p| p.strip_suffix('\r').unwrap_or(p))
        .unwrap_or(&raw);
    if password.is_empty() {
        return Err(format!("DB_PASSWORD_FILE {path} is empty"));
    }
    with_password(&url, password).map(Some)
}

fn with_password(url: &str, password: &str) -> Result<String, String> {
    let mut parsed =
        url::Url::parse(url).map_err(|e| format!("DATABASE_URL is not a valid URL: {e}"))?;
    parsed
        .set_password(Some(password))
        .map_err(|()| "DATABASE_URL has no host, so it cannot carry a password".to_string())?;
    Ok(parsed.into())
}

pub fn establish_connection() -> ConnectionManager<PgConnection> {
    dotenv().ok();

    // Unset or blank still triggers the "DATABASE_URL must be set" panic
    // (a deliberate startup assertion — see panics_when_database_url_unset).
    let database_url = match database_url() {
        Ok(Some(url)) => url,
        Ok(None) => panic!("DATABASE_URL must be set"),
        Err(e) => panic!("{e}"),
    };
    ConnectionManager::<PgConnection>::new(database_url)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Panic-safe env-isolation guard. Restores the previous value of
    /// `key` on drop — including during a panic unwind. This is the
    /// crucial difference from the function-based with_env helpers in
    /// audit.rs / retention.rs / main.rs: those don't run the restore
    /// if their closure panics, so #[should_panic] tests would leak
    /// the test-set env var to other parallel tests.
    ///
    /// The previous pattern here used std::panic::catch_unwind to
    /// catch the panic, restore env, then resume_unwind — works, but
    /// adds boilerplate to every test body. Drop is cleaner.
    struct EnvGuard {
        key: String,
        prev: Option<String>,
    }

    impl EnvGuard {
        /// NOTE: callers must hold `crate::test_support::env_lock()` for
        /// the guard's lifetime — EnvGuard restores values but does not
        /// provide cross-test exclusion.
        fn set(key: &str, value: Option<&str>) -> Self {
            let prev = env::var(key).ok();
            match value {
                Some(v) => env::set_var(key, v),
                None => env::remove_var(key),
            }
            Self {
                key: key.to_string(),
                prev,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match self.prev.take() {
                Some(v) => env::set_var(&self.key, v),
                None => env::remove_var(&self.key),
            }
        }
    }

    // The startup contract is: DATABASE_URL must be set, or we panic
    // with a clear message. A regression that silently defaulted the
    // URL would let the broker boot pointing at the wrong DB.

    #[test]
    #[should_panic(expected = "DATABASE_URL must be set")]
    fn panics_when_database_url_unset() {
        let _lock = crate::test_support::env_lock();
        let _g = EnvGuard::set("DATABASE_URL", None);
        // _g drops on the panic-unwind path, restoring env. #[should_panic]
        // still sees the panic.
        establish_connection();
    }

    #[test]
    fn returns_connection_manager_when_url_set() {
        // The diesel ConnectionManager doesn't actually connect on
        // construction — that happens in r2d2 Pool::build. So a fake
        // URL is sufficient to prove the function returned without
        // panicking.
        let _lock = crate::test_support::env_lock();
        let _g = EnvGuard::set("DATABASE_URL", Some("postgres://x:y@example.invalid/db"));
        let _mgr = establish_connection();
    }

    #[test]
    #[should_panic(expected = "DATABASE_URL must be set")]
    fn whitespace_only_url_is_treated_as_unset() {
        // Iteration 108 trim contract: a pasted "  \n" must NOT
        // be passed through to diesel as if it were a valid URL.
        // It hits the empty-after-trim filter and triggers the
        // same "not set" panic — clearer signal at startup than
        // a downstream postgres parse error.
        let _lock = crate::test_support::env_lock();
        let _g = EnvGuard::set("DATABASE_URL", Some("  \n"));
        establish_connection();
    }

    #[test]
    fn trailing_whitespace_is_stripped() {
        // A pasted URL with trailing newline (typical) round-trips
        // clean. Construction succeeds and the connection-manager
        // gets the trimmed URL.
        let _lock = crate::test_support::env_lock();
        let _g = EnvGuard::set(
            "DATABASE_URL",
            Some("  postgres://x:y@example.invalid/db\n"),
        );
        let _mgr = establish_connection();
    }

    /// A password file in the temp dir, removed on drop.
    struct PasswordFile(std::path::PathBuf);

    impl PasswordFile {
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for PasswordFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn password_file(contents: &str) -> PasswordFile {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "kguardian-broker-dbpw-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).unwrap();
        PasswordFile(path)
    }

    #[test]
    fn without_a_password_file_the_url_is_used_as_given() {
        let _lock = crate::test_support::env_lock();
        let _u = EnvGuard::set("DATABASE_URL", Some(" postgres://u:p@db:5432/k\n"));
        let _f = EnvGuard::set("DB_PASSWORD_FILE", None);
        assert_eq!(
            database_url().unwrap().as_deref(),
            Some("postgres://u:p@db:5432/k")
        );
    }

    #[test]
    fn the_password_file_supplies_the_password() {
        let _lock = crate::test_support::env_lock();
        let f = password_file("s3cret\n");
        let _u = EnvGuard::set("DATABASE_URL", Some("postgres://kguardian@db:5432/k"));
        let _f = EnvGuard::set("DB_PASSWORD_FILE", Some(f.path().to_str().unwrap()));
        assert_eq!(
            database_url().unwrap().as_deref(),
            Some("postgres://kguardian:s3cret@db:5432/k")
        );
    }

    #[test]
    fn the_password_file_replaces_a_password_in_the_url() {
        let _lock = crate::test_support::env_lock();
        let f = password_file("from-file");
        let _u = EnvGuard::set(
            "DATABASE_URL",
            Some("postgres://u:from-url@db:5432/k?sslmode=require"),
        );
        let _f = EnvGuard::set("DB_PASSWORD_FILE", Some(f.path().to_str().unwrap()));
        assert_eq!(
            database_url().unwrap().as_deref(),
            Some("postgres://u:from-file@db:5432/k?sslmode=require")
        );
    }

    #[test]
    fn url_special_characters_in_the_password_are_percent_encoded() {
        // Pasted into the URL as text, "@" ends the userinfo, "/" starts
        // the path and ":" a port: the URL would point somewhere else.
        let _lock = crate::test_support::env_lock();
        let f = password_file("p@ss/w:rd#1 x\r\n");
        let _u = EnvGuard::set("DATABASE_URL", Some("postgres://u@db:5432/k"));
        let _f = EnvGuard::set("DB_PASSWORD_FILE", Some(f.path().to_str().unwrap()));
        let got = database_url().unwrap().unwrap();
        let parsed = url::Url::parse(&got).unwrap();
        assert_eq!(parsed.host_str(), Some("db"));
        assert_eq!(parsed.port(), Some(5432));
        assert_eq!(parsed.path(), "/k");
        let decoded = percent_encoding::percent_decode_str(parsed.password().unwrap())
            .decode_utf8()
            .unwrap();
        assert_eq!(decoded, "p@ss/w:rd#1 x");
    }

    #[test]
    fn an_unreadable_or_empty_password_file_is_an_error_that_hides_the_url() {
        let _lock = crate::test_support::env_lock();
        let _u = EnvGuard::set("DATABASE_URL", Some("postgres://u:hunter2@db/k"));
        let _f = EnvGuard::set("DB_PASSWORD_FILE", Some("/nonexistent/kguardian/password"));
        let e = database_url().unwrap_err();
        assert!(e.contains("/nonexistent/kguardian/password"), "{e}");
        assert!(!e.contains("hunter2"), "{e}");

        let empty = password_file("\n");
        let _f = EnvGuard::set("DB_PASSWORD_FILE", Some(empty.path().to_str().unwrap()));
        assert!(database_url().unwrap_err().ends_with("is empty"));
    }

    #[test]
    fn an_unset_url_is_none_even_with_a_password_file() {
        let _lock = crate::test_support::env_lock();
        let f = password_file("x");
        let _u = EnvGuard::set("DATABASE_URL", None);
        let _f = EnvGuard::set("DB_PASSWORD_FILE", Some(f.path().to_str().unwrap()));
        assert_eq!(database_url().unwrap(), None);
    }
}
