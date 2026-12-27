# Changelog

## [1.21.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.20.1...broker/v1.21.0) (2026-12-27)


### Features

* **chart:** harden defaults (non-root UID 65532, explicit namespaces, init container resources) ([#2163](https://github.com/kguardian-dev/kguardian/issues/2163)) ([62912a7](https://github.com/kguardian-dev/kguardian/commit/62912a7c0f0d0cf97d848b17860de527ecb72530))
* evaluate the extended Pod Security Standards checks ([#2180](https://github.com/kguardian-dev/kguardian/issues/2180)) ([ff56e26](https://github.com/kguardian-dev/kguardian/commit/ff56e2620d3a96842a9c722efdfe5f47714f0618)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)


### Bug Fixes

* **broker:** build the real binary in the image and get the test job passing again ([#2074](https://github.com/kguardian-dev/kguardian/issues/2074)) ([f991f61](https://github.com/kguardian-dev/kguardian/commit/f991f61e1bd510c781bb119e2812289d9cec4017))
* **broker:** forward the peer pod identity to the audit evaluator ([#2084](https://github.com/kguardian-dev/kguardian/issues/2084)) ([f104e15](https://github.com/kguardian-dev/kguardian/commit/f104e154486e18c30885c9f08f1a042b690406e5)), refs [#2072](https://github.com/kguardian-dev/kguardian/issues/2072)
* **broker:** neutralise control chars at ingest and cover the extended PSS checks in drift ([#2183](https://github.com/kguardian-dev/kguardian/issues/2183)) ([eb5f1ce](https://github.com/kguardian-dev/kguardian/commit/eb5f1ce6c829ebf4c54f2ae77aecc05fcf3a47ed)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* **broker:** size the snapshot read budget honestly and stop drift false-positives across a schema change ([#2185](https://github.com/kguardian-dev/kguardian/issues/2185)) ([c8fa438](https://github.com/kguardian-dev/kguardian/commit/c8fa438bf1458d6db6d4b40dac95ba86ff59ca2a)), refs [#1533](https://github.com/kguardian-dev/kguardian/issues/1533)
* **deps:** resolve all open Dependabot alerts ([#2161](https://github.com/kguardian-dev/kguardian/issues/2161)) ([3afd735](https://github.com/kguardian-dev/kguardian/commit/3afd735b4a8daeae8efb007200b77db86fa307dd))

## [1.20.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.20.0...broker/v1.20.1) (2026-09-30)


### Bug Fixes

* **broker:** update Rust dependencies with known advisories and replace dotenv ([#1893](https://github.com/kguardian-dev/kguardian/issues/1893)) ([1eaf7bb](https://github.com/kguardian-dev/kguardian/commit/1eaf7bb7a559e617702a1a51be6917723b456f26))
* **controller:** trim runtime images of packages that only carry CVEs ([#1892](https://github.com/kguardian-dev/kguardian/issues/1892)) ([c637532](https://github.com/kguardian-dev/kguardian/commit/c6375324637b2dfa5ac3734153c0779774292c2d))

## [1.20.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.7...broker/v1.20.0) (2026-09-30)


### Features

* **broker:** claim, store and report node catalog SBOMs ([#1848](https://github.com/kguardian-dev/kguardian/issues/1848)) ([db8ce10](https://github.com/kguardian-dev/kguardian/commit/db8ce105612b8bc6c6268e0674873888801b8671))
* **broker:** judge node SBOM in-use verdicts behind a platform and completeness guard ([#1863](https://github.com/kguardian-dev/kguardian/issues/1863)) ([87fe158](https://github.com/kguardian-dev/kguardian/commit/87fe15845b52e39279cde801cdb371584732d723))

## [1.19.7](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.6...broker/v1.19.7) (2026-09-29)


### Bug Fixes

* **broker:** allow a Service's targetPort in generated egress rules ([82b8135](https://github.com/kguardian-dev/kguardian/commit/82b8135d3e9f92670e4ed80a0fd018cd79bc73df))
* **broker:** allow a Service's targetPort, not its port, on generated egress rules ([61bbc02](https://github.com/kguardian-dev/kguardian/commit/61bbc02668747ed306acd4c19da0ee533c4bcb11))
* **broker:** build the migrations' skipped indexes first and bound the ANALYZE lock wait ([0c0ccb5](https://github.com/kguardian-dev/kguardian/commit/0c0ccb5a0585d955fc21714539b494d0c28c2641))
* **broker:** keep compute findings fast without statistics and build large indexes concurrently ([8126255](https://github.com/kguardian-dev/kguardian/commit/812625517ec97dda2ff8e86079ff06ea0c5ce2e4))
* **broker:** keep compute findings fast without statistics and stop the CVE summary churn ([b89e4be](https://github.com/kguardian-dev/kguardian/commit/b89e4bec3a18bcdfc2030267143f6aaee7040c02))
* **broker:** keep pod_compute_latest rows inline by bounding the stored blame list ([0b399b2](https://github.com/kguardian-dev/kguardian/commit/0b399b26509371ed989d7c946a12c4b29bb8e0b4))
* **broker:** never let the maintenance VACUUM touch a table with a background index build ([0f1fb5b](https://github.com/kguardian-dev/kguardian/commit/0f1fb5b37b1bfc07d2859116197e5a6c6b5ceb34))
* **broker:** pace the maintenance vacuum with the leader cadence ([4c041c7](https://github.com/kguardian-dev/kguardian/commit/4c041c792000ee043422d363fec3ade8327c9c78))
* **broker:** rebuild the CVE summary and facts by writing only what changed ([597fd73](https://github.com/kguardian-dev/kguardian/commit/597fd732405a1da7f1f60f0ff8cb5de474e9d45e))
* **broker:** resolve named targetPorts for host-network backends and quote YAML 1.1 words ([3effda6](https://github.com/kguardian-dev/kguardian/commit/3effda63982a0f5e3b18977de5795d72713596ef))
* **broker:** say what the bounded blame shares are a share of ([6a2221b](https://github.com/kguardian-dev/kguardian/commit/6a2221b4229b1ba1bf7af2e64b552844d4e93a74))
* **broker:** stop pod_compute_latest's TOAST churn and vacuum small tables when autovacuum lags ([703d64e](https://github.com/kguardian-dev/kguardian/commit/703d64e71db37caf86eb9fabd3e9558bba8e233f))
* **broker:** test that the CVE summary rebuild names every table column ([2a34192](https://github.com/kguardian-dev/kguardian/commit/2a3419207b135fc660227dce55fed58208bf7bcc))
* **broker:** vacuum the small high-churn tables when autovacuum falls behind ([2d6146a](https://github.com/kguardian-dev/kguardian/commit/2d6146aa478015a636dfed122b057b1af2c17b01))

## [1.19.6](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.5...broker/v1.19.6) (2026-09-29)


### Bug Fixes

* **broker:** date the leader_task_runs migration after the CVE summary migrations ([82ad13c](https://github.com/kguardian-dev/kguardian/commit/82ad13cf5f8fd08cc01d73d7077de0db66eea0d8))
* **broker:** drop the old CVE summary index in its own migration ([c0b90c5](https://github.com/kguardian-dev/kguardian/commit/c0b90c5597a394f363e2555124eeb49c24f3677e))
* **broker:** elect one replica to run the cluster-wide background jobs ([62c632b](https://github.com/kguardian-dev/kguardian/commit/62c632ba77e9ec800c955a66d2cfac6947676242))
* **broker:** filter image findings by CVE and rank the CVE list by tier from an index ([6b53778](https://github.com/kguardian-dev/kguardian/commit/6b537788db624bb84a318069ec32b48a4dec33f1))
* **broker:** filter image findings by vuln_id and rank the CVE list by tier ([7edf033](https://github.com/kguardian-dev/kguardian/commit/7edf033f97682868017f45967200d38f1fd4cdab))
* **broker:** never assume leadership the Lease API cannot confirm ([15327ba](https://github.com/kguardian-dev/kguardian/commit/15327ba42959a9863aae12f53d935d5ba24de1db))
* **broker:** never send Lease requests through an HTTP proxy ([10da0be](https://github.com/kguardian-dev/kguardian/commit/10da0be1d27b1ecc7d986c589029be630a89ade8))
* **broker:** open DB connections on demand and survive a full database at startup ([17d0fbc](https://github.com/kguardian-dev/kguardian/commit/17d0fbc58154a0a8b007b2a2c0b3f5b6a87b176b))
* **broker:** read a tier-filtered CVE list off the index ranges ([0e6cf36](https://github.com/kguardian-dev/kguardian/commit/0e6cf36a05dc73bf1e82208f7e282e9a88f542e5))
* **broker:** rebuild CVE facts outside the supply-chain lock so ingest never waits on it ([00e8cf7](https://github.com/kguardian-dev/kguardian/commit/00e8cf77485ace3144df90fe69a301c9b3a78537))
* **broker:** release the leader lease before draining HTTP on shutdown ([98fb446](https://github.com/kguardian-dev/kguardian/commit/98fb44671557d6df08aa0e148fa846a847012820))
* **broker:** run a new leader's overdue background passes promptly ([31ae023](https://github.com/kguardian-dev/kguardian/commit/31ae0230bd47d76ab6c7fdd69993afc4191369fe))
* **broker:** run cluster-singleton background jobs on one elected replica ([85552ed](https://github.com/kguardian-dev/kguardian/commit/85552ed262200961f3db19538e5c8d0616530cb6))
* **broker:** serialise profile snapshots and supply-chain rebuilds across a leader hand-off ([66ac93a](https://github.com/kguardian-dev/kguardian/commit/66ac93a3ffae859b1f276202ed5361c09612e2ad))
* **broker:** serve the tier-ordered CVE list from an index ([0182084](https://github.com/kguardian-dev/kguardian/commit/01820842412980072b93ffd0459f594eaf6fc752))

## [1.19.5](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.4...broker/v1.19.5) (2026-09-29)


### Bug Fixes

* **broker:** fold downsample histograms in one grouped pass ([d8cd3cb](https://github.com/kguardian-dev/kguardian/commit/d8cd3cb6c4f2dc135e3dea7d457ec70714192d4b))
* **broker:** keep pod_compute_latest small and stop the compute timeouts ([eafef65](https://github.com/kguardian-dev/kguardian/commit/eafef652ee2ead73316ae8faa7e986fbfb41f899))
* **broker:** keep pod_compute_latest small by making its upserts hot ([2c93d1a](https://github.com/kguardian-dev/kguardian/commit/2c93d1a65eb7ac4eccacfd2ea8d3c393e420f285))

## [1.19.4](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.3...broker/v1.19.4) (2026-09-28)


### Bug Fixes

* **broker:** 503 on statement timeouts; cheaper policy and list reads ([#1781](https://github.com/kguardian-dev/kguardian/issues/1781)) ([dd65287](https://github.com/kguardian-dev/kguardian/commit/dd65287f547ee76e227ea8491221aba7de1321b7))
* **broker:** add GET /node/status and name the nodes the stale sweep marks dead ([53119a2](https://github.com/kguardian-dev/kguardian/commit/53119a2d48d3f3f7f95641873b1f2c0d1b99436a))
* **broker:** emit the Cilium deny-all with one empty rule per direction ([bb24a48](https://github.com/kguardian-dev/kguardian/commit/bb24a4862ae57599a795a701298dff6171294975))
* **broker:** node-only ingress is not exposed; gone workloads leave the list; partial profiles instead of 500s; SBOMs follow their reports ([#1780](https://github.com/kguardian-dev/kguardian/issues/1780)) ([7f8a10f](https://github.com/kguardian-dev/kguardian/commit/7f8a10fc7c8fe05b008b890afbb597c90fe0c752))
* **controller:** budget the pod loops and surface nodes that stop reporting pods ([43cbb55](https://github.com/kguardian-dev/kguardian/commit/43cbb55eda9c9a111464819924bf7d90c4284285))
* emit Cilium deny-all policies with the rule sections the CRD requires ([4a56e7f](https://github.com/kguardian-dev/kguardian/commit/4a56e7fe8be6889fc593a26865428e109f6a9831))

## [1.19.3](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.2...broker/v1.19.3) (2026-09-28)


### Bug Fixes

* **broker:** serve the namespace picker from one DISTINCT and let callers skip dead pods ([a27fcc9](https://github.com/kguardian-dev/kguardian/commit/a27fcc9fad3fc9bb6e812cc2eade1e07cceb20f0))
* serve the namespace picker without the whole pod listing and prune dead pods on their own window ([f5f5077](https://github.com/kguardian-dev/kguardian/commit/f5f507725b6ef7d9d5236ba93de7dc1736cdb780))

## [1.19.2](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.1...broker/v1.19.2) (2026-09-27)


### Bug Fixes

* name the aarch64 seccomp architecture SCMP_ARCH_AARCH64 so arm64 pods can start ([#1742](https://github.com/kguardian-dev/kguardian/issues/1742)) ([acb1cbd](https://github.com/kguardian-dev/kguardian/commit/acb1cbda8068ede73f37a30acf13787fa2485e01))
* stop seccomp distribution scaling database load with nodes times CRs ([#1744](https://github.com/kguardian-dev/kguardian/issues/1744)) ([ea9b6e8](https://github.com/kguardian-dev/kguardian/commit/ea9b6e899fe2bf1dc9500d254629d642a15c16f7))

## [1.19.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.19.0...broker/v1.19.1) (2026-09-27)


### Bug Fixes

* **broker:** cap glibc malloc arenas at two ([1aa8b79](https://github.com/kguardian-dev/kguardian/commit/1aa8b79d802879eae8e88e868a6e087834db4afc))
* **broker:** export shed hint, key-prefixed hosts in attestation detail, [#1723](https://github.com/kguardian-dev/kguardian/issues/1723) notes ([#1724](https://github.com/kguardian-dev/kguardian/issues/1724)) ([0fbf260](https://github.com/kguardian-dev/kguardian/commit/0fbf260170b569844cdf71baec50a3cddcd7ead9))
* **broker:** keep JWT redaction linear on runs of = ([b6ffe9e](https://github.com/kguardian-dev/kguardian/commit/b6ffe9e28bcffc9114a94a19c16448e3ad90aa01))
* **broker:** read and charge the CycloneDX export by what it emits ([daf6fc2](https://github.com/kguardian-dev/kguardian/commit/daf6fc21487baf09cce28742a0c3fc50bbd3db92))
* **broker:** redact JWTs by structure, not only the eyJ prefix ([f7b6fa8](https://github.com/kguardian-dev/kguardian/commit/f7b6fa86575170051ded4c79e7d2f3ff7c45c4cb))
* **broker:** redact only a bounded prefix of attestation detail ([88a6eb7](https://github.com/kguardian-dev/kguardian/commit/88a6eb7ffac2de6e31d5a151c4db5eca6286657b))

## [1.19.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.18.2...broker/v1.19.0) (2026-09-27)


### Features

* **broker:** capability evidence and an evidence-based capabilities recommendation ([781964b](https://github.com/kguardian-dev/kguardian/commit/781964be56729083ee775e5a75e33554327095a1))
* **broker:** count a digest as running while its pod is live, with a configurable window ([3e0998c](https://github.com/kguardian-dev/kguardian/commit/3e0998cb3cf32fd8748c706fdd556ffc8ad528cf))
* **broker:** generate image admission policies from verified signers ([31e9c0e](https://github.com/kguardian-dev/kguardian/commit/31e9c0ea72d117e8a417c9ef9f80217c3c2c86fc))
* **broker:** image signatures in the workload profile (contract v1.8) ([e1ddfab](https://github.com/kguardian-dev/kguardian/commit/e1ddfab484e708b19bd8a039d4f8b1ec424eff01))
* **broker:** ImageTrustPolicy results in the workload profile (contract v1.9) ([77d6024](https://github.com/kguardian-dev/kguardian/commit/77d602441faeb7aa8769b63e2516a7a9ec337359))
* **broker:** in-use tiers for vulnerability findings ([93d71e8](https://github.com/kguardian-dev/kguardian/commit/93d71e8056479751660838b3fbc8cfffd765d0df))
* **broker:** ingest and serve supply-chain vulnerabilities and SBOMs ([0b97948](https://github.com/kguardian-dev/kguardian/commit/0b979489a3eb953b7f941a7a368821a0ac2c2fd2))
* **broker:** key workload containers per digest so mixed-image workloads are visible ([207656e](https://github.com/kguardian-dev/kguardian/commit/207656ea2d65424b8aaf24dbf4eb295da822f598))
* **broker:** OpenVEX draft in the workload export bundle ([1cc299a](https://github.com/kguardian-dev/kguardian/commit/1cc299a376c51bfe067b97afaebf41ab53046d97))
* **broker:** per-image CycloneDX SBOMs in the workload export bundle ([7ae54f9](https://github.com/kguardian-dev/kguardian/commit/7ae54f98d945324154d1b097e37340e37b69d1ec))
* **broker:** pod security standards analyser for workload profiles ([637c743](https://github.com/kguardian-dev/kguardian/commit/637c7438df211b0f8065c5fabf054b897bdd64cd))
* **broker:** profile posture is never ok while a dimension is unknown ([7b6263d](https://github.com/kguardian-dev/kguardian/commit/7b6263d4d89a2151022732312dab32dc526c9489))
* **broker:** profile posture without scores, stale-aware PSS, stable versions ([53511bb](https://github.com/kguardian-dev/kguardian/commit/53511bbc7a2a595112e2f9af347a9a4e6b135c60))
* **broker:** prune pod_traffic with batched retention ([#1653](https://github.com/kguardian-dev/kguardian/issues/1653)) ([8e7f372](https://github.com/kguardian-dev/kguardian/commit/8e7f372c51a4cc7c2fbed4a6cb797eec5ae9aa7c))
* **broker:** running images with their verified signers for image trust evaluation ([8032f0d](https://github.com/kguardian-dev/kguardian/commit/8032f0db33e3e37cdf0d216dc5466d38324c3ff8))
* **broker:** runtime coverage ingest and kg_runtime_coverage ([627783a](https://github.com/kguardian-dev/kguardian/commit/627783ad98a90579d0010f5fb085708322599d82))
* **broker:** runtime executable inventory ingest, reads and retention ([7a2e640](https://github.com/kguardian-dev/kguardian/commit/7a2e6406240e3dafc298f5ccd140a1fe1e6b8760))
* **broker:** scoped bearer tokens, authorised per route after routing ([5d6fa99](https://github.com/kguardian-dev/kguardian/commit/5d6fa998aefcc9bdce17e49c1ee9396db61f7acb))
* **broker:** serve ImageTrustPolicy results at GET /image-trust ([627a004](https://github.com/kguardian-dev/kguardian/commit/627a004844fbb216bbc354ecbeaa3e9ff51db6f5))
* **broker:** store and serve image signature results ([c4eaea6](https://github.com/kguardian-dev/kguardian/commit/c4eaea60cfa0e4ce92a0c7558ac36cae5a3e2a1b))
* **broker:** store image inventory keyed by digest ([ae3e5c8](https://github.com/kguardian-dev/kguardian/commit/ae3e5c824bf20c0e706d9878e905c36db2ef5b9e))
* **broker:** unshippedExecutable drift from the runtime inventory ([ed8590e](https://github.com/kguardian-dev/kguardian/commit/ed8590e3888eb6970a1b3acc00007bd5564d62b7))
* **broker:** workload export bundle, network policy generator, profile drift ([#1675](https://github.com/kguardian-dev/kguardian/issues/1675)) ([c4ed5d5](https://github.com/kguardian-dev/kguardian/commit/c4ed5d50b653f637c8a39b568b4b68796076a339))
* **broker:** workload security profile read model, versions and diff ([4b9965e](https://github.com/kguardian-dev/kguardian/commit/4b9965e682ad492cd7a2676aac083c4ac7041ee4))
* **controller:** runtime inventory coverage heartbeats ([e9ac4e8](https://github.com/kguardian-dev/kguardian/commit/e9ac4e874f1da2c15471b6c3404c59fd6c61fa96))


### Bug Fixes

* **broker:** a CVE tier not computed yet is null, not P2 ([730126c](https://github.com/kguardian-dev/kguardian/commit/730126cdf8a48ea3ec482077b3d1458f2b16daf2))
* **broker:** a key fingerprint names a signer only on a key signer ([1d1e1c7](https://github.com/kguardian-dev/kguardian/commit/1d1e1c7aeffc52524d0e7e8bcbae2ad14a5392f9))
* **broker:** a missing coverage function is coverage_unavailable, not no_runtime_data ([b29a565](https://github.com/kguardian-dev/kguardian/commit/b29a565b1d26941b3bdf24e381aaf03ea9b0061e))
* **broker:** a verified signature must name its signer ([fd4d0bd](https://github.com/kguardian-dev/kguardian/commit/fd4d0bdf46d78cdd5ac7614e58e2633b7e5861c2))
* **broker:** an empty export SBOM says 0 components reported by its source ([fd2eb62](https://github.com/kguardian-dev/kguardian/commit/fd2eb62d3dbf2ed87d88f23cc025cd7af4743d3d))
* **broker:** bound supply-chain ingest memory and harden its semantics ([2e0edf2](https://github.com/kguardian-dev/kguardian/commit/2e0edf21baa51543877f5260698515169539debc))
* **broker:** bound the export SBOM load by rows read, not the header count ([9d626df](https://github.com/kguardian-dev/kguardian/commit/9d626df70922ab82d5c7ef089f9998db040a3dad))
* **broker:** byte-bounded summaries, bidi controls refused, reason whitelist ([774758c](https://github.com/kguardian-dev/kguardian/commit/774758c8fbc9b4ca15c56672dc1d2a18f55ad0d7))
* **broker:** capability evidence needs whole-life capture on cap_capable; probed capabilities are kept; retention covers the window ([d25c8a4](https://github.com/kguardian-dev/kguardian/commit/d25c8a441ea4f35b5524ac3ea338895150b7081c))
* **broker:** capability evidence never fails the profile without the coverage functions ([c796224](https://github.com/kguardian-dev/kguardian/commit/c79622495c4ebd8193a9a2505235294cf30c13a8))
* **broker:** capability retention keys on probed; the SYS_ADMIN omission carries its requirement ([fec13f8](https://github.com/kguardian-dev/kguardian/commit/fec13f8feba6a97ecf28dddd325c5859a0fe338b))
* **broker:** carry export-bundle SBOMs as comments in the YAML stream ([2cbff4a](https://github.com/kguardian-dev/kguardian/commit/2cbff4a293cdab234b69cc8b081bdf88db682430))
* **broker:** charge the running feed at its worst-case row ([6c41fb8](https://github.com/kguardian-dev/kguardian/commit/6c41fb8804d8af885490385dc0018287800d2b78))
* **broker:** coverage fails on lost or pending events, untracked libraries and incomplete paths ([0f34d06](https://github.com/kguardian-dev/kguardian/commit/0f34d06384a8864dd4b7f6241e47e34ee633252b))
* **broker:** document and test that the CVE facts rebuild replaces rows ([951ca61](https://github.com/kguardian-dev/kguardian/commit/951ca61a89d75b340092499371516d2c1eb69168))
* **broker:** drift never fails the profile without the coverage function ([da07c5f](https://github.com/kguardian-dev/kguardian/commit/da07c5fddd2259da536baf4ebaec816538f05df8))
* **broker:** drift reads only the current pairs' unshipped files; every unevaluated check says why ([670cd96](https://github.com/kguardian-dev/kguardian/commit/670cd966be0301096debad477f4d8bba03be0a06))
* **broker:** evaluator and registry error text never reaches API clients ([0d5f251](https://github.com/kguardian-dev/kguardian/commit/0d5f2513c4a515d752bad2598d41aca2dd839925))
* **broker:** exposure needs observed ingress; keep every fixed version ([9f7a25d](https://github.com/kguardian-dev/kguardian/commit/9f7a25d238b7e22907278bc9060b5c2b209585fb))
* **broker:** follow the supplychain trust and index_digest contract ([668d750](https://github.com/kguardian-dev/kguardian/commit/668d750a283b10d7250c9f7bff66e20d4d58658b))
* **broker:** honest read charges, whole-or-refused identities, verdict consistency ([07c65e5](https://github.com/kguardian-dev/kguardian/commit/07c65e5f8735c1e1e87698f32fe333d1245a5f79))
* **broker:** incomplete heartbeats are never covered; cap coverage batches while parsing ([b2b0f81](https://github.com/kguardian-dev/kguardian/commit/b2b0f818863b042e1df88d829a0033f42a5e6dde))
* **broker:** index workload_containers by workload for the profile gate ([54ed9c1](https://github.com/kguardian-dev/kguardian/commit/54ed9c15ebaa3c679177c4aea5c0afa4fbb11557))
* **broker:** keep containers with a malformed image reference ([14b3923](https://github.com/kguardian-dev/kguardian/commit/14b3923c69b3aae73d0e9706a3cd4b8fe24d24c1))
* **broker:** keep CVE-level KEV and EPSS in one row per CVE ([881b19b](https://github.com/kguardian-dev/kguardian/commit/881b19b663b96af1adf5b068350687a638beb227))
* **broker:** leave a probed-only SYS_ADMIN out of the capabilities recommendation when no_new_privs is in place ([3d6e961](https://github.com/kguardian-dev/kguardian/commit/3d6e961c04548763d57e37f59e097443b0d17f13))
* **broker:** list every trusted identity for review; every Kyverno spelling; escaped comments ([269a236](https://github.com/kguardian-dev/kguardian/commit/269a23662fb0a53af57f7ade54eb9b16891be067))
* **broker:** never treat a container as covered from partial use evidence ([a1d17e8](https://github.com/kguardian-dev/kguardian/commit/a1d17e8c87ad3ed8732c7a99b458f1bbe67d873f))
* **broker:** no line break can escape a comment in the export YAML ([951698d](https://github.com/kguardian-dev/kguardian/commit/951698dba8930288d4a96c5c03d759aeea6f325b))
* **broker:** one shared comment escaper, blanking every control character ([f1c451e](https://github.com/kguardian-dev/kguardian/commit/f1c451e84a8cfed07557970bdd3d2d2e6d3e0b0b))
* **broker:** only count digests whose container is actually running ([7ce08f8](https://github.com/kguardian-dev/kguardian/commit/7ce08f8e030872fc4debda95fe35d5e390605194))
* **broker:** put image inventory reads behind per-route authorisation ([1741726](https://github.com/kguardian-dev/kguardian/commit/1741726e396ffc177a9405569304ea560923817e))
* **broker:** rebuild CVE facts in their own short, table-locked transaction ([cc17844](https://github.com/kguardian-dev/kguardian/commit/cc17844245240444da8a1295000725762be68ad6))
* **broker:** redact hostnames, credentials and tokens in attestation detail ([5198290](https://github.com/kguardian-dev/kguardian/commit/51982909c770062ee1019017b204e441e3f90ab4))
* **broker:** redact JWTs in attestation detail ([#1715](https://github.com/kguardian-dev/kguardian/issues/1715)) ([4cfcad5](https://github.com/kguardian-dev/kguardian/commit/4cfcad5ac6299b02f6f4503dade3ba366128be65))
* **broker:** refuse control characters in attestation posts; verdict contract ([08007b4](https://github.com/kguardian-dev/kguardian/commit/08007b44676ae0bfff1fa99a144eed1db8024a8b))
* **broker:** refuse line breaks and control characters in image references ([bfe7740](https://github.com/kguardian-dev/kguardian/commit/bfe7740d6572656fd3fb6babf27812f3bf06fb08))
* **broker:** release a pod's old digests when it reports a container with no digest ([26cf6b1](https://github.com/kguardian-dev/kguardian/commit/26cf6b1896ebf98893febf28c2c60ddeb5017c18))
* **broker:** resolve KEV and EPSS per CVE across sources before tiering ([0c25f28](https://github.com/kguardian-dev/kguardian/commit/0c25f28871f8feda787d5fcf1c29cd0e3a710237))
* **broker:** test that an unfinished in-use pass never counts as complete ([a99e3b5](https://github.com/kguardian-dev/kguardian/commit/a99e3b5be72ed604f39f69ad197e881b16cd1b36))
* **broker:** the profile GET answers an unknown workload at its small gate ([3526c47](https://github.com/kguardian-dev/kguardian/commit/3526c4754fb23c7910bd030d4b832da006fb8280))
* **broker:** the verdict follows the signature error classes ([da62a02](https://github.com/kguardian-dev/kguardian/commit/da62a022ae25da68d2f5def3233a1d8a3420354f))
* **broker:** tolerate reason codes from a newer supplychain ([1dbf3a1](https://github.com/kguardian-dev/kguardian/commit/1dbf3a19fa41497e3762ed4129f6f4492ea5cec1))
* **broker:** VEX cap keeps version groups whole; SBOM charge from real sizes ([00c2bb5](https://github.com/kguardian-dev/kguardian/commit/00c2bb5f5b6d89a99bd679524dd98bd19ef2177c))
* **broker:** workload runtime reads use the primary key prefix; live tests restore the coverage function ([9c587f9](https://github.com/kguardian-dev/kguardian/commit/9c587f901cb1bf8d65cad39dace2bff09af5ee4c))
* **runtime-inventory:** a controller restart ends the gap-free coverage run ([2524713](https://github.com/kguardian-dev/kguardian/commit/2524713387a180cf84dbd9999180ba9a18eca952))


### Documentation

* the admission policy generation takes the whole read budget ([2f11dbb](https://github.com/kguardian-dev/kguardian/commit/2f11dbb58b3dd5cd05e44cc53165e3892965db87))

## [1.18.2](https://github.com/kguardian-dev/kguardian/compare/broker/v1.18.1...broker/v1.18.2) (2026-09-23)


### Bug Fixes

* **broker:** cache the GET /seccomp/profiles body so pollers share one rebuild ([dc40064](https://github.com/kguardian-dev/kguardian/commit/dc400642f62e90f62fc70ac332ba351f5c0fba94))
* **broker:** cache the GET /seccomp/profiles body so pollers share one rebuild ([a8d0abe](https://github.com/kguardian-dev/kguardian/commit/a8d0abeaecfd1f2929cf1dbfd120138a853438ea))
* **broker:** prune node_compute_latest rows for nodes that left the cluster ([#1631](https://github.com/kguardian-dev/kguardian/issues/1631)) ([2d48b44](https://github.com/kguardian-dev/kguardian/commit/2d48b445fb2e16b15d3e816544d839cb6140f4dd))

## [1.18.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.18.0...broker/v1.18.1) (2026-09-16)


### Bug Fixes

* **broker:** drop pod annotations from /pod/info, which were most of its weight ([#1602](https://github.com/kguardian-dev/kguardian/issues/1602)) ([e4462c9](https://github.com/kguardian-dev/kguardian/commit/e4462c97ac028921bc779bb43daf93d005fbfb28))

## [1.18.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.17.0...broker/v1.18.0) (2026-09-14)


### Features

* capture kernel seccomp verdicts and surface them as denials ([#1574](https://github.com/kguardian-dev/kguardian/issues/1574)) ([0db143c](https://github.com/kguardian-dev/kguardian/commit/0db143cb2643756ad0b78f5c7133f7753e91f61d))

## [1.17.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.16.1...broker/v1.17.0) (2026-09-11)


### Features

* live compute gauges and noisy-neighbour detection ([#1531](https://github.com/kguardian-dev/kguardian/issues/1531)) ([62959c2](https://github.com/kguardian-dev/kguardian/commit/62959c2be3d1fb71611c0ab77308a5d56af6ac91))

## [1.16.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.16.0...broker/v1.16.1) (2026-09-09)


### Bug Fixes

* **broker:** stop the seccomp profile list allocating per syscall name ([1cae69b](https://github.com/kguardian-dev/kguardian/commit/1cae69bba1d5170c6d06f7249861c874955a6a94))
* **broker:** stop the seccomp profile list reading syscall blobs at all ([ce516b0](https://github.com/kguardian-dev/kguardian/commit/ce516b004244a09d2bdc5d6a87d12ec0a51f8d9d))
* **broker:** stop the seccomp profile list reading syscall blobs at all ([5af98b6](https://github.com/kguardian-dev/kguardian/commit/5af98b64c2d0e7a50010b9121bd314430e17bf64))
* stop the seccomp profile list allocating per-name, and admit it to the read budget ([f03903f](https://github.com/kguardian-dev/kguardian/commit/f03903f3a106fe3faafecbbac37f2b7fae7f68fe))

## [1.16.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.15.1...broker/v1.16.0) (2026-09-08)


### Features

* detect AWS VPC CNI and align the policy builder with what the cluster enforces ([#1478](https://github.com/kguardian-dev/kguardian/issues/1478)) ([231fe4a](https://github.com/kguardian-dev/kguardian/commit/231fe4a1b7196bdaa93b3429bc454d6c9c774f1d))


### Bug Fixes

* say why a connection was blocked instead of assuming a policy did it ([#1481](https://github.com/kguardian-dev/kguardian/issues/1481)) ([dbdb10c](https://github.com/kguardian-dev/kguardian/commit/dbdb10c212bbdb3219dc21dd0ab6f5fe1c84ccbf))
* stop silently dropping observed flows and bound broker reads ([#1473](https://github.com/kguardian-dev/kguardian/issues/1473)) ([00d8f00](https://github.com/kguardian-dev/kguardian/commit/00d8f004a28bc6c449ea9befaa356e023047581f))

## [1.15.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.15.0...broker/v1.15.1) (2026-09-03)


### Bug Fixes

* resolve peer identity at ingest and guard by-IP attribution on pod start time ([#1447](https://github.com/kguardian-dev/kguardian/issues/1447)) ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))
* resolve peer identity at ingest and guard by-IP attribution on pod start time ([#1447](https://github.com/kguardian-dev/kguardian/issues/1447)) ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))


### Documentation

* peer-attribution concepts page, API reference, UPGRADING. ([fb6dfed](https://github.com/kguardian-dev/kguardian/commit/fb6dfed55a4be4990ba3f5358764ad3e50a0687b))

## [1.15.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.14.0...broker/v1.15.0) (2026-09-03)


### Features

* align policy generation with the cluster CNI ([#1421](https://github.com/kguardian-dev/kguardian/issues/1421)) ([c0d9aa6](https://github.com/kguardian-dev/kguardian/commit/c0d9aa67a33c079387ae930d78a88fb130c64339))
* per-workload seccomp profile distribution ([#1418](https://github.com/kguardian-dev/kguardian/issues/1418)) ([c93c9b4](https://github.com/kguardian-dev/kguardian/commit/c93c9b44cf54a3bffefd6a378ffc1b1c12afaf9a))
* tiered syscall capture and CR-driven seccomp profile distribution ([2f0b513](https://github.com/kguardian-dev/kguardian/commit/2f0b5133e2921d36c182863dbdae2d7e1ef0c5d7))
* tiered syscall capture and CR-driven seccomp profile distribution ([#1427](https://github.com/kguardian-dev/kguardian/issues/1427)) ([2f0b513](https://github.com/kguardian-dev/kguardian/commit/2f0b5133e2921d36c182863dbdae2d7e1ef0c5d7))


### Bug Fixes

* Cilium policies carry the namespace label for cross-namespace peers ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))
* record traffic to node IPs and render host-network peers correctly ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))
* record traffic to node IPs and render host-network peers correctly ([#1431](https://github.com/kguardian-dev/kguardian/issues/1431)) ([515de3d](https://github.com/kguardian-dev/kguardian/commit/515de3db9c9607ea2381fad0ab394cb732b169b0))

## [1.14.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.13.1...broker/v1.14.0) (2026-09-02)


### Features

* **broker:** aggregate environment signals into the check-in ([f0bb077](https://github.com/kguardian-dev/kguardian/commit/f0bb0777a15fe9b5db45e3809ef330b149ac1671))
* **telemetry:** report environment signals in the check-in ([fcab3f4](https://github.com/kguardian-dev/kguardian/commit/fcab3f4bcd415e0485a2c982f2ac11e91e5e0aab))


### Bug Fixes

* serve the frontend and broker on both IP families ([#1406](https://github.com/kguardian-dev/kguardian/issues/1406)) ([da56804](https://github.com/kguardian-dev/kguardian/commit/da568046cbd90e3f2f0ed37abb1495ce9d677e1a))

## [1.13.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.13.0...broker/v1.13.1) (2026-09-01)


### Bug Fixes

* **broker:** bound /pod/traffic/{name} like the cluster-wide endpoint ([10b34f7](https://github.com/kguardian-dev/kguardian/commit/10b34f7cdf5af36198125b22cafa9480b66d6a82))
* classify TCP direction from socket state, not a port heuristic ([593e925](https://github.com/kguardian-dev/kguardian/commit/593e9253655fa8f6ebf848018dbd3e6e57fc84b8))

## [1.13.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.4...broker/v1.13.0) (2026-09-01)


### Features

* capture IPv6 traffic and emit /128 peer rules ([#1370](https://github.com/kguardian-dev/kguardian/issues/1370)) ([c1bbf51](https://github.com/kguardian-dev/kguardian/commit/c1bbf51c0d9d8d2f8216081fbb7d6aa113541a5f))

## [1.12.4](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.3...broker/v1.12.4) (2026-08-12)


### Bug Fixes

* **deps:** patch vulnerable Rust transitives in broker + controller (security) ([#1264](https://github.com/kguardian-dev/kguardian/issues/1264)) ([b5f3117](https://github.com/kguardian-dev/kguardian/commit/b5f3117a717ee46dfff18d291a3352b9bb8b8e98))

## [1.12.3](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.2...broker/v1.12.3) (2026-07-28)


### Code Refactoring

* **broker:** remove dead single-row POST /pod/traffic endpoint ([#1166](https://github.com/kguardian-dev/kguardian/issues/1166)) ([6cc8b57](https://github.com/kguardian-dev/kguardian/commit/6cc8b57ccd02010b651ed578f8c9b46defb8073e))

## [1.12.2](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.1...broker/v1.12.2) (2026-07-21)


### Bug Fixes

* **broker:** ignore semver build metadata in version check comparisons ([#1126](https://github.com/kguardian-dev/kguardian/issues/1126)) ([5cde86a](https://github.com/kguardian-dev/kguardian/commit/5cde86aaba64a73742ae372a22f26f7c4aeb2a2f))

## [1.12.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.12.0...broker/v1.12.1) (2026-07-21)


### Bug Fixes

* **broker:** pin builder to rust:1-bookworm to match runtime glibc ([#1120](https://github.com/kguardian-dev/kguardian/issues/1120)) ([32c41c7](https://github.com/kguardian-dev/kguardian/commit/32c41c7e5f6ea6b2fcb0ab99e6832cfe08c61080))


### Documentation

* repo-wide accuracy pass — remove obsolete, untrue, and misleading content ([#1115](https://github.com/kguardian-dev/kguardian/issues/1115)) ([72e672d](https://github.com/kguardian-dev/kguardian/commit/72e672d26d62b7c416b5fb4b526b8a7e18c7ab81))

## [1.12.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.11.1...broker/v1.12.0) (2026-07-19)


### Features

* **broker:** anonymous daily version check-in and /version endpoint ([#1098](https://github.com/kguardian-dev/kguardian/issues/1098)) ([bc6accf](https://github.com/kguardian-dev/kguardian/commit/bc6accf90bbf95aece872195d6939eb3642a2b03))

## [1.11.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.11.0...broker/v1.11.1) (2026-07-19)


### Bug Fixes

* **broker:** add statement_timeout backstop on DB connections ([#1036](https://github.com/kguardian-dev/kguardian/issues/1036)) ([4d139c2](https://github.com/kguardian-dev/kguardian/commit/4d139c25512bee3f4b0e543fde0993cd1e29f2e6))
* **broker:** bound /pod/traffic to stop oversized-response failures ([#1034](https://github.com/kguardian-dev/kguardian/issues/1034)) ([bf10c4a](https://github.com/kguardian-dev/kguardian/commit/bf10c4a626da9d6351ce504efbe41f8d79a85c9c))

## [1.11.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.10.1...broker/v1.11.0) (2026-06-29)


### Features

* MCP/LLM integration uplift + data-path hardening ([572b31f](https://github.com/kguardian-dev/kguardian/commit/572b31fdcb470af9f6c844186fb9b8fa8cc8b83f))

## [1.10.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.10.0...broker/v1.10.1) (2026-06-09)


### Bug Fixes

* **deps:** update rust crate reqwest to 0.13 ([#855](https://github.com/kguardian-dev/kguardian/issues/855)) ([c47bec2](https://github.com/kguardian-dev/kguardian/commit/c47bec2760b81defd9062520b5ee23b56e0e52fe))

## [1.10.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.9.1...broker/v1.10.0) (2026-06-01)


### Features

* massive-uplift production hardening release ([#888](https://github.com/kguardian-dev/kguardian/issues/888)) ([176a160](https://github.com/kguardian-dev/kguardian/commit/176a160ae4f63baf46a6b5372a2b91040c28961f))


### Bug Fixes

* **controller:** one-shot warn instead of stderr-flood on ring-buffer receiver close ([846d04d](https://github.com/kguardian-dev/kguardian/commit/846d04db1cb509659d18bba0f614d4bd9bf9e5e9))

## [1.9.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.9.0...broker/v1.9.1) (2026-05-09)


### Bug Fixes

* **broker:** /health checks schema state so kubelet self-heals on DB wipe ([#876](https://github.com/kguardian-dev/kguardian/issues/876)) ([919ae87](https://github.com/kguardian-dev/kguardian/commit/919ae8727818ff8042eb7bd46574b40bd124f65f))

## [1.9.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.8.0...broker/v1.9.0) (2026-05-07)


### Features

* **broker:** audit_verdicts retention loop ([#858](https://github.com/kguardian-dev/kguardian/issues/858)) ([d1a309b](https://github.com/kguardian-dev/kguardian/commit/d1a309b258e2ecd6ff4741fdc133bd2b2e29203e))
* **frontend,broker:** audit verdicts panel — Allow + WouldDeny preview ([#859](https://github.com/kguardian-dev/kguardian/issues/859)) ([f44cc17](https://github.com/kguardian-dev/kguardian/commit/f44cc17af83a1de9ebd2160776dc5569aebb8d31))

## [1.8.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.7.1...broker/v1.8.0) (2026-05-07)


### Features

* AuditNetworkPolicy — preview NetworkPolicy impact, end-to-end ([#851](https://github.com/kguardian-dev/kguardian/issues/851)) ([05acd27](https://github.com/kguardian-dev/kguardian/commit/05acd270883a0555384d9701be47c0b5503793e0))

## [1.7.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.7.0...broker/v1.7.1) (2026-03-01)


### Bug Fixes

* **ci:** fix release-please extra-files paths and sync VERSION files ([#692](https://github.com/kguardian-dev/kguardian/issues/692)) ([452bcad](https://github.com/kguardian-dev/kguardian/commit/452bcad0f8a13388f758569036e239bf3776036b))

## [1.7.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.6.1...broker/v1.7.0) (2026-02-22)


### Features

* Upgrade crates ([#664](https://github.com/kguardian-dev/kguardian/issues/664)) ([0f8e1e0](https://github.com/kguardian-dev/kguardian/commit/0f8e1e0744d644bb5b588ceaaa740d07fbb514e8))


### Bug Fixes

* **frontend,llm-bridge,mcp-server:** remediate security, performance, and stability issues ([#670](https://github.com/kguardian-dev/kguardian/issues/670)) ([f319cc0](https://github.com/kguardian-dev/kguardian/commit/f319cc008a7134dc1b8382fbc8532696c5c8febe))

## [1.6.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.6.0...broker/v1.6.1) (2026-02-18)


### Bug Fixes

* **broker:** add DB readiness gate and migration retries ([#661](https://github.com/kguardian-dev/kguardian/issues/661)) ([3543a63](https://github.com/kguardian-dev/kguardian/commit/3543a63950a316c13782a055f52094c0d67339a5))

## [1.6.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.5.0...broker/v1.6.0) (2025-12-20)


### Features

* update rust crates ([#578](https://github.com/kguardian-dev/kguardian/issues/578)) ([8e07e0a](https://github.com/kguardian-dev/kguardian/commit/8e07e0a8b9caa68526f01fe90c0f27b1a23e6b38))

## [1.5.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.4.0...broker/v1.5.0) (2025-11-30)


### Features

* Store the pod owners selector label ([#509](https://github.com/kguardian-dev/kguardian/issues/509)) ([ac6641b](https://github.com/kguardian-dev/kguardian/commit/ac6641bcfd1321781e7e6dde098ce592fd9dd0b6))

## [1.4.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.3.0...broker/v1.4.0) (2025-11-11)


### Features

* Add a new field in pod_details to get store pod identity ([#467](https://github.com/kguardian-dev/kguardian/issues/467)) ([0d78fa2](https://github.com/kguardian-dev/kguardian/commit/0d78fa242da1ffd88c4c5f820546151cb11ac5e5))

## [1.3.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.2.0...broker/v1.3.0) (2025-11-06)


### Features

* Add new endpoint to broker api to get pod details by name ([#437](https://github.com/kguardian-dev/kguardian/issues/437)) ([393b0c1](https://github.com/kguardian-dev/kguardian/commit/393b0c1e11bf999168c84cfa325dd11e7de0b9ee))
* Track pod liveliness in the cluster ([9b5b692](https://github.com/kguardian-dev/kguardian/commit/9b5b6920f495c3b40e073026e0bdfb75f496f101))

## [1.2.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.1.1...broker/v1.2.0) (2025-11-05)


### Features

* performance improvements ([#418](https://github.com/kguardian-dev/kguardian/issues/418)) ([3fcbbb8](https://github.com/kguardian-dev/kguardian/commit/3fcbbb8a227885fd61e0a26812d5a429aec24803))

## [1.1.1](https://github.com/kguardian-dev/kguardian/compare/broker/v1.1.0...broker/v1.1.1) (2025-11-01)


### Bug Fixes

* release-please changelogs ([bb81def](https://github.com/kguardian-dev/kguardian/commit/bb81defdfdde39a0f6f00761dfb2fbd4bf6cc79f))

## [1.1.0](https://github.com/kguardian-dev/kguardian/compare/broker/v1.0.0...broker/v1.1.0) (2025-11-01)


### Features

* Expose get api to invoke podsyscall details ([d27612f](https://github.com/kguardian-dev/kguardian/commit/d27612feff19fe07fe5411bbed09e11c1dd18e91))
* Store syscall details in db ([934cab2](https://github.com/kguardian-dev/kguardian/commit/934cab22c591a4f443da5a33a720f8cce60cc15a))
* update packages ([8ac1788](https://github.com/kguardian-dev/kguardian/commit/8ac17889634e3fdfd73253de47a80c87a3d7c012))


### Bug Fixes

* cleanup ([613f16a](https://github.com/kguardian-dev/kguardian/commit/613f16a89c24b4d3ff5e4d299da0ef61cd6260ae))
* **deps:** update rust crate actix-web to v4.10.2 ([bb71e1a](https://github.com/kguardian-dev/kguardian/commit/bb71e1af5174ccecdb5919eaf3c05e43ee3806c4))
* **deps:** update rust crate actix-web to v4.6.0 ([6f45faf](https://github.com/kguardian-dev/kguardian/commit/6f45fafff5089b866318a2f0d578bebf8d74fd66))
* **deps:** update rust crate actix-web to v4.6.0 ([3de2e08](https://github.com/kguardian-dev/kguardian/commit/3de2e08b2975b3cd10e07bcd69d7f2606866f6c7))
* **deps:** update rust crate actix-web to v4.7.0 ([bf2b9ac](https://github.com/kguardian-dev/kguardian/commit/bf2b9ac8f2c8cf332641abae3583ca1ff954603b))
* **deps:** update rust crate actix-web to v4.7.0 ([2e2768d](https://github.com/kguardian-dev/kguardian/commit/2e2768d54a7b3dc0e20eb49e25591ec0cde6edd0))
* **deps:** update rust crate chrono to v0.4.39 ([6cadd09](https://github.com/kguardian-dev/kguardian/commit/6cadd0922b08e1eab86a7804e684d4179fc3f6a2))
* **deps:** update rust crate chrono to v0.4.39 ([00c1d4a](https://github.com/kguardian-dev/kguardian/commit/00c1d4a37805a351f3ca03e7d5f0f856b648a8ab))
* **deps:** update rust crate diesel to v2.2.10 ([eb3aad8](https://github.com/kguardian-dev/kguardian/commit/eb3aad8cc2766c7400166a5b3b4b816c68851e3b))
* **deps:** update rust crate diesel to v2.2.7 ([98b8b7b](https://github.com/kguardian-dev/kguardian/commit/98b8b7b716861658eef2113d7bf7b4a2beaebdd8))
* **deps:** update rust crate diesel_migrations to v2.3.0 ([#337](https://github.com/kguardian-dev/kguardian/issues/337)) ([776a8ae](https://github.com/kguardian-dev/kguardian/commit/776a8ae112fbf81ceede8c0f974fd30a94932418))
* **deps:** update rust crate serde_json to v1.0.139 ([293950f](https://github.com/kguardian-dev/kguardian/commit/293950fbaf4a98d5b939a966d745fbc5582c1ca5))
* **deps:** update rust crate serde_json to v1.0.140 ([2c66b1d](https://github.com/kguardian-dev/kguardian/commit/2c66b1d4ff94d41585cd2c93cc688c7999c5cd22))
* **deps:** update rust crate thiserror to v1.0.61 ([3a8a540](https://github.com/kguardian-dev/kguardian/commit/3a8a54098a3ce3de15705f854734d4f4b7e86685))
* **deps:** update rust crate thiserror to v1.0.61 ([1a9480d](https://github.com/kguardian-dev/kguardian/commit/1a9480d55eb33792ea22f2fb83ba636e8d04bc6b))
* **deps:** update rust crate thiserror to v2 ([d9636c0](https://github.com/kguardian-dev/kguardian/commit/d9636c09b59d94df7a62e0c7560b3c0fd2e78d8a))
* **deps:** update rust crate thiserror to v2 ([43c36bb](https://github.com/kguardian-dev/kguardian/commit/43c36bb1efdb448d4b94ad8d2e9b159e53b93bda))
* **deps:** update rust crate thiserror to v2.0.12 ([ab1f6a5](https://github.com/kguardian-dev/kguardian/commit/ab1f6a5599e58d8fe745d7c966fe9c2f99d6c52f))
* **deps:** update rust crate time to v0.3.37 ([1bd7ceb](https://github.com/kguardian-dev/kguardian/commit/1bd7cebd3323dc0308f18f664b50981505ba8237))
* **deps:** update rust crate time to v0.3.37 ([9cd083a](https://github.com/kguardian-dev/kguardian/commit/9cd083afe38326e92ce35f23f698e2b6ff7a5ac8))
* **deps:** update rust crate uuid to v1.18.1 ([#317](https://github.com/kguardian-dev/kguardian/issues/317)) ([1385d0a](https://github.com/kguardian-dev/kguardian/commit/1385d0a9a139c3def236181ae5b94fcc7c6cddcc))
* **deps:** update serde monorepo to v1.0.218 ([8be989b](https://github.com/kguardian-dev/kguardian/commit/8be989b2e33f2253362d8785b183d8f0dbff94e1))
* **deps:** update serde monorepo to v1.0.219 ([04694dc](https://github.com/kguardian-dev/kguardian/commit/04694dcbce8c9d6c539db5a9f24167a5ae7254bf))
* **deps:** update tokio-tracing monorepo ([a3a2db5](https://github.com/kguardian-dev/kguardian/commit/a3a2db5916163c0bfd1185c443b80b47b25a6ba1))
* **deps:** update tokio-tracing monorepo ([2e0ade3](https://github.com/kguardian-dev/kguardian/commit/2e0ade381fee773ef414ae058d382847b263d04c))
* Dockefile cleanups ([1dce05d](https://github.com/kguardian-dev/kguardian/commit/1dce05d032914290b2580c9b341a7c6497b75e86))
* Dockefile cleanups ([823da4c](https://github.com/kguardian-dev/kguardian/commit/823da4ce93a6999e3a7e8a720d5fdbd4f6d28641))
* linting ([6728f10](https://github.com/kguardian-dev/kguardian/commit/6728f1046bfc6361178dde0d796b1f8abc2aa0cc))
* send the syscall data as a batch and also introduce caching in network ([d13e517](https://github.com/kguardian-dev/kguardian/commit/d13e517d196f30dc42f7825881926cee9f3b29b5))
