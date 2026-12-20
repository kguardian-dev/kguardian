import { defineConfig, type Plugin, type ProxyOptions } from 'vite'
import react from '@vitejs/plugin-react'
import { readFileSync } from 'fs'

const pkg = JSON.parse(readFileSync('./package.json', 'utf-8'))

/**
 * The Authorization value the /api proxy presents to the broker, or
 * undefined when BROKER_AUTH_TOKEN is unset. The chart mounts the
 * broker's `read` token here. It is read on the server at runtime and
 * never reaches the browser bundle (only VITE_* variables are bundled).
 */
export function brokerAuthHeader(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const token = env.BROKER_AUTH_TOKEN?.trim()
  return token ? `Bearer ${token}` : undefined
}

interface HeaderSink {
  removeHeader(name: string): void
  setHeader(name: string, value: string): void
}

/**
 * Rewrite the Authorization header of a proxied broker request. Whatever
 * the browser sent is dropped first: behind an SSO proxy (oauth2-proxy
 * with pass_authorization_header) that header is the user's ID token,
 * which has no business reaching the broker. Then the server-held read
 * token is set, when configured.
 */
export function applyBrokerAuth(req: HeaderSink, authHeader: string | undefined): void {
  req.removeHeader('authorization')
  if (authHeader) req.setHeader('authorization', authHeader)
}

/** One path segment: unreserved characters plus `:` and `@` (IPv6
 * addresses in /pod/ip/{ip}). No `%`, so no encoded slash, dot or
 * double-encoding can reach the broker, whose router would decode it. */
const SEGMENT = /^[A-Za-z0-9._~:@-]+$/
/** The one POST the UI makes: the seccomp profile export (a read that
 * carries its options in a body). */
const EXPORT_POST = /^\/seccomp\/profiles\/[^/]+\/[^/]+\/[^/]+\/export$/

export type ProxyDecision =
  | { allow: true }
  | { allow: false; status: 400 | 405; reason: string }

/**
 * Whether the /api proxy forwards a request. The proxy holds a broker
 * token, so it only forwards what the UI actually does: GET and HEAD
 * anywhere, and POST only to the seccomp export. Everything else is
 * refused here with 405 and never forwarded. The broker's own scope check
 * stays the real boundary; this keeps the proxy from being a
 * general-purpose authenticated client for anyone who can reach it (and,
 * in `shared` token mode, from writing).
 *
 * `url` is the request URL with or without the /api prefix, query allowed.
 */
export function brokerProxyDecision(method: string | undefined, url: string | undefined): ProxyDecision {
  const raw = (url ?? '').split('?')[0].split('#')[0]
  const path = raw.replace(/^\/api(?=\/|$)/, '') || '/'
  const segments = path.split('/').slice(1)
  const pathOk =
    path.startsWith('/') &&
    !path.includes('\\') &&
    segments.every((s, i) => (s === '' ? i === segments.length - 1 : SEGMENT.test(s) && s !== '.' && s !== '..'))
  if (!pathOk) {
    return { allow: false, status: 400, reason: 'path contains encoded or unsupported characters' }
  }
  const m = (method ?? '').toUpperCase()
  if (m === 'GET' || m === 'HEAD') return { allow: true }
  if (m === 'POST' && EXPORT_POST.test(path)) return { allow: true }
  return { allow: false, status: 405, reason: `${m || 'this method'} is not allowed through the broker proxy` }
}

interface BypassRequest {
  method?: string
  url?: string
}
interface BypassResponse {
  statusCode: number
  setHeader(name: string, value: string): unknown
  end(body?: string): unknown
}

/**
 * vite `bypass` hook: answers a refused request itself and stops it.
 * Returning a string after ending the response is how vite's proxy
 * middleware is told "handled, don't forward" (it checks writableEnded).
 */
export function refuseDisallowed(req: BypassRequest, res: BypassResponse | undefined): string | false | undefined {
  const d = brokerProxyDecision(req.method, req.url)
  if (d.allow) return undefined
  if (!res) return false // websocket upgrade: vite answers 404
  res.statusCode = d.status
  if (d.status === 405) res.setHeader('Allow', 'GET, HEAD, POST')
  res.setHeader('Content-Type', 'text/plain')
  res.end(d.reason)
  return req.url ?? '/'
}

/** The /api → broker proxy shared by the dev server and vite preview. */
export function brokerProxy(env: NodeJS.ProcessEnv = process.env): ProxyOptions {
  const authHeader = brokerAuthHeader(env)
  return {
    target: env.VITE_API_URL || 'http://localhost:9090',
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/api/, ''),
    bypass: (req, res) => refuseDisallowed(req, res),
    configure: (proxy) => {
      proxy.on('proxyReq', (proxyReq, req) => {
        // Second line of defence: never attach the token to a request the
        // allowlist refuses, even if the bypass hook were skipped.
        const ok = brokerProxyDecision(req.method, req.url).allow
        applyBrokerAuth(proxyReq, ok ? authHeader : undefined)
      })
    },
  }
}

export type LlmProxyDecision =
  | { allow: true }
  | { allow: false; status: 404 | 405; reason: string }

/** The llm-bridge's chat route: the one the bridge can require a token on. */
const LLM_CHAT_ROUTE = '/api/chat/stream'

/** The llm-bridge routes the UI calls: the chat stream, and the health check. */
const LLM_ROUTES: Record<string, string> = { [LLM_CHAT_ROUTE]: 'POST', '/health': 'GET' }

/** The bridge path of a proxied request URL, with or without the /llm-api prefix. */
function llmPath(url: string | undefined): string {
  return (url ?? '').split('?')[0].split('#')[0].replace(/^\/llm-api(?=\/|$)/, '') || '/'
}

/**
 * Whether the /llm-api proxy forwards a request. The UI only posts to the
 * chat stream, so nothing else on the bridge (its MCP endpoint, for one) is
 * reachable through the UI's origin.
 */
export function llmProxyDecision(method: string | undefined, url: string | undefined): LlmProxyDecision {
  const want = LLM_ROUTES[llmPath(url)]
  if (!want) return { allow: false, status: 404, reason: 'not an llm-bridge route the UI uses' }
  const m = (method ?? '').toUpperCase()
  if (m === want || (want === 'GET' && m === 'HEAD')) return { allow: true }
  return { allow: false, status: 405, reason: `${m || 'this method'} is not allowed through the llm-bridge proxy` }
}

/**
 * What a chat token may be: printable ASCII with no spaces, at most 1024
 * characters, the same rule the bridge applies (llm-bridge src/index.ts), so
 * both ends accept and refuse the same values. It is narrower than what Node
 * allows in a header value, so a token that passes cannot make setHeader
 * throw, and short enough to leave room for a request's other headers.
 */
const BEARER_TOKEN = /^[\x21-\x7e]{1,1024}$/

/**
 * The Authorization value the /llm-api proxy presents on the llm-bridge's
 * chat route, or undefined when CHAT_AUTH_TOKEN is unset. The bridge, given
 * the same token, refuses a chat request without it. Like BROKER_AUTH_TOKEN
 * it is read on the server at runtime and never reaches the browser bundle.
 *
 * Throws on a token that cannot go in a header, naming the variable and not
 * the value. This runs when the config is evaluated, so the server fails to
 * start; left until the first proxied request, the same value threw inside
 * the proxy's event listener and took the server down for every visitor.
 */
export function chatAuthHeader(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const token = env.CHAT_AUTH_TOKEN?.trim()
  if (!token) return undefined
  if (!BEARER_TOKEN.test(token)) {
    throw new Error(
      'CHAT_AUTH_TOKEN is not usable as a bearer token: it must be printable ASCII with no spaces, ' +
      'at most 1024 characters, and the value set is not. Generate one with: openssl rand -hex 32',
    )
  }
  return `Bearer ${token}`
}

/**
 * Sets the Authorization header of a proxied request, or leaves the request
 * with none when Node refuses the value. Never throws: it is called from the
 * proxy's event listener, where a throw is an uncaught exception that ends
 * the server. chatAuthHeader already refuses such a value at startup; this
 * keeps one bad value from costing more than its own request either way.
 */
export function setAuthorization(req: HeaderSink, value: string): void {
  try {
    req.setHeader('authorization', value)
  } catch {
    req.removeHeader('authorization')
  }
}

/** The /llm-api → llm-bridge proxy shared by the dev server and vite preview. */
export function llmProxy(env: NodeJS.ProcessEnv = process.env): ProxyOptions {
  const authHeader = chatAuthHeader(env)
  return {
    target: env.VITE_LLM_BRIDGE_URL || 'http://localhost:8080',
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/llm-api/, ''),
    bypass: (req, res) => {
      const d = llmProxyDecision(req.method, req.url)
      if (d.allow) {
        // The credentials are rewritten here, on the incoming request, which
        // every proxied request passes through. The proxyReq hook below does
        // the same again, but vite does not call it for a request with an
        // Expect header (curl adds one to a body over 1 kB): left to that
        // hook alone, such a request carried the caller's Authorization to
        // the bridge and no chat token.
        delete req.headers.authorization
        if (authHeader && llmPath(req.url) === LLM_CHAT_ROUTE) req.headers.authorization = authHeader
        return undefined
      }
      if (!res) return false // websocket upgrade: vite answers 404
      res.statusCode = d.status
      res.setHeader('Content-Type', 'text/plain')
      res.end(d.reason)
      return req.url ?? '/'
    },
    configure: (proxy) => {
      proxy.on('proxyReq', (proxyReq, req) => {
        // Behind an SSO proxy the browser's Authorization header is the user's
        // ID token; the bridge does not use it and should not receive it.
        proxyReq.removeHeader('authorization')
        // The server-held chat token goes in its place on the chat route,
        // the only one that takes it, and only on a request the allowlist
        // forwards, even if the bypass hook were skipped.
        const chat = llmPath(req.url) === LLM_CHAT_ROUTE && llmProxyDecision(req.method, req.url).allow
        if (authHeader && chat) setAuthorization(proxyReq, authHeader)
      })
    },
  }
}

/**
 * Host names the server answers, from ALLOWED_HOSTS (comma-separated; the
 * chart sets it from its ingress hosts, SSO hostnames, frontend.allowedHosts
 * and the Service's DNS names). An ingress-style `*.example.com` becomes
 * vite's `.example.com`, which also matches `example.com` itself and
 * subdomains at any depth (a Kubernetes wildcard matches one label only).
 * vite always accepts localhost and IP addresses, so
 * port-forwarding and kubelet probes keep working.
 *
 * Unset, every Host is accepted, as before: the /api proxy then answers any
 * page that rebinds its own name to this server's address (DNS rebinding),
 * with the broker read token attached, so the server warns at startup.
 */
export function allowedHostsFromEnv(env: NodeJS.ProcessEnv = process.env): string[] | true {
  const hosts = (env.ALLOWED_HOSTS ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean)
    .map((h) => (h.startsWith('*.') ? h.slice(1) : h))
  return hosts.length > 0 ? hosts : true
}

const allowedHosts = allowedHostsFromEnv()

const ALLOWED_HOSTS_WARNING =
  'ALLOWED_HOSTS is not set, so this server answers requests for any host name. ' +
  'A web page can then reach the /api proxy, and the broker token it holds, through DNS rebinding. ' +
  'Set ALLOWED_HOSTS to the comma-separated host names users open the UI on (the Helm chart does this ' +
  'when it knows them: frontend.ingress, frontend.sso.hostnames or frontend.allowedHosts).'

/** Warns once when a server starts without a host allowlist; `vite build` stays quiet. */
function allowedHostsWarning(): Plugin {
  return {
    name: 'kguardian:allowed-hosts-warning',
    configureServer(server) {
      if (allowedHosts === true) server.config.logger.warn(ALLOWED_HOSTS_WARNING)
    },
    configurePreviewServer(server) {
      if (allowedHosts === true) server.config.logger.warn(ALLOWED_HOSTS_WARNING)
    },
  }
}

interface MiddlewareRequest {
  method?: string
  url?: string
}

/**
 * Answers `/oauth2/userinfo` with 204 No Content. With SSO on, the gateway
 * routes `/oauth2/*` to oauth2-proxy (the chart's frontend.sso.* templates),
 * so the request never gets here; when it does, nothing is in front of this
 * server and the UI runs in local mode. Without this it fell through to a
 * 404 (the SPA fallback serves HTML requests only), a console error on every
 * page load of an install without SSO.
 */
export function noSsoUserinfo(req: MiddlewareRequest, res: BypassResponse, next: () => void): void {
  const path = (req.url ?? '').split('?')[0]
  const m = (req.method ?? '').toUpperCase()
  if (path !== '/oauth2/userinfo' || (m !== 'GET' && m !== 'HEAD')) return next()
  res.statusCode = 204
  res.setHeader('Cache-Control', 'no-store')
  // The only sign left that /oauth2/* is not routed to oauth2-proxy.
  res.setHeader('X-Kguardian-Sso', 'none')
  res.end()
}

function noSsoUserinfoPlugin(): Plugin {
  return {
    name: 'kguardian:no-sso-userinfo',
    configureServer(server) {
      server.middlewares.use(noSsoUserinfo)
    },
    configurePreviewServer(server) {
      server.middlewares.use(noSsoUserinfo)
    },
  }
}

/**
 * Headers vite preview (the production server) sends. The UI is never meant
 * to be framed. The CSP allows only the app's own scripts, connections and
 * images: a model reply, or anything else, cannot make the browser load an
 * image from another host. Inline style attributes stay allowed because
 * React and React Flow set element styles.
 */
export const SECURITY_HEADERS: Record<string, string> = {
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; '),
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), allowedHostsWarning(), noSsoUserinfoPlugin()],

  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },

  // Development server configuration
  server: {
    allowedHosts,
    proxy: {
      '/api': brokerProxy(),
      '/llm-api': llmProxy(),
    },
  },

  // Production build configuration
  build: {
    // Output directory for production build
    outDir: 'dist',

    // Generate sourcemaps for production debugging (optional, disable for smaller builds)
    sourcemap: false,

    // Target modern browsers for smaller bundles
    target: 'esnext',

    // Optimize chunk splitting
    rollupOptions: {
      output: {
        manualChunks: (id) => {
          if (id.includes('node_modules/react/') || id.includes('node_modules/react-dom/')) {
            return 'react-vendor'
          }
          if (id.includes('node_modules/reactflow/') || id.includes('node_modules/@reactflow/')) {
            return 'react-flow-vendor'
          }
        },
      },
    },

    // Chunk size warning limit (500 KB)
    chunkSizeWarningLimit: 500,

    // Minification
    minify: 'esbuild',

    // Asset optimization
    assetsInlineLimit: 4096, // 4kb - inline assets smaller than this
  },

  // Preview server configuration (for production)
  preview: {
    port: 5173,
    // true, not '0.0.0.0': listen on all addresses of BOTH families.
    // Node then binds the IPv6 unspecified address (accepting IPv4 as
    // v4-mapped) and falls back to IPv4-only on kernels without IPv6 —
    // a literal '0.0.0.0' never accepts connections on the pod's IPv6
    // address, so probes and Service traffic fail on IPv6-only clusters.
    host: true,
    strictPort: true,
    allowedHosts,
    headers: SECURITY_HEADERS,
    proxy: {
      '/api': brokerProxy(),
      '/llm-api': llmProxy(),
    },
  },
})
