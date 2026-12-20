export type Mode = 'server' | 'local'
export type User = { id: string; username: string; admin: boolean; active?: boolean }
export type Session = User & { csrf: string; groups: string[] }
export type Login = { user: User; csrf: string }
export type Group = { id: string; name: string; members?: string[] }
export type Quota = Partial<Record<'count' | 'cpu' | 'memory_mb' | 'disk_mb', number>>
export type TeamQuotas = Record<'users' | 'groups', Record<string, Quota>>
export type Token = {
  id: string; user_id: string; name: string; created_at: number; expires_at: number
  last_used_at: number | null; revoked_at: number | null
}
export type IssuedToken = Token & { token: string }
export type AuditEvent = {
  id?: string | number; time?: string | number; username?: string; actor?: string
  action?: string; target?: string; outcome?: string; detail?: string; [key: string]: unknown
}
export type Overview = {
  runtime: 'demo' | 'microsandbox'
  inventory_trusted?: boolean
  reserved_disk_mb?: number
  gateway: boolean
  running: number
  reserved_cpu: number
  reserved_memory_mb: number
  cpu_percent: number | null
  memory_used_mb: number | null
  memory_total_mb: number | null
  cpu_total: number | null
  refusals: { username: string; reason: string; time: string | number }[]
}
export type AuditRetentionSettings = {
  version: number
  audit_retention_days: number
  gateway_audit_retention_days: number
  audit_retention_locked: boolean
  gateway_audit_retention_locked: boolean
}
export type Settings = Partial<AuditRetentionSettings> & {
  max_sandboxes: number
  max_cpu: number
  max_memory_mb: number
  max_per_user: number
}
export type Rule = { action: 'allow' | 'deny'; host: string; port?: number; protocol?: '' | 'tcp' | 'udp' }
export type PolicyDraft = { name: string; rules: Rule[]; default: 'allow' | 'deny' }
export type Versioned = { id: string; name: string; version: number }
export type Policy = Versioned & PolicyDraft
export type Template = Versioned & {
  image: string; cpu: number; memory_mb: number; policy_id: string
  secret_ids: string[]; models: string[]; users: string[]; groups: string[]
  public: boolean; env: Record<string, string>; disk_mb?: number; command?: string[]
  idle_seconds?: number; lifetime_seconds?: number; allow_broad_internet?: boolean
}
export type Secret = Versioned & { hosts: string[]; env: string }
export type Provider = Versioned & { url: string; enabled: boolean }
export type Model = Versioned & {
  provider_id: string; upstream: string; users: string[]; groups: string[]
  public: boolean; used: number; daily_limit?: number; enforceable?: boolean
  requests_used?: number; request_limit?: number; minimum_output?: number
}
export type Sandbox = {
  id: string; name: string; owner: string; username: string; state: SandboxState
  launch_id?: string | null
  template: string; template_id: string; image: string; model?: string | null
  policy_version?: number; cpu?: number | null; memory_mb?: number | null; outdated: boolean
  external: boolean; quarantined?: boolean; confirmed_stopped?: boolean; rules?: Rule[]; default?: 'allow' | 'deny'; blocked_hosts?: string[]
  provider_block_count?: number
  policy_id?: string; started_at?: number; secret_versions?: Record<string, number>
  generation?: number; launch_network_generation?: number; idle_seconds?: number; lifetime_seconds?: number
  last_admin_access?: { by: string; time: string | number; action: string }
  [key: string]: unknown
}
export type SandboxState = 'running' | 'stopped' | 'starting' | 'stopping' | 'quarantined' | 'external' | 'error' | 'failed' | 'deleting'
export type NewSandbox = {
  name: string; template_id: string; model?: string; cpu?: number; memory_mb?: number
  mounts?: { host: string; guest: string }[]
}
export type GatewayRefusal = { time: number; reason: string }
export type FileEntry = { name: string; size: number; directory: boolean }
export type Image = {
  reference: string; digest: string; size: number; architecture: string
  sandboxes: string[]
  templates?: string[]
}
export type Gateway = {
  healthy: boolean
  models_with_drift?: string[]
  requests: number
  requests_last_minute?: number
  errors: number
  sessions: { id: string; sandbox: string; model: string; used: number }[]
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly batch?: { completed: string[]; affected: string[] },
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

type RequestOptions = {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  json?: unknown
  body?: BodyInit
  response?: 'text' | 'blob'
  signal?: AbortSignal
  csrf?: string
}

const prefix = '/api/v1'
const unauthenticated = new Set(['/status', '/login', '/local/session', '/me'])

export class Api {
  private lifetime = new AbortController()
  private sockets = new Set<WebSocket>()

  constructor(private readonly csrf?: string, private readonly sessionExpired?: () => void) {}

  close() {
    this.lifetime.abort()
    for (const socket of this.sockets) socket.close()
    this.sockets.clear()
  }

  async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    const { method = 'GET', json, body, response, signal, csrf = this.csrf } = options
    const headers = new Headers()
    if (csrf) headers.set('X-CSRF-Token', csrf)
    if (json !== undefined) headers.set('Content-Type', 'application/json')
    const result = await fetch(prefix + path, {
      method,
      headers,
      body: json === undefined ? body : JSON.stringify(json),
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal: signal ? AbortSignal.any([signal, this.lifetime.signal]) : this.lifetime.signal,
    })
    if (!result.ok) {
      if (result.status === 401 && !unauthenticated.has(path)) {
        this.close()
        this.sessionExpired?.()
      }
      const reason = await result.json().catch(() => undefined)
      const batch = Array.isArray(reason?.completed) && Array.isArray(reason?.affected)
        ? { completed: reason.completed, affected: reason.affected }
        : undefined
      throw new ApiError(result.status, reason?.error ?? (result.statusText || 'Request failed'), batch)
    }
    if (response === 'text') return await result.text() as T
    if (response === 'blob') return await result.blob() as T
    const content = await result.text()
    return content ? JSON.parse(content) as T : undefined as T
  }

  terminal(path: string) {
    const url = new URL(prefix + path, window.location.origin)
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
    if (this.lifetime.signal.aborted) return null
    const socket = new WebSocket(url, ['csrf.' + this.csrf])
    this.sockets.add(socket)
    socket.addEventListener('close', () => this.sockets.delete(socket), { once: true })
    return socket
  }
}

export const identifier = (value: string) => encodeURIComponent(value)
export const fileRoute = (sandbox: string, path: string, generation: number, download = false) => {
  const params = new URLSearchParams({ path, generation: String(generation) })
  if (download) params.set('download', 'true')
  return '/sandboxes/' + identifier(sandbox) + '/files?' + params
}
