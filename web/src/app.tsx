import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ArrowRight, Box, CircuitBoard, Layers3, ShieldCheck } from 'lucide-react'
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Api, ApiError, type Login, type Mode, type Session } from '@/lib/api'
import { DashboardContext, Link } from '@/lib/dashboard'
import { instanceUrl, saveDirectory, startupContext, type Instance } from '@/lib/instances'
import { InstanceSwitcher } from '@/components/instance-switcher'
import { Brand, findPage, Shell, ThemeButton, useTheme } from '@/components/shell'
import { Button } from '@/components/ui/button'
import { Empty, ErrorMessage, Loading } from '@/components/ui/display'
import { Field, Input } from '@/components/ui/form'
import { Users } from '@/pages/administration'
import { Audit } from '@/pages/audit'
import { Overview } from '@/pages/overview'
import { Policies } from '@/pages/policies'
import { Gateway, Models, Secrets, Templates } from '@/pages/resources'
import { SandboxDetail, Sandboxes } from '@/pages/sandboxes'

const Images = lazy(() => import('@/pages/images'))
const Settings = lazy(() => import('@/pages/settings'))
const start = startupContext()
const currentPath = () => location.pathname.replace(/\/$/, '') + location.search || '/'
window.addEventListener("pageshow", (event) => { if (event.persisted) location.reload() })

function App() {
  const [instances, setInstances] = useState(start.instances)
  const [mode, setMode] = useState<Mode>()
  const [session, setSession] = useState<Session | null>(null)
  const [booting, setBooting] = useState(true)
  const [switching, setSwitching] = useState(false)
  const [authenticationError, setAuthenticationError] = useState<unknown>(null)
  const [path, setPath] = useState(currentPath)
  const [client] = useState(() => new QueryClient({
    defaultOptions: { queries: {
      staleTime: 5000,
      retry: (count, error) => count < 1 && (!(error instanceof ApiError) || error.status >= 500),
    }, mutations: { gcTime: 0 } },
  }))
  const launchToken = useRef(start.launchToken)
  const authApi = useRef(new Api())
  const activeApi = useRef<Api | null>(null)
  const sessionChannel = useRef<BroadcastChannel | null>(null)
  const theme = useTheme()
  const clearSession = useCallback(() => {
    activeApi.current?.close()
    void client.cancelQueries()
    client.clear()
    setSession(null)
  }, [client])
  const api = useMemo(() => {
    const scoped = new Api(session?.csrf, () => {
      if (activeApi.current === scoped) clearSession()
    })
    return scoped
  }, [session?.csrf, clearSession])

  useEffect(() => {
    activeApi.current = api
    return () => api.close()
  }, [api])
  useEffect(() => {
    const pop = () => setPath(currentPath())
    window.addEventListener('popstate', pop)
    return () => window.removeEventListener('popstate', pop)
  }, [])
  useEffect(() => saveDirectory(instances), [instances])

  async function connect(restoreSession = true) {
    const request = authApi.current
    setBooting(true)
    setAuthenticationError(null)
    try {
      const status = await request.request<{ mode: Mode }>('/status')
      if (authApi.current !== request) return
      setMode(status.mode)
      if (!restoreSession) return
      let login: Login | undefined
      if (status.mode === 'local' && launchToken.current) {
        const token = launchToken.current
        launchToken.current = null
        login = await request.request<Login>('/local/session', { method: 'POST', json: { token } })
        if (authApi.current !== request) return
        sessionChannel.current?.postMessage('changed')
      }
      const account = await request.request<Session>('/me', { csrf: login?.csrf })
      if (authApi.current === request) setSession(account)
    } catch (problem) {
      if (authApi.current === request && !(problem instanceof ApiError && problem.status === 401)) {
        setAuthenticationError(problem)
      }
    } finally {
      if (authApi.current === request) setBooting(false)
    }
  }

  useEffect(() => {
    const channel = new BroadcastChannel('msb-session')
    sessionChannel.current = channel
    channel.onmessage = ({ data }) => {
      if (data !== 'changed') return
      authApi.current.close()
      authApi.current = new Api()
      clearSession()
      void connect(false)
    }
    void connect()
    return () => channel.close()
  }, [clearSession])

  const switchProps = {
    instances,
    onChange: setInstances,
    onSwitch: (target: Instance) => {
      authApi.current.close()
      api.close()
      clearSession()
      setSwitching(true)
      location.assign(instanceUrl(target, instances))
    },
  }

  function navigate(target: string) {
    if (target === path) return
    history.pushState(null, '', target)
    setPath(target)
    if (target.split('?')[0] !== path.split('?')[0]) window.scrollTo({ top: 0 })
  }

  async function logout() {
    setAuthenticationError(null)
    try {
      await api.request('/logout', { method: 'POST' })
      sessionChannel.current?.postMessage('changed')
      clearSession()
    } catch (problem) {
      if (!(problem instanceof ApiError && problem.status === 401)) setAuthenticationError(problem)
    }
  }

  if (booting || switching) return <div className="boot-screen"><Brand /><Loading>{switching ? 'Switching instance…' : 'Connecting to the instance…'}</Loading></div>
  if (!session || !mode) return <SignIn mode={mode} theme={theme} switchProps={switchProps}
    error={authenticationError} onRetry={() => void connect()}
    onLogin={async (username, password) => {
      setAuthenticationError(null)
      const request = authApi.current
      const login = await request.request<Login>('/login', { method: 'POST', json: { username, password } })
      if (authApi.current !== request) return
      sessionChannel.current?.postMessage('changed')
      const account = await request.request<Session>('/me', { csrf: login.csrf })
      if (authApi.current === request) setSession(account)
    }} />

  return <QueryClientProvider client={client}>
    <DashboardContext.Provider value={{ mode, user: session, api, navigate, path }}>
      <Shell {...switchProps} logout={() => void logout()} theme={theme}>
        <ErrorMessage error={authenticationError} />
        <View path={path} user={session} mode={mode} />
      </Shell>
    </DashboardContext.Provider>
  </QueryClientProvider>
}

function View({ path, user, mode }: { path: string; user: Session; mode: Mode }) {
  const pathname = path.split('?')[0] || '/'
  const entry = findPage(pathname)
  if (!entry || (entry.admin && !user.admin) || (entry.serverOnly && mode === 'local')) {
    return <Empty title="Page unavailable" action={<Button asChild variant="secondary"><Link href="/">Back to overview</Link></Button>} />
  }
  switch (entry.path) {
    case '/': return <Overview />
    case '/sandboxes': {
      const encoded = pathname.slice('/sandboxes/'.length)
      try {
        return encoded ? <SandboxDetail key={encoded} id={decodeURIComponent(encoded)} /> : <Sandboxes />
      } catch {
        return <Empty title="Sandbox unavailable" />
      }
    }
    case '/images': return <Suspense fallback={<Loading />}><Images /></Suspense>
    case '/models': return <Models />
    case '/gateway': return <Gateway />
    case '/templates': return <Templates />
    case '/policies': return <Policies />
    case '/secrets': return <Secrets />
    case '/users': return <Users />
    case '/audit': return <Audit />
    case '/settings': return <Suspense fallback={<Loading />}><Settings /></Suspense>
    default: return <Empty title="Page unavailable" />
  }
}

function SignIn({ mode, error, onRetry, onLogin, switchProps, theme }: {
  mode?: Mode; error: unknown; onRetry: () => void
  onLogin: (username: string, password: string) => Promise<void>
  switchProps: Parameters<typeof InstanceSwitcher>[0]; theme: ReturnType<typeof useTheme>
}) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [failure, setFailure] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  return <div className="signin-layout">
    <header className="signin-header"><Brand /><ThemeButton {...theme} /></header>
    <main className="signin-main">
      <section className="signin-content">
        <InstanceSwitcher {...switchProps} />
        <span className="signin-icon"><Box size={24} /></span>
        <h1>{mode === 'server' ? 'Sign in' : mode === 'local' ? 'Open local session' : 'Instance unavailable'}</h1>
        <p>{mode === 'server' ? 'Sign in to manage sandboxes on this instance.'
          : mode === 'local' ? 'Open the dashboard from the msb-server local command to establish a session.'
          : 'Check the instance address and whether the server is running.'}</p>
        <ErrorMessage error={failure || error} />
        {mode === 'server' ? <form className="form-stack" onSubmit={(event) => {
          event.preventDefault()
          setFailure(null)
          setBusy(true)
          void onLogin(username.trim(), password).catch(setFailure).finally(() => { setBusy(false); setPassword('') })
        }}>
          <Field label="Username">{(props) =>
            <Input {...props} required autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} />
          }</Field>
          <Field label="Password">{(props) =>
            <Input {...props} type="password" required autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} />
          }</Field>
          <Button type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}<ArrowRight size={16} /></Button>
        </form> : <Button variant="secondary" onClick={onRetry}>Retry connection</Button>}
      </section>
      <aside className="signin-art" aria-hidden="true">
        <div className="signin-circuit"><i /><i /><i /><i /><span><Box size={66} strokeWidth={0.85} /></span></div>
        <div className="signin-orbit orbit-top"><CircuitBoard size={25} /></div>
        <div className="signin-orbit orbit-left"><Layers3 size={25} /></div>
        <div className="signin-orbit orbit-right"><ShieldCheck size={25} /></div>
      </aside>
    </main>
  </div>
}

export default App
