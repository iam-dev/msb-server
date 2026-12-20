import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ArrowRight, Box, CircuitBoard, Layers3, ShieldCheck } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Api, ApiError, type Login, type Mode, type Session } from '@/lib/api'
import { DashboardContext, Link } from '@/lib/dashboard'
import { instanceUrl, saveDirectory, startupContext, type Instance } from '@/lib/instances'
import { InstanceSwitcher } from '@/components/instance-switcher'
import { Brand, findPage, Shell, ThemeButton, useTheme } from '@/components/shell'
import { Button } from '@/components/ui/button'
import { Empty, ErrorMessage, Loading } from '@/components/ui/display'
import { Field, Input } from '@/components/ui/form'
import { Audit, Settings, Users } from '@/pages/administration'
import { Images } from '@/pages/images'
import { Overview } from '@/pages/overview'
import { Policies } from '@/pages/policies'
import { Gateway, Models, Secrets, Templates } from '@/pages/resources'
import { SandboxDetail, Sandboxes } from '@/pages/sandboxes'

const start = startupContext()
const currentPath = () => location.pathname.replace(/\/$/, '') + location.search || '/'
const publicApi = new Api()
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
  const theme = useTheme()
  const clearSession = useCallback(() => {
    void client.cancelQueries()
    client.clear()
    setSession(null)
  }, [client])
  const api = useMemo(() => new Api(session?.csrf, clearSession), [session?.csrf, clearSession])

  useEffect(() => () => api.close(), [api])
  useEffect(() => {
    const pop = () => setPath(currentPath())
    window.addEventListener('popstate', pop)
    return () => window.removeEventListener('popstate', pop)
  }, [])
  useEffect(() => saveDirectory(instances), [instances])

  async function connect() {
    setBooting(true)
    setAuthenticationError(null)
    try {
      const status = await publicApi.request<{ mode: Mode }>('/status')
      setMode(status.mode)
      if (status.mode === 'local' && launchToken.current) {
        const token = launchToken.current
        launchToken.current = null
        await publicApi.request<Login>('/local/session', { method: 'POST', json: { token } })
      }
      setSession(await publicApi.request<Session>('/me'))
    } catch (problem) {
      if (!(problem instanceof ApiError && problem.status === 401)) setAuthenticationError(problem)
    } finally {
      setBooting(false)
    }
  }

  useEffect(() => { void connect() }, [])

  const switchProps = {
    instances,
    onChange: setInstances,
    onSwitch: (target: Instance) => {
      publicApi.close()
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
      await publicApi.request<Login>('/login', { method: 'POST', json: { username, password } })
      setSession(await publicApi.request<Session>('/me'))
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
    case '/images': return <Images />
    case '/models': return <Models />
    case '/gateway': return <Gateway />
    case '/templates': return <Templates />
    case '/policies': return <Policies />
    case '/secrets': return <Secrets />
    case '/users': return <Users />
    case '/audit': return <Audit />
    case '/settings': return <Settings />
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
