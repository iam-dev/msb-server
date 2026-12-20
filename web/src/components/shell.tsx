import { Command } from 'cmdk'
import {
  Activity, Box, Boxes, ChevronRight, CircuitBoard, ClipboardList, Code2, Cpu, Database,
  KeyRound, LayoutDashboard, LogOut, Menu, Moon, Search, Settings2, ShieldCheck, Sun, Users, X,
  type LucideIcon,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import type { Instance } from '@/lib/instances'
import { Link, useDashboard } from '@/lib/dashboard'
import { cn } from '@/lib/utils'
import { ApiTokens } from '@/pages/administration'
import { InstanceSwitcher } from './instance-switcher'
import { Button } from './ui/button'
import { Modal } from './ui/dialog'

type NavItem = { label: string; path: string; icon: LucideIcon; admin?: true; serverOnly?: true }
export const pages: NavItem[] = [
  { label: 'Overview', path: '/', icon: LayoutDashboard },
  { label: 'Sandboxes', path: '/sandboxes', icon: Boxes },
  { label: 'Images', path: '/images', icon: Database },
  { label: 'Models', path: '/models', icon: Cpu },
  { label: 'Gateway', path: '/gateway', icon: Activity, admin: true },
  { label: 'Templates', path: '/templates', icon: Code2, admin: true },
  { label: 'Policies', path: '/policies', icon: ShieldCheck, admin: true },
  { label: 'Secrets', path: '/secrets', icon: KeyRound, admin: true },
  { label: 'Users', path: '/users', icon: Users, admin: true, serverOnly: true },
  { label: 'Audit', path: '/audit', icon: ClipboardList, admin: true },
  { label: 'Settings', path: '/settings', icon: Settings2, admin: true },
]

export const findPage = (path: string) => pages.find((item) =>
  item.path === path || (item.path !== '/' && path.startsWith(item.path + '/')),
)

export function Brand() {
  return <div className="brand">
    <span className="brand-mark"><Box size={20} strokeWidth={2} /></span>
    <span>msb<span className="brand-divider">/</span>server</span>
  </div>
}

export function useTheme() {
  const [light, setLight] = useState(() => {
    try { return localStorage.getItem('msb-theme') === 'light' } catch { return false }
  })
  useEffect(() => {
    document.documentElement.classList.toggle('dark', !light)
    try { localStorage.setItem('msb-theme', light ? 'light' : 'dark') } catch { /* browser storage is optional */ }
  }, [light])
  return { light, toggleTheme: () => setLight((value) => !value) }
}

export function ThemeButton({ light, toggleTheme }: ReturnType<typeof useTheme>) {
  return <Button variant="ghost" size="icon" aria-label={light ? 'Enable dark mode' : 'Enable light mode'} onClick={toggleTheme}>
    {light ? <Moon size={17} /> : <Sun size={17} />}
  </Button>
}

export function Shell({ children, instances, onChange, onSwitch, logout, theme }: {
  children: ReactNode; instances: Instance[]; onChange: (instances: Instance[]) => void
  onSwitch: (target: Instance) => void; logout: () => void; theme: ReturnType<typeof useTheme>
}) {
  const { mode, user, path, navigate } = useDashboard()
  const [palette, setPalette] = useState(false)
  const [mobile, setMobile] = useState(false)
  const [tokensOpen, setTokensOpen] = useState(false)
  const available = pages.filter((item) => (!item.admin || user.admin) && (!item.serverOnly || mode === 'server'))
  const active = findPage(path)

  useEffect(() => {
    function keyboard(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPalette((open) => !open)
      }
      if (event.key === 'Escape') setMobile(false)
    }
    window.addEventListener('keydown', keyboard)
    return () => window.removeEventListener('keydown', keyboard)
  }, [])

  const menu = (items: NavItem[]) => items.map(({ path: target, label, icon: Icon }) =>
    <Link key={target} href={target} aria-current={active?.path === target ? 'page' : undefined}
      className={cn('nav-link', active?.path === target && 'nav-link-current')} onClick={() => setMobile(false)}>
      <Icon size={17} /><span>{label}</span>
    </Link>,
  )

  return (
    <div className="shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      {mobile && <button className="mobile-backdrop" type="button" aria-label="Close navigation" onClick={() => setMobile(false)} />}
      <aside className={cn('sidebar', mobile && 'sidebar-open')}>
        <div className="sidebar-brand">
          <Brand />
          <Button className="close-mobile" variant="ghost" size="icon" aria-label="Close menu" onClick={() => setMobile(false)}><X size={18} /></Button>
        </div>
        <div className="sidebar-instance"><InstanceSwitcher instances={instances} onChange={onChange} onSwitch={onSwitch} /></div>
        <nav className="navigation" aria-label="Dashboard">
          <div className="nav-section"><span>{mode === 'local' ? 'Local workspace' : 'Workspace'}</span>{menu(available.filter((item) => !item.admin))}</div>
          {user.admin && <div className="nav-section"><span>Administration</span>{menu(available.filter((item) => item.admin))}</div>}
        </nav>
        <div className="sidebar-footer">
          <div className="profile">
            <span className="avatar" aria-hidden="true">{user.username.slice(0, 2).toUpperCase()}</span>
            <span className="profile-copy"><strong>{user.username}</strong><small>{mode === 'local' ? 'Local session' : user.admin ? 'Administrator' : 'Member'}</small></span>
            {mode === 'server' && !user.admin && <Button aria-label="Personal API tokens" variant="ghost" size="icon"
              onClick={() => { setMobile(false); setTokensOpen(true) }}><KeyRound size={15} /></Button>}
            <Button aria-label="Sign out" variant="ghost" size="icon" onClick={logout}><LogOut size={15} /></Button>
          </div>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="topbar-main">
            <Button className="open-mobile" variant="ghost" size="icon" aria-label="Open menu" onClick={() => setMobile(true)}><Menu size={19} /></Button>
            <div className="breadcrumb"><CircuitBoard size={16} /><span>Control plane</span><ChevronRight size={13} /><strong>{active?.label ?? 'Dashboard'}</strong></div>
          </div>
          <div className="topbar-tools">
            <Button className="search-trigger" variant="secondary" size="sm" onClick={() => setPalette(true)} aria-keyshortcuts="Control+k Meta+k">
              <Search size={16} /><span className="search-label">Search pages</span><kbd aria-hidden="true">Ctrl K</kbd>
            </Button>
            <ThemeButton {...theme} />
          </div>
        </header>
        <main className="content" id="main-content" tabIndex={-1}>{children}</main>
      </div>

      <Modal open={tokensOpen} onOpenChange={setTokensOpen} title="Personal API tokens" description="Manage credentials for your account on this instance.">
        {tokensOpen && <ApiTokens />}
      </Modal>

      <Modal open={palette} onOpenChange={setPalette} title="Command palette" description="Search for a dashboard page.">
        <Command className="command-palette" label="Search pages">
          <Command.Input className="field command-input" placeholder="Find a page…" />
          <Command.List className="command-list">
            <Command.Empty className="empty-state">No matching pages.</Command.Empty>
            {available.map(({ path: target, label, icon: Icon }) =>
              <Command.Item key={target} value={label} onSelect={() => { navigate(target); setPalette(false) }}><Icon size={17} />{label}</Command.Item>,
            )}
          </Command.List>
        </Command>
      </Modal>
    </div>
  )
}
