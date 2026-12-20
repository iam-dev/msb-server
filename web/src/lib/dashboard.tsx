import { useQuery } from '@tanstack/react-query'
import { createContext, useContext, type AnchorHTMLAttributes } from 'react'
import type { Api, Mode, Overview, Sandbox, Session, Template, Model } from './api'

export const DashboardContext = createContext<{
  api: Api; mode: Mode; user: Session; path: string; navigate: (path: string) => void
} | null>(null)

export function useDashboard() {
  const dashboard = useContext(DashboardContext)
  if (!dashboard) throw new Error('Dashboard is unavailable')
  return dashboard
}

export function useResource<T>(path: string, options: { enabled?: boolean; interval?: number; refetchOnMount?: boolean | 'always' } = {}) {
  const { api } = useDashboard()
  return useQuery({
    queryKey: [path],
    queryFn: ({ signal }) => api.request<T>(path, { signal }),
    enabled: options.enabled,
    refetchInterval: options.interval,
    refetchOnMount: options.refetchOnMount,
  })
}

export function Link({ href = '/', onClick, ...props }: AnchorHTMLAttributes<HTMLAnchorElement>) {
  const { navigate } = useDashboard()
  return <a {...props} href={href} onClick={(event) => {
    onClick?.(event)
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) return
    event.preventDefault()
    navigate(href)
  }} />
}

export function visibleSandboxes(list: Sandbox[], user: Session) {
  return user.admin ? list : list.filter((sandbox) => sandbox.owner === user.id || sandbox.username === user.username)
}

export function granted<T extends Template | Model>(list: T[], user: Session) {
  return user.admin ? list : list.filter((item) =>
    (item.public === undefined && item.users === undefined && item.groups === undefined)
      || item.public || item.users?.includes(user.id) || item.groups?.some((group) => user.groups.includes(group)),
  )
}

export function sandboxAvailability(mode: Mode, overview?: Overview) {
  const inventoryReady = overview?.inventory_trusted === true
  const demo = overview?.runtime === 'demo'
  return { inventoryReady, demo, create: inventoryReady && (demo || mode === 'local') }
}
