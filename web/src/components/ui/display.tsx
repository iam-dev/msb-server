import { AlertCircle, Inbox, LoaderCircle } from 'lucide-react'
import type { ComponentProps, ReactNode } from 'react'
import { cn } from '@/lib/utils'
import { Button } from './button'

export function Badge({ className, tone = 'neutral', ...props }: ComponentProps<'span'> & { tone?: 'neutral' | 'green' | 'amber' | 'red' }) {
  return <span className={cn('badge', 'badge-' + tone, className)} {...props} />
}

export function ErrorMessage({ error, retry }: { error: unknown; retry?: () => void }) {
  if (!error) return null
  return <div className="error-message" role="alert">
    <AlertCircle size={17} />
    <span>{error instanceof Error ? error.message : String(error)}</span>
    {retry && <Button variant="secondary" size="sm" onClick={retry}>Retry</Button>}
  </div>
}

export function Loading({ children = 'Loading…' }: { children?: ReactNode }) {
  return <div className="empty-state" role="status"><LoaderCircle className="spinner" size={20} /><span>{children}</span></div>
}

export function Empty({ title, description, action }: { title: string; description?: string; action?: ReactNode }) {
  return <div className="empty-state">
    <span className="empty-icon"><Inbox size={20} /></span>
    <strong>{title}</strong>
    {description && <span>{description}</span>}
    {action}
  </div>
}

export function Panel({
  title, icon, description, action, children, className,
}: {
  title: string; icon?: ReactNode; description?: string; action?: ReactNode; children: ReactNode; className?: string
}) {
  return <section className={cn('panel', className)}>
    <header className="panel-heading">
      <div>
        <h2>{icon}{title}</h2>
        {description && <p>{description}</p>}
      </div>
      {action}
    </header>
    {children}
  </section>
}

export function PageHeading({ title, description, actions }: { title: string; description: string; actions?: ReactNode }) {
  return <header className="page-heading">
    <div><h1>{title}</h1><p>{description}</p></div>
    {actions && <div className="actions">{actions}</div>}
  </header>
}
