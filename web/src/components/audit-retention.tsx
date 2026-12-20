import { History } from 'lucide-react'
import { useRef, useState } from 'react'
import type { AuditRetentionSettings, Settings } from '@/lib/api'
import { Button } from './ui/button'
import { Modal } from './ui/dialog'
import { ErrorMessage, Panel } from './ui/display'
import { Field, Input } from './ui/form'

const maxDays = 4_294_967_295
const fields = [
  {
    key: 'audit_retention_days', lock: 'audit_retention_locked', name: 'General audit retention',
    hint: 'Applies to general audit events and refusals.',
  },
  {
    key: 'gateway_audit_retention_days', lock: 'gateway_audit_retention_locked', name: 'Gateway audit retention',
    hint: 'Applies to gateway calls and settled gateway usage records.',
  },
] as const

type DayField = (typeof fields)[number]['key']
type RetentionUpdate = { version: number } & Partial<Record<DayField, number>>

function hasRetention(settings?: Settings): settings is Settings & AuditRetentionSettings {
  return Boolean(settings && Number.isSafeInteger(settings.version) && fields.every(({ key, lock }) =>
    Number.isInteger(settings[key]) && typeof settings[lock] === 'boolean'))
}

export function AuditRetention({ settings, save, busy, blocked, saving, saved, error, onEdit }: {
  settings?: Settings
  save: (update: RetentionUpdate) => void
  busy: boolean
  blocked: boolean
  saving: boolean
  saved: boolean
  error: unknown
  onEdit?: () => void
}) {
  if (!hasRetention(settings)) return null
  const policy = settings

  return <Panel title="Audit retention" icon={<History size={17} />}
    description="Records older than their retention window are eligible for automatic deletion.">
    <div className="panel-body form-stack">
      <ErrorMessage error={error} />
      {saved && <p className="callout" role="status">Audit retention saved.</p>}
      {!blocked && <RetentionForm
        key={[policy.version, ...fields.flatMap(({ key, lock }) => [policy[key], policy[lock]])].join('/')}
        policy={policy} onEdit={onEdit} save={save} busy={busy} saving={saving} />}
    </div>
  </Panel>
}

function RetentionForm({ policy, onEdit, save, busy, saving }: {
  policy: AuditRetentionSettings; onEdit?: () => void; save: (update: RetentionUpdate) => void
  busy: boolean; saving: boolean
}) {
  const [draft, setDraft] = useState<Partial<Record<DayField, string>>>({})
  const [confirmation, setConfirmation] = useState<RetentionUpdate | null>(null)
  const saveButton = useRef<HTMLButtonElement>(null)
  const changed = fields.filter(({ key, lock }) => !policy[lock] && draft[key] !== undefined && Number(draft[key]) !== policy[key])

  return <>
    <form className="form-stack" aria-label="Audit retention" onSubmit={(event) => {
      event.preventDefault()
      if (busy || changed.length === 0) return
      const update: RetentionUpdate = { version: policy.version }
      for (const { key } of changed) update[key] = Number(draft[key])
      if (changed.some(({ key }) => Number(draft[key]) < policy[key])) setConfirmation(update)
      else save(update)
    }}>
      <div className="form-grid">
        {fields.map(({ key, lock, name, hint }) => <Field key={key} label={`${name} (days)`}
          hint={policy[lock] ? `${hint} Host-managed for this instance.` : hint}>{(props) =>
            <Input {...props} type="number" min={1} max={maxDays} step={1} required disabled={policy[lock] || busy}
              value={draft[key] ?? policy[key]} onChange={(event) => {
                setDraft({ ...draft, [key]: event.target.value })
                onEdit?.()
              }} />
          }</Field>)}
      </div>
      <div className="form-footer">
        <Button ref={saveButton} type="submit" disabled={busy || changed.length === 0}>
          {saving ? 'Saving…' : 'Save audit retention'}
        </Button>
      </div>
    </form>
    <Modal open={confirmation !== null} onOpenChange={(open) => { if (!open) setConfirmation(null) }}
      onCloseAutoFocus={(event) => {
        const button = saveButton.current
        if (button && !button.disabled) {
          event.preventDefault()
          button.focus()
        }
      }}
      title="Shorten audit retention?" description="Shortening a retention window can permanently delete older records.">
      <ul className="list-disc space-y-1 pl-5 text-sm">
        {fields.map(({ key, name }) => {
          const next = confirmation?.[key]
          return next !== undefined && next < policy[key] && <li key={key}>{name} from {policy[key]} to {next} days</li>
        })}
      </ul>
      <div className="form-footer">
        <Button variant="secondary" onClick={() => setConfirmation(null)}>Cancel</Button>
        <Button variant="danger" disabled={!confirmation || busy} onClick={() => {
          if (!confirmation) return
          setConfirmation(null)
          save(confirmation)
        }}>Shorten and save</Button>
      </div>
    </Modal>
  </>
}
