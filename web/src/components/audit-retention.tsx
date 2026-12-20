import { useMutation } from '@tanstack/react-query'
import { History } from 'lucide-react'
import { useRef, useState } from 'react'
import { ApiError, type AuditRetentionSettings, type Settings } from '@/lib/api'
import { Button } from './ui/button'
import { Modal } from './ui/dialog'
import { ErrorMessage, Loading, Panel } from './ui/display'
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
type Refresh = { status: 'pending' | 'done' } | { status: 'failed'; error: unknown }

function hasRetention(settings?: Settings): settings is Settings & AuditRetentionSettings {
  return Boolean(settings && Number.isSafeInteger(settings.version) && fields.every(({ key, lock }) =>
    Number.isInteger(settings[key]) && typeof settings[lock] === 'boolean'))
}

function isConflict(error: unknown) {
  return error instanceof ApiError && error.status === 409
}

export function AuditRetention({ settings, save, refresh }: {
  settings?: Settings
  save: (update: RetentionUpdate) => Promise<void>
  refresh: () => Promise<unknown>
}) {
  const [reload, setReload] = useState<Refresh>()
  const [resetCount, setResetCount] = useState(0)

  async function reloadSettings() {
    setReload({ status: 'pending' })
    try {
      await refresh()
      setReload({ status: 'done' })
    } catch (error) {
      setReload({ status: 'failed', error })
    }
  }

  const mutation = useMutation({
    mutationFn: save,
    scope: { id: '/settings' },
    onMutate: () => setReload(undefined),
    onError: (error) => {
      if (!isConflict(error)) return
      setResetCount((count) => count + 1)
      return reloadSettings()
    },
  })
  const policy = hasRetention(settings) ? settings : undefined
  if (!policy && !reload) return null

  return <Panel title="Audit retention" icon={<History size={17} />}
    description="Records older than their retention window are eligible for automatic deletion.">
    <div className="panel-body form-stack">
      {reload?.status === 'pending' ? <Loading>Reloading audit retention…</Loading> : reload &&
        <p className="callout" role="status">Settings changed since you viewed them. Your audit retention edits were discarded.</p>}
      {reload?.status === 'failed' && <ErrorMessage error={reload.error} retry={() => void reloadSettings()} />}
      {!isConflict(mutation.error) && <ErrorMessage error={mutation.error} />}
      {mutation.isSuccess && <p className="callout" role="status">Audit retention saved.</p>}
      {policy && (!reload || reload.status === 'done') && <RetentionForm
        key={[resetCount, policy.version, ...fields.flatMap(({ key, lock }) => [policy[key], policy[lock]])].join('/')}
        policy={policy} onEdit={mutation.reset} save={mutation.mutate} saving={mutation.isPending} />}
    </div>
  </Panel>
}

function RetentionForm({ policy, onEdit, save, saving }: {
  policy: AuditRetentionSettings; onEdit: () => void; save: (update: RetentionUpdate) => void; saving: boolean
}) {
  const [draft, setDraft] = useState<Partial<Record<DayField, string>>>({})
  const [confirmation, setConfirmation] = useState<RetentionUpdate | null>(null)
  const saveButton = useRef<HTMLButtonElement>(null)
  const changed = fields.filter(({ key, lock }) => !policy[lock] && draft[key] !== undefined && Number(draft[key]) !== policy[key])

  return <>
    <form className="form-stack" aria-label="Audit retention" onSubmit={(event) => {
      event.preventDefault()
      if (saving || changed.length === 0) return
      const update: RetentionUpdate = { version: policy.version }
      for (const { key } of changed) update[key] = Number(draft[key])
      if (changed.some(({ key }) => Number(draft[key]) < policy[key])) setConfirmation(update)
      else save(update)
    }}>
      <div className="form-grid">
        {fields.map(({ key, lock, name, hint }) => <Field key={key} label={`${name} (days)`}
          hint={policy[lock] ? `${hint} Host-managed for this instance.` : hint}>{(props) =>
            <Input {...props} type="number" min={1} max={maxDays} step={1} required disabled={policy[lock] || saving}
              value={draft[key] ?? policy[key]} onChange={(event) => {
                setDraft({ ...draft, [key]: event.target.value })
                onEdit()
              }} />
          }</Field>)}
      </div>
      <div className="form-footer">
        <Button ref={saveButton} type="submit" disabled={saving || changed.length === 0}>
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
        <Button variant="danger" disabled={!confirmation || saving} onClick={() => {
          if (!confirmation) return
          setConfirmation(null)
          save(confirmation)
        }}>Shorten and save</Button>
      </div>
    </Modal>
  </>
}
