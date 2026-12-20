import { Check, ChevronsUpDown, Plus, Server, Trash2 } from 'lucide-react'
import { useState } from 'react'
import type { Instance } from '@/lib/instances'
import { normalizeInstance } from '@/lib/instances'
import { Button } from './ui/button'
import { Modal } from './ui/dialog'
import { ErrorMessage } from './ui/display'
import { Field, Input } from './ui/form'

export function InstanceSwitcher({ instances, onChange, onSwitch }: {
  instances: Instance[]; onChange: (instances: Instance[]) => void; onSwitch: (target: Instance) => void
}) {
  const [dialog, setDialog] = useState<'list' | 'add' | null>(null)
  const [name, setName] = useState('')
  const [address, setAddress] = useState('')
  const [error, setError] = useState<unknown>(null)
  const current = instances.find((instance) => instance.origin === location.origin)
  const displayName = current?.name ?? location.hostname
  const reopen = () => { setName(''); setAddress(''); setError(null); setDialog('add') }

  return <>
    <button className="instance-trigger" type="button" aria-label={'Switch instance: ' + displayName + ' ' + location.host} onClick={() => setDialog('list')}>
      <span className="instance-icon"><Server size={15} /></span>
      <span className="instance-copy"><strong>{displayName}</strong><small>{location.host}</small></span>
      <ChevronsUpDown size={15} />
    </button>
    <Modal open={dialog !== null} onOpenChange={(open) => { if (!open) setDialog(null) }}
      title={dialog === 'add' ? 'Add instance' : 'Switch instance'}
      description={dialog === 'add' ? 'Connect to a dashboard at its own origin.' : 'Each instance has its own sign-in.'}
    >
      {dialog === 'add' ? <form className="form-stack" onSubmit={(event) => {
        event.preventDefault()
        try {
          const instance = normalizeInstance(name, address)
          if (instances.length >= 30 && !instances.some((item) => item.origin === instance.origin)) {
            throw new Error('Remove an existing instance before adding another.')
          }
          onChange([...instances.filter((item) => item.origin !== instance.origin), instance])
          setDialog('list')
        } catch (problem) {
          setError(problem)
        }
      }}>
        <Field label="Instance name">{(props) =>
          <Input {...props} required maxLength={64} value={name} onChange={(event) => setName(event.target.value)} />
        }</Field>
        <Field label="Instance address">{(props) =>
          <Input {...props} required type="url" placeholder="https://sandbox.example.com" value={address} onChange={(event) => setAddress(event.target.value)} />
        }</Field>
        <ErrorMessage error={error} />
        <div className="form-footer"><Button type="submit">Save instance</Button></div>
      </form> : <div className="form-stack">
        <div className="instance-list">
          {instances.map((instance) => {
            const active = instance.origin === location.origin
            return <div key={instance.origin} className="instance-option">
              <button type="button" aria-label={instance.name + ' ' + instance.origin} onClick={() => {
                if (active) setDialog(null)
                else onSwitch(instance)
              }}>
                <Server size={16} /><span><strong>{instance.name}</strong><small>{instance.origin}</small></span>{active && <Check size={16} />}
              </button>
              {!active && <Button variant="ghost" size="icon" aria-label={'Remove ' + instance.name} onClick={() =>
                onChange(instances.filter((item) => item.origin !== instance.origin))
              }><Trash2 size={15} /></Button>}
            </div>
          })}
        </div>
        <div className="form-footer"><Button variant="secondary" onClick={reopen}><Plus size={16} /> Add instance</Button></div>
      </div>}
    </Modal>
  </>
}
