import { Plus, X } from 'lucide-react'
import { useState } from 'react'
import type { Model, NewSandbox, Template } from '@/lib/api'
import { memory, number } from '@/lib/utils'
import { Button } from './ui/button'
import { Field, Input, Select } from './ui/form'

export function SandboxForm({ templates, models, local, busy, onSubmit }: {
  templates: Template[]; models: Model[]; local: boolean; busy?: boolean
  onSubmit: (value: NewSandbox) => void
}) {
  const [name, setName] = useState('')
  const [templateId, setTemplateId] = useState('')
  const [model, setModel] = useState('')
  const [cpu, setCpu] = useState('')
  const [memoryMb, setMemoryMb] = useState('')
  const [mounts, setMounts] = useState<{ host: string; guest: string }[]>([])
  const template = templates.find((item) => item.id === templateId)
  const availableModels = models.filter((item) => template?.models?.includes(item.id))

  return (
    <form className="form-stack" onSubmit={(event) => {
      event.preventDefault()
      if (!name.trim() || !template) return
      onSubmit({
        name: name.trim(), template_id: template.id,
        ...(model ? { model } : {}),
        ...(cpu ? { cpu: Number(cpu) } : {}),
        ...(memoryMb ? { memory_mb: Number(memoryMb) } : {}),
        ...(local && mounts.length ? { mounts: mounts.map(({ host, guest }) => ({ host: host.trim(), guest: guest.trim() })) } : {}),
      })
    }}>
      <Field label="Sandbox name">{(props) =>
        <Input {...props} required maxLength={100} value={name} onChange={(event) => setName(event.target.value)} placeholder="my-workspace" />
      }</Field>
      <Field label="Template" hint={templates.length ? undefined : 'There are no templates available for this account.'}>{(props) =>
        <Select {...props} required value={templateId} onChange={(event) => { setTemplateId(event.target.value); setModel(''); setCpu(''); setMemoryMb('') }}>
          <option value="">Select a template</option>
          {templates.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </Select>
      }</Field>
      {template && <>
        <p className="callout">{number.format(template.cpu)} vCPU · {memory(template.memory_mb)} memory allocated by the template</p>
        <div className="form-grid">
          <Field label="CPU cores">{(props) =>
            <Input {...props} type="number" min={1} max={template.cpu} placeholder={String(template.cpu)}
              value={cpu} onChange={(event) => setCpu(event.target.value)} />
          }</Field>
          <Field label="Memory (MB)">{(props) =>
            <Input {...props} type="number" min={1} max={template.memory_mb} placeholder={String(template.memory_mb)}
              value={memoryMb} onChange={(event) => setMemoryMb(event.target.value)} />
          }</Field>
        </div>
      </>}
      {availableModels.length > 0 && <Field label="Model">{(props) =>
        <Select {...props} value={model} onChange={(event) => setModel(event.target.value)}>
          <option value="">Template default</option>
          {availableModels.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </Select>
      }</Field>}
      {local && <>
        {mounts.map((mount, index) => <div className="mount-row" key={index}>
          <div className="form-grid">
            <Field label={'Host path ' + (index + 1)}>{(props) =>
              <Input {...props} required placeholder="/home/me/project" value={mount.host} onChange={(event) =>
                setMounts(mounts.map((item, position) => position === index ? { ...item, host: event.target.value } : item))}
              />
            }</Field>
            <Field label={'Guest path ' + (index + 1)}>{(props) =>
              <Input {...props} required placeholder="/workspace" value={mount.guest} onChange={(event) =>
                setMounts(mounts.map((item, position) => position === index ? { ...item, guest: event.target.value } : item))}
              />
            }</Field>
          </div>
          <Button variant="ghost" size="icon" aria-label={'Remove mount ' + (index + 1)} onClick={() => setMounts(mounts.filter((_, position) => position !== index))}><X size={15} /></Button>
        </div>)}
        <div><Button variant="secondary" size="sm" onClick={() => setMounts([...mounts, { host: '', guest: '' }])}><Plus size={15} /> Add mount</Button></div>
      </>}
      <div className="form-footer"><Button type="submit" disabled={!templates.length || busy}>{busy ? 'Creating…' : 'Create sandbox'}</Button></div>
    </form>
  )
}
