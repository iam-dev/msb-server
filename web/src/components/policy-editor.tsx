import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import type { PolicyDraft, Rule } from '@/lib/api'
import { Button } from './ui/button'
import { ErrorMessage } from './ui/display'
import { Field, Input, Select, Textarea } from './ui/form'

function parsePolicy(input: string): PolicyDraft {
  let value: PolicyDraft
  try {
    value = JSON.parse(input)
  } catch {
    throw new Error('Enter valid JSON.')
  }
  if (!value || typeof value.name !== 'string' || !value.name.trim()
    || !['allow', 'deny'].includes(value.default) || !Array.isArray(value.rules)) {
    throw new Error('A policy needs a name, a default action, and a rules array.')
  }
  for (const [index, rule] of value.rules.entries()) {
    if (!rule || !['allow', 'deny'].includes(rule.action) || typeof rule.host !== 'string' || !rule.host.trim()
      || (rule.port !== undefined && (!Number.isInteger(rule.port) || rule.port < 0 || rule.port > 65535))
      || (rule.protocol !== undefined && !['', 'tcp', 'udp'].includes(rule.protocol))) {
      throw new Error('Rule ' + (index + 1) + ' needs a valid action and destination, with a matching port and protocol.')
    }
  }
  return {
    name: value.name.trim(),
    default: value.default,
    rules: value.rules.map(({ action, host, port, protocol }) => ({
      action, host: host.trim(), ...(port === undefined ? {} : { port }),
      ...(protocol === undefined ? {} : { protocol }),
    })),
  }
}

export function PolicyEditor({ value, onSave, busy }: {
  value: PolicyDraft; onSave: (value: PolicyDraft) => void; busy?: boolean
}) {
  const [draft, setDraft] = useState(value)
  const [raw, setRaw] = useState('')
  const [mode, setMode] = useState<'rules' | 'raw'>('rules')
  const [error, setError] = useState<unknown>(null)

  function view(next: 'rules' | 'raw') {
    if (mode === next) return
    try {
      if (next === 'raw') setRaw(JSON.stringify(draft, null, 2))
      else setDraft(parsePolicy(raw))
      setMode(next)
      setError(null)
    } catch (problem) {
      setError(problem)
    }
  }

  function editRule(index: number, patch: Partial<Rule>) {
    setDraft({ ...draft, rules: draft.rules.map((rule, position) => position === index ? { ...rule, ...patch } : rule) })
  }

  function moveRule(index: number, offset: number) {
    const rules = [...draft.rules]
    const destination = index + offset
    const rule = rules[index]
    rules[index] = rules[destination]
    rules[destination] = rule
    setDraft({ ...draft, rules })
  }

  return (
    <form className="form-stack" onSubmit={(event) => {
      event.preventDefault()
      try {
        const policy = parsePolicy(mode === 'raw' ? raw : JSON.stringify(draft))
        setError(null)
        onSave(policy)
      } catch (problem) {
        setError(problem)
      }
    }}>
      <div className="segmented" aria-label="Policy editor mode" role="group">
        <Button size="sm" variant="ghost" aria-pressed={mode === 'rules'} onClick={() => view('rules')}>Rule editor</Button>
        <Button size="sm" variant="ghost" aria-pressed={mode === 'raw'} onClick={() => view('raw')}>Raw JSON</Button>
      </div>
      {mode === 'raw' ? (
        <Field label="Policy JSON">{(props) =>
          <Textarea {...props} className="code-input" rows={12} spellCheck={false} value={raw} onChange={(event) => setRaw(event.target.value)} />
        }</Field>
      ) : (
        <>
          <div className="form-grid">
            <Field label="Policy name">{(props) =>
              <Input {...props} value={draft.name} required onChange={(event) => setDraft({ ...draft, name: event.target.value })} />
            }</Field>
            <Field label="Default action">{(props) =>
              <Select {...props} value={draft.default} onChange={(event) => setDraft({ ...draft, default: event.target.value as Rule['action'] })}>
                <option value="deny">Deny</option><option value="allow">Allow</option>
              </Select>
            }</Field>
          </div>
          <div className="rules-list">
            {draft.rules.map((rule, index) => (
              <div className="rule-row" key={index}>
                <Field label={'Action ' + (index + 1)}>{(props) =>
                  <Select {...props} value={rule.action} onChange={(event) => editRule(index, { action: event.target.value as Rule['action'] })}>
                    <option value="allow">Allow</option><option value="deny">Deny</option>
                  </Select>
                }</Field>
                <Field label={'Destination ' + (index + 1)}>{(props) =>
                  <Input {...props} placeholder="registry.example.com" value={rule.host} required onChange={(event) => editRule(index, { host: event.target.value })} />
                }</Field>
                <Field label={'Protocol ' + (index + 1)}>{(props) =>
                  <Select {...props} value={rule.protocol ?? ''} onChange={(event) => editRule(index, { protocol: (event.target.value || undefined) as Rule['protocol'] })}>
                    <option value="">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option>
                  </Select>
                }</Field>
                <Field label={'Port ' + (index + 1)}>{(props) =>
                  <Input {...props} type="number" min={0} max={65535} placeholder="Any" value={rule.port ?? ''} onChange={(event) => editRule(index, { port: event.target.value === '' ? undefined : event.target.valueAsNumber })} />
                }</Field>
                <div className="actions rule-actions">
                  <Button variant="ghost" size="icon" aria-label={'Move rule ' + (index + 1) + ' up'} disabled={index === 0} onClick={() => moveRule(index, -1)}><ArrowUp size={15} /></Button>
                  <Button variant="ghost" size="icon" aria-label={'Move rule ' + (index + 1) + ' down'} disabled={index === draft.rules.length - 1} onClick={() => moveRule(index, 1)}><ArrowDown size={15} /></Button>
                  <Button variant="ghost" size="icon" aria-label={'Remove rule ' + (index + 1)} onClick={() => setDraft({ ...draft, rules: draft.rules.filter((_, position) => position !== index) })}><Trash2 size={15} /></Button>
                </div>
              </div>
            ))}
          </div>
          <div>
            <Button size="sm" variant="secondary" onClick={() => setDraft({ ...draft, rules: [...draft.rules, { action: 'allow', host: '', port: 443 }] })}>
              <Plus size={15} /> Add rule
            </Button>
          </div>
        </>
      )}
      <ErrorMessage error={error} />
      <div className="form-footer"><Button type="submit" disabled={busy}>{busy ? 'Saving…' : 'Save policy'}</Button></div>
    </form>
  )
}
