import { useState } from 'react'
import { splitList } from '@/lib/utils'
import { Button } from './ui/button'
import { ErrorMessage } from './ui/display'
import { Field, Input, Select, Textarea } from './ui/form'

export type Entry = Record<string, unknown>
export type Option = { value: string; label: string }
export type FormField = {
  key: string
  label: string
  kind?: 'text' | 'url' | 'number' | 'password' | 'select' | 'choices' | 'list' | 'lines' | 'json' | 'check'
  options?: Option[]
  required?: boolean
  default?: string | number | boolean | string[]
  min?: number
  max?: number
  hint?: string
  wide?: boolean
}

function initialValues(fields: FormField[], value: Entry): Entry {
  return Object.fromEntries(fields.map((field) => {
    const current = field.kind === 'password' ? '' : value[field.key] ?? field.default
    switch (field.kind) {
      case 'json': return [field.key, JSON.stringify(current ?? {}, null, 2)]
      case 'list': return [field.key, Array.isArray(current) ? current.join(', ') : '']
      case 'lines': return [field.key, Array.isArray(current) ? current.join('\n') : '']
      case 'choices': return [field.key, Array.isArray(current) ? current : []]
      case 'check': return [field.key, Boolean(current)]
      default: return [field.key, current === undefined ? '' : String(current)]
    }
  }))
}

export function ResourceForm({ fields, value = {}, onSave, onEdit, busy, disabled, requireChanges, submit = 'Save changes' }: {
  fields: FormField[]; value?: Entry; onSave: (value: Entry) => void; onEdit?: () => void
  busy?: boolean; disabled?: boolean; requireChanges?: boolean; submit?: string
}) {
  const [initial] = useState(() => initialValues(fields, value))
  const [values, setValues] = useState(initial)
  const [error, setError] = useState<unknown>(null)
  const unchanged = requireChanges && fields.every(({ key, kind }) => {
    const current = values[key]
    const original = initial[key]
    if (kind === 'number' && current !== '' && original !== '') return Number(current) === Number(original)
    return JSON.stringify(current) === JSON.stringify(original)
  })
  const saveDisabled = disabled || busy || unchanged

  function set(key: string, field: unknown) {
    setValues((current) => ({ ...current, [key]: field }))
    onEdit?.()
  }

  return <form className="form-stack" onSubmit={(event) => {
    event.preventDefault()
    if (saveDisabled) return
    try {
      const result: Entry = {}
      for (const field of fields) {
        const current = values[field.key]
        const text = String(current ?? '')
        switch (field.kind) {
          case 'number':
            if (text !== '') result[field.key] = Number(text)
            break
          case 'check':
          case 'choices':
            result[field.key] = current
            break
          case 'list':
            result[field.key] = splitList(text)
            break
          case 'lines':
            result[field.key] = text.split('\n').map((line) => line.trim()).filter(Boolean)
            break
          case 'json': {
            let parsed: unknown
            try { parsed = JSON.parse(text) } catch { throw new Error(field.label + ' must be valid JSON.') }
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || Object.values(parsed).some((item) => typeof item !== 'string')) {
              throw new Error(field.label + ' must be a JSON object with string values.')
            }
            result[field.key] = parsed
            break
          }
          case 'password':
            if (text) result[field.key] = text
            break
          default:
            if (field.required && !text.trim()) throw new Error('Enter ' + field.label.toLowerCase() + '.')
            result[field.key] = text.trim()
        }
      }
      setError(null)
      onSave(result)
    } catch (problem) {
      setError(problem)
    }
  }}>
    <div className="form-grid">
      {fields.map((field) => {
        const current = values[field.key]
        const value = String(current ?? '')
        const className = field.wide ? 'full-width' : undefined
        if (field.kind === 'check') return <label className="checkbox-field full-width" key={field.key}>
          <input type="checkbox" checked={Boolean(current)} onChange={(event) => set(field.key, event.target.checked)} />
          <span>{field.label}{field.hint && <small>{field.hint}</small>}</span>
        </label>
        if (field.kind === 'choices') return <fieldset className="choice-field full-width" key={field.key}>
          <legend>{field.label}</legend>
          {field.hint && <small>{field.hint}</small>}
          {field.options?.length ? <div className="choice-list">{field.options.map((option) => {
            const selected = current as string[]
            return <label className="checkbox-field" key={option.value}>
              <input type="checkbox" checked={selected.includes(option.value)} onChange={(event) =>
                set(field.key, event.target.checked ? [...selected, option.value] : selected.filter((item) => item !== option.value))
              } />{option.label}
            </label>
          })}</div> : <small>No entries available.</small>}
        </fieldset>
        return <Field key={field.key} label={field.label} hint={field.hint} className={className}>{(props) =>
          field.kind === 'select' ? <Select {...props} required={field.required} value={value}
            onChange={(event) => set(field.key, event.target.value)}>
            <option value="">Select an option</option>
            {field.options?.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </Select> : field.kind === 'json' || field.kind === 'lines' ? <Textarea {...props} rows={4} className="code-input"
            spellCheck={false} value={value} onChange={(event) => set(field.key, event.target.value)} />
            : <Input {...props} type={field.kind === 'password' || field.kind === 'number' || field.kind === 'url' ? field.kind : 'text'}
              required={field.required} min={field.min} max={field.max} autoComplete={field.kind === 'password' ? 'new-password' : undefined}
              value={value} onChange={(event) => set(field.key, event.target.value)}
            />
        }</Field>
      })}
    </div>
    <ErrorMessage error={error} />
    <div className="form-footer"><Button type="submit" disabled={saveDisabled}>{busy ? 'Saving…' : submit}</Button></div>
  </form>
}
