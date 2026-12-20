import { fireEvent, render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { PolicyEditor } from './policy-editor'

it('preserves ordered rules and default action across visual and raw editing', () => {
  const save = vi.fn()
  render(<PolicyEditor value={{
    name: 'Workspace',
    default: 'deny',
    rules: [{ action: 'allow', host: 'registry.example', port: 443 }],
  }} onSave={save} />)

  fireEvent.change(screen.getByLabelText('Destination 1'), { target: { value: 'mirror.example' } })
  fireEvent.click(screen.getByRole('button', { name: 'Raw JSON' }))
  const raw = screen.getByLabelText('Policy JSON')
  expect(JSON.parse((raw as HTMLTextAreaElement).value)).toEqual({
    name: 'Workspace',
    default: 'deny',
    rules: [{ action: 'allow', host: 'mirror.example', port: 443 }],
  })
  fireEvent.change(raw, { target: { value: JSON.stringify({
    name: 'Workspace',
    default: 'allow',
    rules: [
      { action: 'deny', host: 'metadata', port: 80 },
      { action: 'allow', host: 'mirror.example', port: 443 },
    ],
  }) } })
  fireEvent.click(screen.getByRole('button', { name: 'Rule editor' }))
  expect(screen.getByLabelText('Destination 1')).toHaveValue('metadata')
  expect(screen.getByLabelText('Destination 2')).toHaveValue('mirror.example')
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }))
  expect(save).toHaveBeenCalledWith({
    name: 'Workspace',
    default: 'allow',
    rules: [
      { action: 'deny', host: 'metadata', port: 80 },
      { action: 'allow', host: 'mirror.example', port: 443 },
    ],
  })
})

it('keeps invalid raw policy text editable and prevents submission', () => {
  const save = vi.fn()
  render(<PolicyEditor value={{ name: 'Workspace', default: 'deny', rules: [] }} onSave={save} />)
  fireEvent.click(screen.getByRole('button', { name: 'Raw JSON' }))
  fireEvent.change(screen.getByLabelText('Policy JSON'), { target: { value: '{"rules":false}' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }))
  expect(screen.getByRole('alert')).toBeVisible()
  expect(screen.getByLabelText('Policy JSON')).toHaveValue('{"rules":false}')
  expect(save).not.toHaveBeenCalled()
})

it('retains the protocol and the omitted port of a stored network rule', () => {
  const save = vi.fn()
  render(<PolicyEditor value={{
    name: 'DNS', default: 'deny', rules: [{ action: 'allow', host: 'resolver.example', protocol: 'udp' }],
  }} onSave={save} />)
  fireEvent.click(screen.getByRole('button', { name: 'Raw JSON' }))
  const raw = screen.getByLabelText('Policy JSON') as HTMLTextAreaElement
  expect(JSON.parse(raw.value).rules).toEqual([{ action: 'allow', host: 'resolver.example', protocol: 'udp' }])
  fireEvent.click(screen.getByRole('button', { name: 'Rule editor' }))
  fireEvent.click(screen.getByRole('button', { name: 'Save policy' }))
  expect(save).toHaveBeenCalledWith({ name: 'DNS', default: 'deny', rules: [{ action: 'allow', host: 'resolver.example', protocol: 'udp' }] })
})
