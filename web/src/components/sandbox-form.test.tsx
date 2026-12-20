import { fireEvent, render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { SandboxForm } from './sandbox-form'
import type { Template } from '@/lib/api'

const template: Template = {
  id: 'template-id', name: 'Development', version: 1, image: 'registry.example/dev@sha256:0123',
  cpu: 2, memory_mb: 2048, policy_id: 'p', secret_ids: [], models: ['model-id'],
  users: ['user-id'], groups: [], public: false, env: {},
}

it('submits a trimmed name and the selected granted template identifier', () => {
  const create = vi.fn()
  render(<SandboxForm templates={[template]} models={[]} local={false} onSubmit={create} />)
  fireEvent.change(screen.getByLabelText('Sandbox name'), { target: { value: '  investigation  ' } })
  fireEvent.change(screen.getByLabelText('Template'), { target: { value: 'template-id' } })
  fireEvent.click(screen.getByRole('button', { name: 'Create sandbox' }))
  expect(create).toHaveBeenCalledWith({ name: 'investigation', template_id: 'template-id' })
})

it('sends host and guest mount paths only in local mode', () => {
  const create = vi.fn()
  render(<SandboxForm templates={[template]} models={[]} local onSubmit={create} />)
  fireEvent.change(screen.getByLabelText('Sandbox name'), { target: { value: 'workspace' } })
  fireEvent.change(screen.getByLabelText('Template'), { target: { value: 'template-id' } })
  fireEvent.click(screen.getByRole('button', { name: 'Add mount' }))
  fireEvent.change(screen.getByLabelText('Host path 1'), { target: { value: '/home/user/work' } })
  fireEvent.change(screen.getByLabelText('Guest path 1'), { target: { value: '/workspace' } })
  fireEvent.click(screen.getByRole('button', { name: 'Create sandbox' }))
  expect(create).toHaveBeenCalledWith({
    name: 'workspace', template_id: 'template-id', mounts: [{ host: '/home/user/work', guest: '/workspace' }],
  })
})

it('includes CPU and memory reductions when explicitly chosen', () => {
  const create = vi.fn()
  render(<SandboxForm templates={[template]} models={[]} local={false} onSubmit={create} />)
  fireEvent.change(screen.getByLabelText('Sandbox name'), { target: { value: 'workspace' } })
  fireEvent.change(screen.getByLabelText('Template'), { target: { value: 'template-id' } })
  fireEvent.change(screen.getByLabelText('CPU cores'), { target: { value: '1' } })
  fireEvent.change(screen.getByLabelText('Memory (MB)'), { target: { value: '1024' } })
  fireEvent.click(screen.getByRole('button', { name: 'Create sandbox' }))
  expect(create).toHaveBeenCalledWith({ name: 'workspace', template_id: 'template-id', cpu: 1, memory_mb: 1024 })
})
