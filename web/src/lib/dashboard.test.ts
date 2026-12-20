import { expect, it } from 'vitest'
import type { Model } from './api'
import { granted } from './dashboard'

it('uses the server-filtered model projection for members', () => {
  const projected = { id: 'm', name: 'Available model', version: 1, used: 0, daily_limit: 0 } as Model
  expect(granted([projected], { id: 'abc', username: 'member', admin: false, csrf: 'session', groups: [] }))
    .toEqual([projected])
})
