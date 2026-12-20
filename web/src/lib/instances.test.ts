import { describe, expect, it } from 'vitest'
import { directoryFromFragment, instanceUrl, normalizeInstance } from './instances'

describe('instance directory', () => {
  it('carries only named origins to a different instance', () => {
    const target = { name: 'Team B', origin: 'https://team-b.example' }
    const current = { name: 'Team A', origin: 'https://team-a.example' }
    const url = new URL(instanceUrl(target, [current, target]))
    expect(url.origin).toBe('https://team-b.example')
    expect(url.pathname).toBe('/')
    expect(directoryFromFragment(url.hash)).toEqual([current, target])
    expect(directoryFromFragment('#token=local-session-secret')).toEqual([])
  })

  it('disallows credentials, non-web protocols, and signed URL data in an instance address', () => {
    for (const address of [
      'https://user:password@team.example',
      'https://team.example/?token=private',
      'https://team.example/#private',
      'https://team.example/api',
      'javascript:alert(1)',
      'http://remote.example',
    ]) {
      expect(() => normalizeInstance('Team', address)).toThrow()
    }
    expect(normalizeInstance(' My machine ', 'http://127.0.0.1:8080/')).toEqual({
      name: 'My machine',
      origin: 'http://127.0.0.1:8080',
    })
  })

  it('ignores malformed or unsafe incoming directory records', () => {
    const fragment = new URLSearchParams({
      instances: JSON.stringify([
        { name: 'Team', origin: 'https://team.example', secret: 'private' },
        { name: 'Unsafe', origin: 'javascript:alert(1)' },
      ]),
    })
    expect(directoryFromFragment('#' + fragment)).toEqual([{ name: 'Team', origin: 'https://team.example' }])
    expect(directoryFromFragment('#instances=not-json')).toEqual([])
  })
})
