export type Instance = { name: string; origin: string }

const directoryKey = 'msb-instances'
const loopback = new Set(['localhost', '127.0.0.1', '[::1]'])

export function normalizeInstance(name: string, address: string): Instance {
  const cleanName = name.trim()
  if (!cleanName || cleanName.length > 64) throw new Error('Enter an instance name of 1–64 characters.')
  let url: URL
  try {
    url = new URL(address.trim())
  } catch {
    throw new Error('Enter a complete instance address.')
  }
  const secure = url.protocol === 'https:' || (url.protocol === 'http:' && loopback.has(url.hostname))
  if (!secure || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Use an HTTPS origin or a loopback HTTP address without a path or credentials.')
  }
  return { name: cleanName, origin: url.origin }
}

function normalizeDirectory(encoded: string | null): Instance[] {
  try {
    const data: unknown = JSON.parse(encoded ?? '[]')
    if (!Array.isArray(data)) return []
    return data.slice(0, 30).flatMap((record) => {
      if (typeof record?.name !== 'string' || typeof record?.origin !== 'string') return []
      try {
        return [normalizeInstance(record.name, record.origin)]
      } catch {
        return []
      }
    })
  } catch {
    return []
  }
}

export function instanceUrl(target: Instance, directory: Instance[]) {
  const fragment = new URLSearchParams({ instances: JSON.stringify(directory.map(({ name, origin }) => ({ name, origin }))) })
  return target.origin + '/#' + fragment
}

export function directoryFromFragment(fragment: string): Instance[] {
  return normalizeDirectory(new URLSearchParams(fragment.replace(/^#/, '')).get('instances'))
}

export function startupContext() {
  const { origin, hostname, hash } = location
  const received = directoryFromFragment(hash)
  let stored: Instance[] = []
  try {
    stored = normalizeDirectory(localStorage.getItem(directoryKey))
  } catch {
    // The dashboard still works when browser storage is disabled.
  }
  const known = new Map([...stored, ...received].map((instance) => [instance.origin, instance]))
  if (!known.has(origin)) known.set(origin, { name: loopback.has(hostname) ? 'This machine' : hostname, origin })
  const params = new URLSearchParams(hash.replace(/^#/, ''))
  if (params.has('instances') || params.has('token')) {
    history.replaceState(null, '', location.pathname + location.search)
  }
  return { instances: [...known.values()], launchToken: params.get('token') }
}

export function saveDirectory(instances: Instance[]) {
  try {
    localStorage.setItem(directoryKey, JSON.stringify(instances))
  } catch {
    // The in-memory directory is available for this visit.
  }
}
