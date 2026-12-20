import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowUp, Download, File, FilePenLine, Folder, Trash2, Upload } from 'lucide-react'
import { useRef, useState } from 'react'
import { fileRoute, type FileEntry } from '@/lib/api'
import { useDashboard, useResource } from '@/lib/dashboard'
import { bytes } from '@/lib/utils'
import { Button } from './ui/button'
import { Modal } from './ui/dialog'
import { Empty, ErrorMessage, Loading, Panel } from './ui/display'
import { Field, Textarea } from './ui/form'

function exportFile(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = name
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 30000)
}

export function SandboxFiles({ sandbox, writable }: { sandbox: string; writable: boolean }) {
  const { api } = useDashboard()
  const cache = useQueryClient()
  const uploadField = useRef<HTMLInputElement>(null)
  const [path, setPath] = useState('/')
  const [editing, setEditing] = useState<{ path: string; content: string } | null>(null)
  const [deleting, setDeleting] = useState<string | null>(null)
  const endpoint = fileRoute(sandbox, path)
  const list = useResource<FileEntry[]>(endpoint)
  const child = (name: string) => path === '/' ? '/' + name : path + '/' + name
  const getFile = (name: string) => api.request<Blob>(fileRoute(sandbox, child(name), true), { response: 'blob' })
  const download = useMutation({ mutationFn: async (name: string) => exportFile(await getFile(name), name) })
  const edit = useMutation({
    mutationFn: async (name: string) => {
      const file = await getFile(name)
      if (file.size > 2 * 1024 * 1024) throw new Error('The editor supports text files up to 2 MB.')
      let content: string
      try {
        content = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
      } catch {
        throw new Error('The editor supports UTF-8 text files.')
      }
      if (content.includes('\0')) throw new Error('The editor supports UTF-8 text files.')
      setEditing({ path: child(name), content })
    },
  })
  const save = useMutation({
    mutationFn: ({ target, body }: { target: string; body: BodyInit }) =>
      api.request(fileRoute(sandbox, target), { method: 'PUT', body }),
    onSuccess: () => { setEditing(null); void cache.invalidateQueries({ queryKey: [endpoint] }) },
  })
  const remove = useMutation({
    mutationFn: (target: string) => api.request(fileRoute(sandbox, target), { method: 'DELETE' }),
    onSuccess: () => { setDeleting(null); void cache.invalidateQueries({ queryKey: [endpoint] }) },
  })

  return <Panel title="Files" icon={<Folder size={17} />} action={writable &&
    <Button size="sm" variant="secondary" onClick={() => uploadField.current?.click()} disabled={save.isPending}>
      <Upload size={15} /> Upload file
    </Button>}>
    {writable && <input type="file" hidden ref={uploadField} aria-label="Choose a file to upload" onChange={(event) => {
      const file = event.target.files?.[0]
      if (file) save.mutate({ target: child(file.name), body: file })
      event.target.value = ''
    }} />}
    <div className="file-browser-header">
      <Button variant="ghost" size="icon" aria-label="Parent directory" disabled={path === '/'} onClick={() => setPath(path.slice(0, path.lastIndexOf('/')) || '/')}><ArrowUp size={16} /></Button>
      <code>{path}</code>
    </div>
    <ErrorMessage error={list.error || download.error || edit.error || (!editing && save.error)} />
    {list.isPending ? <Loading /> : list.data?.length ?
      <ul className="file-list">{list.data.map((entry) => <li key={entry.name}>
        {entry.directory ? <button className="file-name" onClick={() => setPath(child(entry.name))}><Folder size={17} />{entry.name}</button>
          : <span className="file-name"><File size={17} />{entry.name}</span>}
        <code>{entry.directory ? 'Directory' : bytes(entry.size)}</code>
        <div className="actions">
          {!entry.directory && <Button size="icon" variant="ghost" aria-label={'Download ' + entry.name} onClick={() => download.mutate(entry.name)}><Download size={15} /></Button>}
          {writable && !entry.directory && <Button size="icon" variant="ghost" aria-label={'Edit ' + entry.name} onClick={() => edit.mutate(entry.name)}><FilePenLine size={15} /></Button>}
          {writable && <Button size="icon" variant="ghost" aria-label={'Delete ' + entry.name} onClick={() => { remove.reset(); setDeleting(child(entry.name)) }}><Trash2 size={15} /></Button>}
        </div>
      </li>)}</ul> : !list.error && <Empty title="This directory is empty" />}
    <Modal open={editing !== null} onOpenChange={(open) => { if (!open) setEditing(null) }}
      title="Edit file" description={editing?.path ?? 'Change a text file in this sandbox.'}>
      {editing && <form className="form-stack" onSubmit={(event) => {
        event.preventDefault()
        save.mutate({ target: editing.path, body: editing.content })
      }}>
        <Field label="File contents">{(props) =>
          <Textarea {...props} className="code-input" rows={12} value={editing.content} onChange={(event) => setEditing({ ...editing, content: event.target.value })} />
        }</Field>
        <ErrorMessage error={save.error} />
        <div className="form-footer"><Button type="submit" disabled={save.isPending}>Save file</Button></div>
      </form>}
    </Modal>
    <Modal open={deleting !== null} onOpenChange={(open) => { if (!open) setDeleting(null) }}
      title="Delete file or directory" description={deleting ? 'Remove ' + deleting + ' from this sandbox?' : 'Remove this entry?'}>
      <ErrorMessage error={remove.error} />
      <div className="form-footer"><Button variant="danger" disabled={remove.isPending} onClick={() => deleting && remove.mutate(deleting)}>Delete entry</Button></div>
    </Modal>
  </Panel>
}
