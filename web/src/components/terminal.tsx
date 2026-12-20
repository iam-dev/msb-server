import { FitAddon } from '@xterm/addon-fit'
import { Terminal as XTerm } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { useEffect, useRef, useState } from 'react'
import { useDashboard } from '@/lib/dashboard'
import { Badge } from './ui/display'
import { Button } from './ui/button'

export default function Terminal({ endpoint }: { endpoint: string }) {
  const { api } = useDashboard()
  const viewport = useRef<HTMLDivElement>(null)
  const [generation, reconnect] = useState(0)
  const [status, setStatus] = useState<'Connecting' | 'Connected' | 'Disconnected'>('Connecting')

  useEffect(() => {
    const target = viewport.current
    if (!target) return
    const terminal = new XTerm({
      cursorBlink: true,
      fontFamily: '"IBM Plex Mono", monospace',
      fontSize: 13,
      // Keep OSC links and title changes in the terminal rather than opening browser UI.
      linkHandler: { activate: () => undefined },
      theme: {
        background: '#101412', foreground: '#e3ece5', cursor: '#a7ecb2', selectionBackground: '#37493d',
      },
    })
    const fit = new FitAddon()
    terminal.loadAddon(fit)
    terminal.open(target)
    fit.fit()
    const socket = api.terminal(endpoint)
    if (!socket) {
      terminal.dispose()
      return
    }
    socket.binaryType = 'arraybuffer'
    const encoder = new TextEncoder()
    const sendSize = () => {
      if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ cols: terminal.cols, rows: terminal.rows }))
    }
    const observer = new ResizeObserver(() => fit.fit())
    observer.observe(target)
    const input = terminal.onData((data) => {
      if (socket.readyState === WebSocket.OPEN) socket.send(encoder.encode(data))
    })
    const size = terminal.onResize(sendSize)
    const close = () => socket.close()
    window.addEventListener('pagehide', close)
    socket.onopen = () => { setStatus('Connected'); sendSize(); terminal.focus() }
    socket.onmessage = ({ data }) => terminal.write(data instanceof ArrayBuffer ? new Uint8Array(data) : String(data))
    socket.onclose = () => setStatus('Disconnected')
    socket.onerror = () => setStatus('Disconnected')
    terminal.attachCustomKeyEventHandler((event) => !(event.key.toLowerCase() === 'k' && (event.ctrlKey || event.metaKey)))
    return () => {
      window.removeEventListener('pagehide', close)
      socket.onopen = socket.onmessage = socket.onclose = socket.onerror = null
      close()
      observer.disconnect()
      input.dispose()
      size.dispose()
      terminal.dispose()
    }
  }, [api, endpoint, generation])

  return <div className="terminal-frame">
    <div className="terminal-toolbar">
      <Badge tone={status === 'Connected' ? 'green' : 'neutral'}><span className="status-dot" />{status}</Badge>
      {status === 'Disconnected' && <Button variant="secondary" size="sm" onClick={() => { setStatus('Connecting'); reconnect(generation + 1) }}>Reconnect</Button>}
    </div>
    <div ref={viewport} className="terminal-viewport" aria-label="Interactive sandbox terminal" />
  </div>
}
