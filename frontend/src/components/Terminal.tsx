import React, { useEffect, useRef, useState } from 'react'
import { Terminal as XTerm } from 'xterm'
import { FitAddon } from 'xterm-addon-fit'
import 'xterm/css/xterm.css'
import { ExternalLink, Minimize2, Power, Terminal as TerminalIcon } from 'lucide-react'
import { useAuth } from '../lib/auth/auth-context'

interface TerminalProps {
  deviceId: string
  credentialId: string
  sessionId?: string | null
  isStandalone?: boolean
  onClose?: () => void
}

export const stripOsc52Sequences = (chunk: string): string => {
  // Block OSC 52 clipboard read/write escape sequences (terminated by BEL or ST)
  // eslint-disable-next-line no-control-regex
  return chunk.replace(/\x1b\]52;[^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
}

export const Terminal: React.FC<TerminalProps> = ({
  deviceId,
  credentialId,
  sessionId: initialSessionId,
  isStandalone = false,
  onClose,
}) => {
  const { apiClient } = useAuth()
  const terminalRef = useRef<HTMLDivElement>(null)
  const xtermRef = useRef<XTerm | null>(null)
  const fitAddonRef = useRef<FitAddon | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [sessionId, setSessionId] = useState<string | null>(initialSessionId || null)
  const [connectionStatus, setConnectionStatus] = useState<'connecting' | 'connected' | 'disconnected' | 'error'>('connecting')

  useEffect(() => {
    if (!terminalRef.current) return

    let isDisposed = false
    let ws: WebSocket | null = null
    let pingInterval: NodeJS.Timeout | null = null

    // Initialize xterm.js (disable proposed APIs & clipboard OSC 52 exfiltration)
    const term = new XTerm({
      cursorBlink: true,
      allowProposedApi: false,
      fontFamily: 'JetBrains Mono, monospace',
      fontSize: 13,
      theme: {
        background: '#0a0e1a', // var(--bg-base)
        foreground: '#f1f5f9', // var(--text-primary)
        cursor: '#3b82f6', // var(--accent-primary)
        selectionBackground: 'rgba(59, 130, 246, 0.3)',
      },
    })

    const fitAddon = new FitAddon()
    term.loadAddon(fitAddon)

    xtermRef.current = term
    fitAddonRef.current = fitAddon

    // Defer open to prevent xterm React 18 Strict Mode crash
    const timeoutId = setTimeout(() => {
      if (isDisposed || !terminalRef.current) return
      term.open(terminalRef.current)

      // Use ResizeObserver to reliably fit when dimensions are available
      const resizeObserver = new ResizeObserver(() => {
        if (!isDisposed && terminalRef.current && terminalRef.current.offsetWidth > 0) {
          try {
            fitAddon.fit()
            if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
              wsRef.current.send(
                JSON.stringify({
                  type: 'resize',
                  cols: term.cols,
                  rows: term.rows,
                })
              )
            }
          } catch {
            // Ignore fit errors during transitions
          }
        }
      })
      resizeObserver.observe(terminalRef.current)
      ;(term as unknown as Record<string, unknown>)._resizeObserver = resizeObserver

      // Connect WebSocket with single-use ticket
      setConnectionStatus('connecting')
      void (async () => {
        try {
          const { ticket } = await apiClient<{ ticket: string }>('/api/auth/ticket', {
            method: 'POST',
            body: JSON.stringify({ purpose: 'ws-terminal', resourceId: deviceId }),
          })
          if (isDisposed) return

          const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
          const host = window.location.host
          let wsUrl = `${protocol}//${host}/ws/terminal/${deviceId}/${credentialId}?ticket=${encodeURIComponent(ticket)}`
          if (initialSessionId) {
            wsUrl += `&sessionId=${encodeURIComponent(initialSessionId)}`
          }

          ws = new WebSocket(wsUrl)
          wsRef.current = ws

          ws.onopen = () => {
            if (!isDisposed) {
              setConnectionStatus('connected')
              setError(null)
              term.focus()
              try {
                fitAddon.fit()
                if (ws && ws.readyState === WebSocket.OPEN) {
                  ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
                }
              } catch {
                // Ignore fit error
              }

              // Periodic WebSocket keep-alive ping every 20s
              pingInterval = setInterval(() => {
                if (ws && ws.readyState === WebSocket.OPEN) {
                  ws.send(JSON.stringify({ type: 'ping' }))
                }
              }, 20000)
            }
          }

          ws.onmessage = (event) => {
            if (typeof event.data === 'string') {
              if (event.data === '{"type":"pong"}') {
                return
              }
              if (event.data.startsWith('{"type":"session_id"')) {
                try {
                  const msg = JSON.parse(event.data)
                  if (msg.sessionId) {
                    setSessionId(msg.sessionId)
                  }
                } catch {
                  term.write(stripOsc52Sequences(event.data))
                }
                return
              }
              term.write(stripOsc52Sequences(event.data))
              return
            }
            term.write(event.data)
          }

          ws.onerror = () => {
            setConnectionStatus('error')
            setError('WebSocket connection error')
          }

          ws.onclose = () => {
            setConnectionStatus('disconnected')
            if (pingInterval) clearInterval(pingInterval)
            term.write('\r\n\x1b[31m[Connection Closed]\x1b[0m\r\n')
          }

          // Bridge user input to WebSocket
          term.onData((data) => {
            if (ws && ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'input', data }))
            }
          })
        } catch (err) {
          if (!isDisposed) {
            setConnectionStatus('error')
            setError(err instanceof Error ? err.message : 'Failed to authenticate terminal session')
          }
        }
      })()
    }, 50)

    const handleResize = () => {
      if (fitAddonRef.current && xtermRef.current) {
        try {
          fitAddonRef.current.fit()
          if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
            wsRef.current.send(
              JSON.stringify({
                type: 'resize',
                cols: xtermRef.current.cols,
                rows: xtermRef.current.rows,
              })
            )
          }
        } catch {
          // Ignore fit error
        }
      }
    }

    window.addEventListener('resize', handleResize)

    return () => {
      isDisposed = true
      clearTimeout(timeoutId)
      if (pingInterval) clearInterval(pingInterval)
      window.removeEventListener('resize', handleResize)
      const termExt = term as unknown as Record<string, ResizeObserver | undefined>
      if (termExt._resizeObserver) {
        termExt._resizeObserver.disconnect()
      }
      if (ws) {
        ws.close()
      }
      term.dispose()
    }
  }, [deviceId, credentialId, initialSessionId, apiClient])

  const handlePopOut = () => {
    let url = `/terminal/${deviceId}/${credentialId}`
    if (sessionId) {
      url += `?sessionId=${encodeURIComponent(sessionId)}`
    }
    window.open(url, '_blank')
    if (onClose) {
      onClose()
    }
  }

  const handleDetach = () => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'detach' }))
    }
    if (onClose) {
      onClose()
    }
  }

  const handleTerminate = () => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'terminate' }))
    }
    if (onClose) {
      onClose()
    }
  }

  return (
    <div className="flex flex-col h-full bg-[#0a0e1a] border border-border-subtle rounded-xl overflow-hidden shadow-2xl p-2 select-text">
      {/* Top Header Bar */}
      <div className="flex items-center justify-between px-3 py-2 bg-bg-surface-raised border-b border-border-subtle mb-2 rounded-t-lg select-none">
        <div className="flex items-center gap-3">
          {onClose && (
            <div className="flex gap-1.5 items-center">
              <button
                type="button"
                aria-label="Detach terminal"
                title="Detach (Keep session running in background)"
                className="w-3 h-3 rounded-full bg-accent-warning cursor-pointer hover:opacity-80 transition-opacity"
                onClick={handleDetach}
              />
              <button
                type="button"
                aria-label="Terminate terminal session"
                title="Terminate SSH Session"
                className="w-3 h-3 rounded-full bg-accent-danger cursor-pointer hover:opacity-80 transition-opacity"
                onClick={handleTerminate}
              />
            </div>
          )}

          <div className="flex items-center gap-2">
            <TerminalIcon className="w-3.5 h-3.5 text-accent-primary" />
            <span className="text-xs font-mono font-medium text-text-primary">
              Terminal Session
            </span>
            {sessionId && (
              <span className="text-[10px] font-mono text-text-muted px-1.5 py-0.5 rounded bg-bg-surface border border-border-subtle">
                {sessionId.slice(0, 8)}
              </span>
            )}
          </div>

          {/* Connection Status Badge */}
          <div className="flex items-center gap-1.5 ml-2">
            <span
              className={`w-2 h-2 rounded-full ${
                connectionStatus === 'connected'
                  ? 'bg-accent-success animate-pulse'
                  : connectionStatus === 'connecting'
                  ? 'bg-accent-warning animate-pulse'
                  : 'bg-accent-danger'
              }`}
            />
            <span className="text-[10px] uppercase font-mono tracking-wider text-text-secondary">
              {connectionStatus}
            </span>
          </div>

          {error && <span className="text-xs text-accent-danger ml-2">{error}</span>}
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2">
          {!isStandalone && (
            <button
              type="button"
              onClick={handlePopOut}
              title="Open console in a new window/tab"
              className="flex items-center gap-1 px-2 py-1 rounded bg-bg-surface hover:bg-bg-surface-hover border border-border-subtle text-[11px] text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
            >
              <ExternalLink className="w-3 h-3 text-accent-primary" />
              <span>New Window</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleDetach}
            title="Keep session running in background and detach"
            className="flex items-center gap-1 px-2 py-1 rounded bg-bg-surface hover:bg-bg-surface-hover border border-border-subtle text-[11px] text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
          >
            <Minimize2 className="w-3 h-3 text-accent-warning" />
            <span>Detach (Background)</span>
          </button>

          <button
            type="button"
            onClick={handleTerminate}
            title="Terminate SSH session permanently"
            className="flex items-center gap-1 px-2 py-1 rounded bg-accent-danger/10 hover:bg-accent-danger/20 border border-accent-danger/30 text-[11px] text-accent-danger transition-colors cursor-pointer"
          >
            <Power className="w-3 h-3" />
            <span>Terminate</span>
          </button>
        </div>
      </div>

      {/* Terminal Viewport */}
      <div className="flex-1 w-full h-full overflow-hidden p-0" ref={terminalRef} />
    </div>
  )
}
