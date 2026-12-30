import React, { useEffect, useState } from 'react'
import { Radio } from 'lucide-react'
import { useAuth } from '../../lib/auth/auth-context'

export interface DiscoveryActivityEvent {
  type: string
  action: string
  ipAddress: string
  details: string
  displayName?: string
  timestamp: string
}

export const LiveDiscoveryFeed: React.FC = () => {
  const { apiClient } = useAuth()
  const [events, setEvents] = useState<DiscoveryActivityEvent[]>([])

  useEffect(() => {
    let ws: WebSocket | undefined
    let cancelled = false

    const connect = async () => {
      try {
        const { ticket } = await apiClient<{ ticket: string }>('/api/auth/ticket', {
          method: 'POST',
          body: JSON.stringify({ purpose: 'ws-events', resourceId: null }),
        })
        if (cancelled) return

        const wsUrl = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws/events?ticket=${encodeURIComponent(ticket)}`
        ws = new WebSocket(wsUrl)

        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data)
            if (data.type === 'ACTIVITY') {
              setEvents((prev) => [data, ...prev].slice(0, 50))
            } else if (data.type === 'NEW_DEVICE' || data.type === 'STATUS_CHANGE') {
              const mapped: DiscoveryActivityEvent = {
                type: data.type,
                action: data.type,
                ipAddress: data.ipAddress || '',
                displayName: data.displayName,
                details:
                  data.type === 'NEW_DEVICE'
                    ? 'New device discovered'
                    : `Device is now ${data.status}`,
                timestamp: data.timestamp || new Date().toISOString(),
              }
              setEvents((prev) => [mapped, ...prev].slice(0, 50))
            }
          } catch (err) {
            console.error('Failed to parse websocket message', err)
          }
        }
      } catch (err) {
        console.error('Failed to obtain discovery feed WebSocket ticket', err)
      }
    }

    void connect()

    return () => {
      cancelled = true
      if (ws) ws.close()
    }
  }, [apiClient])

  const getBadge = (action: string, details: string) => {
    if (action === 'TARGETED_SCAN_RESULT' && details.includes('Did not respond')) {
      return { label: 'TIMEOUT', cls: 'bg-red-500/10 text-red-400 border-red-500/20' }
    }
    switch (action) {
      case 'PASSIVE_HEARTBEAT':
        return { label: 'BPF', cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' }
      case 'TARGETED_SCAN':
        return { label: 'SCAN', cls: 'bg-amber-500/10 text-amber-400 border-amber-500/20' }
      case 'TARGETED_SCAN_RESULT':
        return { label: 'OK', cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' }
      case 'NEW_DEVICE':
        return { label: 'NEW', cls: 'bg-blue-500/10 text-blue-400 border-blue-500/20' }
      default:
        return { label: 'EVENT', cls: 'bg-bg-surface-raised text-text-secondary border-border-subtle' }
    }
  }

  return (
    <div className="flex flex-col h-full min-h-[260px] max-h-[340px] overflow-hidden rounded-lg bg-bg-surface border border-border-subtle">
      <div className="px-4 py-2.5 border-b border-border-subtle flex items-center justify-between shrink-0">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-2">
          <Radio className="w-3.5 h-3.5 text-emerald-400" />
          Live Discovery Stream
        </h3>
        <span className="text-[11px] font-mono text-text-muted">{events.length} events</span>
      </div>

      <div className="flex-1 overflow-y-auto divide-y divide-border-subtle/60">
        {events.length === 0 ? (
          <div className="h-full flex items-center justify-center text-xs text-text-muted py-12">
            Waiting for network activity...
          </div>
        ) : (
          events.map((ev, i) => {
            const badge = getBadge(ev.action, ev.details)
            return (
              <div
                key={i}
                className="px-4 py-2 flex items-center gap-3 text-xs hover:bg-bg-surface-raised/60 transition-colors"
              >
                <span className="font-mono text-[11px] text-text-muted shrink-0">
                  {new Date(ev.timestamp).toLocaleTimeString()}
                </span>
                <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold font-mono shrink-0 ${badge.cls}`}>
                  {badge.label}
                </span>
                <span className="font-mono text-text-primary shrink-0">
                  {ev.displayName ? `${ev.displayName} (${ev.ipAddress})` : ev.ipAddress}
                </span>
                <span className="text-text-secondary truncate min-w-0">{ev.details}</span>
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}
