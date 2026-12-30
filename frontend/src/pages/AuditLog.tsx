import React, { useCallback, useEffect, useState } from 'react'
import { useAuth } from '../lib/auth/auth-context'
import { RefreshCw, ShieldAlert } from 'lucide-react'

interface AuditEventItem {
  id: string
  at: string
  actor: string
  actorRoles: string | null
  sourceIp: string | null
  requestId: string | null
  action: string
  targetType: string | null
  targetId: string | null
  outcome: string
  errorCode: string | null
  details: string | null
}

interface AuditPageResponse {
  items: AuditEventItem[]
  page: number
  size: number
  total: number
}

export const AuditLog: React.FC = () => {
  const { apiClient, user } = useAuth()
  const [data, setData] = useState<AuditPageResponse>({ items: [], page: 0, size: 50, total: 0 })
  const [page, setPage] = useState(0)
  const [actionFilter, setActionFilter] = useState('')
  const [actorFilter, setActorFilter] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const isAdmin = Boolean(user?.roles?.includes('gnm-admin'))

  const fetchAudit = useCallback(async () => {
    if (!isAdmin) return
    setLoading(true)
    setError(null)
    try {
      const params = new URLSearchParams({ page: String(page), size: '50' })
      if (actionFilter.trim()) params.set('action', actionFilter.trim())
      if (actorFilter.trim()) params.set('actor', actorFilter.trim())
      if (outcomeFilter.trim()) params.set('outcome', outcomeFilter.trim())
      const res = await apiClient<AuditPageResponse>(`/api/audit?${params.toString()}`)
      setData(res)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load audit events')
    } finally {
      setLoading(false)
    }
  }, [apiClient, isAdmin, page, actionFilter, actorFilter, outcomeFilter])

  useEffect(() => {
    void fetchAudit()
  }, [fetchAudit])

  if (!isAdmin) {
    return (
      <div className="bg-bg-surface rounded-lg p-8 border border-border-subtle text-center max-w-md mx-auto mt-12">
        <ShieldAlert className="w-8 h-8 text-red-400 mx-auto mb-2" />
        <h2 className="text-sm font-semibold text-text-primary">Administrator Access Required</h2>
        <p className="text-xs text-text-secondary mt-1">
          Only administrators can view the security audit trail.
        </p>
      </div>
    )
  }

  return (
    <div className="space-y-3 w-full">
      {/* Compact Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle">
        <div className="flex items-baseline gap-3">
          <h1 className="text-base font-semibold text-text-primary tracking-tight">Security Audit Log</h1>
          <span className="font-mono text-xs text-text-secondary">{data.total} events</span>
        </div>
        <button
          onClick={() => void fetchAudit()}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-bg-surface border border-border-subtle hover:bg-bg-surface-raised text-xs font-medium text-text-primary cursor-pointer transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Inline Filter Row */}
      <div className="flex flex-wrap items-center gap-2">
        <input
          value={actorFilter}
          onChange={(e) => {
            setPage(0)
            setActorFilter(e.target.value)
          }}
          placeholder="Filter by actor..."
          className="w-full sm:w-auto px-2.5 py-1.5 rounded-md bg-bg-surface border border-border-subtle text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent-primary"
        />
        <input
          value={actionFilter}
          onChange={(e) => {
            setPage(0)
            setActionFilter(e.target.value)
          }}
          placeholder="Filter by action (e.g. CREDENTIAL_REVEAL)..."
          className="w-full sm:w-auto sm:min-w-[240px] px-2.5 py-1.5 rounded-md bg-bg-surface border border-border-subtle text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent-primary"
        />
        <select
          value={outcomeFilter}
          onChange={(e) => {
            setPage(0)
            setOutcomeFilter(e.target.value)
          }}
          className="px-2.5 py-1.5 rounded-md bg-bg-surface border border-border-subtle text-xs text-text-primary focus:outline-none focus:border-accent-primary cursor-pointer"
        >
          <option value="">Outcome: All</option>
          <option value="SUCCESS">SUCCESS</option>
          <option value="DENIED">DENIED</option>
          <option value="ERROR">ERROR</option>
        </select>
      </div>

      {error && (
        <div className="px-3.5 py-2 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs">
          {error}
        </div>
      )}

      {/* Dense Audit Table */}
      <div className="bg-bg-surface rounded-lg border border-border-subtle overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead className="bg-[#0c0c0e] border-b border-border-subtle text-[11px] uppercase tracking-wider font-medium text-text-muted">
              <tr>
                <th className="py-2 px-4">Timestamp</th>
                <th className="py-2 px-4">Actor</th>
                <th className="py-2 px-4">Action</th>
                <th className="py-2 px-4">Target</th>
                <th className="py-2 px-4">Outcome</th>
                <th className="py-2 px-4">Source IP</th>
                <th className="py-2 px-4">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/70">
              {data.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-text-muted">
                    {loading ? 'Loading audit events...' : 'No matching audit events found.'}
                  </td>
                </tr>
              ) : (
                data.items.map((ev) => (
                  <tr key={ev.id} className="hover:bg-bg-surface-raised/60 transition-colors">
                    <td className="py-2 px-4 font-mono text-text-secondary whitespace-nowrap">
                      {new Date(ev.at).toLocaleString()}
                    </td>
                    <td className="py-2 px-4 font-medium text-text-primary whitespace-nowrap">{ev.actor}</td>
                    <td className="py-2 px-4 font-mono text-blue-400 whitespace-nowrap">{ev.action}</td>
                    <td className="py-2 px-4 font-mono text-text-secondary whitespace-nowrap">
                      {ev.targetType ? `${ev.targetType}:${ev.targetId ?? '-'}` : '—'}
                    </td>
                    <td className="py-2 px-4 whitespace-nowrap">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                          ev.outcome === 'SUCCESS'
                            ? 'bg-emerald-500/10 text-emerald-400'
                            : ev.outcome === 'DENIED'
                            ? 'bg-amber-500/10 text-amber-400'
                            : 'bg-red-500/10 text-red-400'
                        }`}
                      >
                        {ev.outcome}
                      </span>
                    </td>
                    <td className="py-2 px-4 font-mono text-text-muted whitespace-nowrap">
                      {ev.sourceIp ?? '—'}
                    </td>
                    <td className="py-2 px-4 font-mono text-text-secondary max-w-xs truncate">
                      {ev.details ?? '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <div className="px-4 py-2 border-t border-border-subtle flex items-center justify-between text-xs text-text-secondary">
          <span className="font-mono">Total: {data.total}</span>
          <div className="flex items-center gap-2">
            <button
              disabled={page <= 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="px-2.5 py-1 rounded bg-bg-surface-raised border border-border-subtle disabled:opacity-40 cursor-pointer"
            >
              Previous
            </button>
            <span className="font-mono px-1">Page {page + 1}</span>
            <button
              disabled={(page + 1) * data.size >= data.total}
              onClick={() => setPage((p) => p + 1)}
              className="px-2.5 py-1 rounded bg-bg-surface-raised border border-border-subtle disabled:opacity-40 cursor-pointer"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
