import React, { useCallback, useEffect, useState } from 'react'
import { useAuth } from '../lib/auth/auth-context'
import { FileClock, RefreshCw, ShieldAlert } from 'lucide-react'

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
      <div className="glass-panel rounded-2xl p-8 border border-border-subtle text-center">
        <ShieldAlert className="w-10 h-10 text-accent-danger mx-auto mb-3" />
        <h2 className="text-lg font-bold text-text-primary">Administrator Access Required</h2>
        <p className="text-sm text-text-secondary mt-1">
          Only administrators can view the security audit trail.
        </p>
      </div>
    )
  }

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-accent-primary/10 border border-accent-primary/20 text-accent-primary">
            <FileClock className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-text-primary">Security Audit Log</h1>
            <p className="text-sm text-text-secondary">
              Immutable append-only ledger of authentication, vault, user, and device actions.
            </p>
          </div>
        </div>
        <button
          onClick={() => void fetchAudit()}
          className="flex items-center gap-2 px-4 py-2 rounded-xl bg-bg-surface border border-border-subtle hover:bg-bg-surface-raised text-sm font-medium text-text-primary cursor-pointer"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      <div className="glass-panel rounded-2xl p-4 border border-border-subtle flex flex-wrap gap-3">
        <input
          value={actorFilter}
          onChange={(e) => {
            setPage(0)
            setActorFilter(e.target.value)
          }}
          placeholder="Filter by actor..."
          className="px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-sm text-text-primary focus:outline-none focus:border-accent-primary"
        />
        <input
          value={actionFilter}
          onChange={(e) => {
            setPage(0)
            setActionFilter(e.target.value)
          }}
          placeholder="Filter by action (e.g. CREDENTIAL_REVEAL)..."
          className="px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-sm text-text-primary focus:outline-none focus:border-accent-primary min-w-[260px]"
        />
        <select
          value={outcomeFilter}
          onChange={(e) => {
            setPage(0)
            setOutcomeFilter(e.target.value)
          }}
          className="px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-sm text-text-primary focus:outline-none focus:border-accent-primary"
        >
          <option value="">All Outcomes</option>
          <option value="SUCCESS">SUCCESS</option>
          <option value="DENIED">DENIED</option>
          <option value="ERROR">ERROR</option>
        </select>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-accent-danger/10 border border-accent-danger/30 text-accent-danger text-sm">
          {error}
        </div>
      )}

      <div className="glass-panel rounded-2xl border border-border-subtle overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-bg-surface-raised border-b border-border-subtle text-xs uppercase tracking-wider text-text-muted">
              <tr>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Action</th>
                <th className="py-3 px-4">Target</th>
                <th className="py-3 px-4">Outcome</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {data.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-text-muted">
                    {loading ? 'Loading audit events...' : 'No matching audit events found.'}
                  </td>
                </tr>
              ) : (
                data.items.map((ev) => (
                  <tr key={ev.id} className="hover:bg-bg-surface-raised/50">
                    <td className="py-3 px-4 font-mono text-xs text-text-secondary whitespace-nowrap">
                      {new Date(ev.at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 font-medium text-text-primary">{ev.actor}</td>
                    <td className="py-3 px-4 font-mono text-xs text-accent-primary">{ev.action}</td>
                    <td className="py-3 px-4 font-mono text-xs text-text-secondary">
                      {ev.targetType ? `${ev.targetType}:${ev.targetId ?? '-'}` : '-'}
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded-full text-xs font-semibold ${
                          ev.outcome === 'SUCCESS'
                            ? 'bg-accent-success/10 text-accent-success'
                            : ev.outcome === 'DENIED'
                            ? 'bg-accent-warning/10 text-accent-warning'
                            : 'bg-accent-danger/10 text-accent-danger'
                        }`}
                      >
                        {ev.outcome}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-text-muted">
                      {ev.sourceIp ?? '-'}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-text-secondary max-w-xs truncate">
                      {ev.details ?? '-'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <div className="px-4 py-3 border-t border-border-subtle flex items-center justify-between text-xs text-text-secondary">
          <span>Total: {data.total} event(s)</span>
          <div className="flex gap-2">
            <button
              disabled={page <= 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="px-3 py-1 rounded-lg bg-bg-base border border-border-subtle disabled:opacity-40 cursor-pointer"
            >
              Previous
            </button>
            <span className="px-2 py-1">Page {page + 1}</span>
            <button
              disabled={(page + 1) * data.size >= data.total}
              onClick={() => setPage((p) => p + 1)}
              className="px-3 py-1 rounded-lg bg-bg-base border border-border-subtle disabled:opacity-40 cursor-pointer"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
