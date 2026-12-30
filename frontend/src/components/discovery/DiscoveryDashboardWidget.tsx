import React, { useEffect, useState, useCallback } from 'react'
import { AlertTriangle, Play, Power, ShieldAlert, RefreshCw } from 'lucide-react'
import { useAuth } from '../../lib/auth/auth-context'
import { LiveDiscoveryFeed } from './LiveDiscoveryFeed'

export interface DiscoveryModule {
  id: string
  name: string
  status: 'RUNNING' | 'STOPPED' | 'ERROR' | 'DISABLED'
  errorMessage?: string
  currentActivity?: string
  lastScanAt?: string
  lastDiscoveredSummary?: string
  enabled: boolean
}

export const DiscoveryDashboardWidget: React.FC = () => {
  const { apiClient } = useAuth()
  const [modules, setModules] = useState<DiscoveryModule[]>([])
  const [loading, setLoading] = useState(true)
  const [actionLoading, setActionLoading] = useState<Record<string, boolean>>({})

  const fetchModules = useCallback(async () => {
    try {
      const data = await apiClient<DiscoveryModule[]>('/api/discovery/modules')
      setModules(data)
    } catch (err) {
      console.error('Failed to fetch discovery modules status', err)
    } finally {
      setLoading(false)
    }
  }, [apiClient])

  useEffect(() => {
    void fetchModules()
    const interval = setInterval(() => {
      void fetchModules()
    }, 5000)
    return () => clearInterval(interval)
  }, [fetchModules])

  const handleToggle = async (id: string, currentEnabled: boolean) => {
    try {
      setActionLoading((prev) => ({ ...prev, [id]: true }))
      await apiClient(`/api/discovery/modules/${id}/toggle`, {
        method: 'POST',
        body: JSON.stringify({ enabled: !currentEnabled }),
      })
      await fetchModules()
    } catch (err) {
      console.error('Failed to toggle module', err)
    } finally {
      setActionLoading((prev) => ({ ...prev, [id]: false }))
    }
  }

  const handleTrigger = async (id: string) => {
    try {
      setActionLoading((prev) => ({ ...prev, [id]: true }))
      await apiClient(`/api/discovery/modules/${id}/trigger`, { method: 'POST' })
      await fetchModules()
    } catch (err) {
      console.error('Failed to trigger scan', err)
    } finally {
      setTimeout(() => setActionLoading((prev) => ({ ...prev, [id]: false })), 1000)
    }
  }

  if (loading) {
    return (
      <div className="bg-bg-surface border border-border-subtle rounded-lg px-4 py-6 text-text-secondary flex items-center justify-center text-xs">
        <RefreshCw className="w-4 h-4 animate-spin mr-2 text-accent-primary" /> Loading discovery modules...
      </div>
    )
  }

  const runningCount = modules.filter((m) => m.status === 'RUNNING').length

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
      {/* Left: Live Discovery Stream (8/12) */}
      <div className="xl:col-span-8 min-w-0 flex flex-col">
        <LiveDiscoveryFeed />
      </div>

      {/* Right: Compact Discovery Modules Stack (4/12) */}
      <div className="xl:col-span-4 bg-bg-surface border border-border-subtle rounded-lg flex flex-col overflow-hidden">
        <div className="px-4 py-2.5 border-b border-border-subtle flex items-center justify-between">
          <div className="flex items-center gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-text-secondary">
              Discovery Modules
            </h2>
            <span className="text-[11px] font-mono text-text-muted">{runningCount} running</span>
          </div>
          <button
            onClick={() => void fetchModules()}
            className="p-1 rounded hover:bg-bg-surface-raised text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
            title="Refresh status"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="divide-y divide-border-subtle flex-1">
          {modules.map((mod) => {
            const isError = mod.status === 'ERROR'
            const isRunning = mod.status === 'RUNNING'
            const isDisabled = mod.status === 'DISABLED'
            const isLoading = actionLoading[mod.id]

            return (
              <div key={mod.id} className={`px-4 py-3 space-y-1.5 ${isDisabled ? 'opacity-65' : ''}`}>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        isRunning ? 'bg-emerald-400' : isError ? 'bg-red-400' : isDisabled ? 'bg-zinc-600' : 'bg-amber-400'
                      }`}
                    />
                    <span className="text-[13px] font-medium text-text-primary truncate">{mod.name}</span>
                    {isError && <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />}
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      onClick={() => void handleTrigger(mod.id)}
                      disabled={isLoading || !mod.enabled}
                      className="px-2 py-0.5 rounded bg-bg-surface-raised hover:bg-zinc-800 border border-border-subtle text-[11px] font-medium text-text-primary flex items-center gap-1 transition-colors disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                    >
                      <Play className={`w-3 h-3 ${isLoading ? 'animate-spin' : ''}`} />
                      Scan
                    </button>
                    <button
                      onClick={() => void handleToggle(mod.id, mod.enabled)}
                      disabled={isLoading}
                      className={`px-2 py-0.5 rounded text-[11px] font-medium flex items-center gap-1 transition-colors cursor-pointer ${
                        mod.enabled
                          ? 'text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised'
                          : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-500/20'
                      }`}
                    >
                      <Power className="w-3 h-3" />
                      {mod.enabled ? 'Disable' : 'Enable'}
                    </button>
                  </div>
                </div>

                {isError && mod.errorMessage ? (
                  <div className="p-2 rounded bg-red-500/10 border border-red-500/20 text-[11px] text-red-300 flex items-start gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5 text-red-400 shrink-0 mt-0.5" />
                    <span>{mod.errorMessage}</span>
                  </div>
                ) : (
                  <div className="space-y-0.5 text-xs">
                    <div className="text-text-secondary truncate">{mod.currentActivity || 'Idle'}</div>
                    {mod.lastDiscoveredSummary && (
                      <div className="text-[11px] font-mono text-text-muted truncate">
                        {mod.lastDiscoveredSummary}
                      </div>
                    )}
                    {mod.lastScanAt && (
                      <div className="text-[11px] font-mono text-text-muted">
                        Last event: {new Date(mod.lastScanAt).toLocaleTimeString()}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
