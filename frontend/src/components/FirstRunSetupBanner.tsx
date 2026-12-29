import React, { useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { CheckCircle2, ArrowRight } from 'lucide-react'
import { useAuth } from '../lib/auth/auth-context'
import { SetupStatusSchema, parseApiResponse } from '../lib/api/schemas'

interface SetupStatus {
  setupCompleted: boolean
  subnetConfigured: boolean
}

export const FirstRunSetupBanner: React.FC = () => {
  const { apiClient, user } = useAuth()
  const isAdmin = user?.roles.includes('gnm-admin') ?? false
  const [status, setStatus] = useState<SetupStatus | null>(null)
  const [completing, setCompleting] = useState(false)

  useEffect(() => {
    if (!isAdmin) return
    let cancelled = false
    apiClient<unknown>('/api/settings/setup-status')
      .then((res) => {
        if (!cancelled) {
          setStatus(parseApiResponse(SetupStatusSchema, res, 'settings/setup-status'))
        }
      })
      .catch(() => {
        // Non-blocking check
      })
    return () => {
      cancelled = true
    }
  }, [apiClient, isAdmin])

  if (!isAdmin || !status || status.setupCompleted) {
    return null
  }

  const handleMarkComplete = async () => {
    setCompleting(true)
    try {
      await apiClient('/api/settings/setup-complete', { method: 'POST' })
      setStatus({ ...status, setupCompleted: true })
    } finally {
      setCompleting(false)
    }
  }

  return (
    <div className="bg-bg-surface border-b border-border-subtle px-5 py-1.5 flex flex-wrap items-center justify-between gap-2 text-xs shrink-0">
      <div className="flex items-center gap-2 min-w-0">
        <span className="w-1.5 h-1.5 rounded-full bg-accent-primary shrink-0" />
        <span className="font-medium text-text-primary shrink-0">First-run setup incomplete:</span>
        <span className="text-text-secondary truncate">
          Verify your LAN subnet, network interface, retention policy, Access Control grants, and Credential Vault in Settings.
        </span>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        <Link
          to="/settings"
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-bg-surface-raised border border-border-subtle text-xs font-medium text-text-primary hover:border-text-muted transition-colors"
        >
          Open Settings <ArrowRight className="w-3 h-3" />
        </Link>
        <button
          type="button"
          disabled={completing}
          onClick={() => void handleMarkComplete()}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-accent-primary text-white text-xs font-medium hover:bg-accent-primary/90 disabled:opacity-50 cursor-pointer transition-colors"
        >
          <CheckCircle2 className="w-3 h-3" /> Mark Done
        </button>
      </div>
    </div>
  )
}
