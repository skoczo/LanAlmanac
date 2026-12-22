import React, { useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { CheckCircle2, Sparkles, ArrowRight } from 'lucide-react'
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
    <div className="mb-6 p-4 rounded-2xl bg-accent-primary/10 border border-accent-primary/30 flex flex-col md:flex-row md:items-center justify-between gap-4">
      <div className="flex items-start gap-3">
        <Sparkles className="w-5 h-5 text-accent-primary mt-0.5 flex-shrink-0" />
        <div>
          <h3 className="text-sm font-semibold text-text-primary">
            Complete First-Run Home-Lab Setup
          </h3>
          <p className="text-xs text-text-secondary mt-0.5">
            Verify your LAN subnet, network interface, retention policy, Access Control grants, and Credential Vault in Settings.
          </p>
        </div>
      </div>
      <div className="flex items-center gap-2 flex-shrink-0">
        <Link
          to="/settings"
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-bg-surface border border-border-subtle text-xs font-semibold text-text-primary hover:border-accent-primary"
        >
          Open Settings <ArrowRight className="w-3.5 h-3.5" />
        </Link>
        <button
          type="button"
          disabled={completing}
          onClick={() => void handleMarkComplete()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent-primary text-bg-base text-xs font-semibold hover:bg-accent-primary/90 disabled:opacity-50 cursor-pointer"
        >
          <CheckCircle2 className="w-3.5 h-3.5" /> Mark Setup Done
        </button>
      </div>
    </div>
  )
}

