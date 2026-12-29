import React from 'react'
import { RefreshCcw } from 'lucide-react'
import { useScanProgress } from '../hooks/useScanProgress'
import { useAuth } from '../lib/auth/auth-context'

export const ScannerProgressWidget: React.FC = () => {
  const { progress, error } = useScanProgress()
  const { apiClient } = useAuth()
  const [rescanLoading, setRescanLoading] = React.useState(false)

  if (error || !progress) {
    return null
  }

  const isScanning = progress.activeScans > 0 || progress.queuedDevices > 0

  const handleScanAll = async () => {
    try {
      setRescanLoading(true)
      await apiClient('/api/scanner/scan-all', { method: 'POST' })
    } catch (e) {
      console.error(e)
    } finally {
      setTimeout(() => setRescanLoading(false), 1000)
    }
  }

  return (
    <div className="inline-flex items-center gap-2.5 px-2.5 py-1.5 rounded-md bg-bg-surface border border-border-subtle text-xs">
      <span className={`w-1.5 h-1.5 rounded-full ${isScanning ? 'bg-accent-primary animate-pulse' : 'bg-zinc-500'}`} />
      <span className="text-text-secondary">Scanner:</span>
      <span className="font-mono text-text-primary">
        {isScanning ? `${progress.activeScans} active · ${progress.queuedDevices} queued` : `Idle (${progress.totalScanned})`}
      </span>
      <button
        onClick={() => void handleScanAll()}
        disabled={rescanLoading || isScanning}
        className="ml-1 inline-flex items-center gap-1 text-accent-primary hover:text-blue-300 font-medium disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed transition-colors"
      >
        <RefreshCcw className={`w-3 h-3 ${(rescanLoading || isScanning) ? 'animate-spin' : ''}`} />
        Scan Pending
      </button>
    </div>
  )
}
