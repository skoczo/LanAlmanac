import React, { useCallback, useEffect, useState } from 'react'
import { Box, FileText, RefreshCw } from 'lucide-react'
import { useAuth } from '../../lib/auth/auth-context'
import {
  ContainerWorkloadDto,
  listDeviceContainers,
} from '../../lib/api/containers'
import { ChangelogDrawer } from '../containers/ChangelogDrawer'

interface DeviceContainersTabProps {
  deviceId: string
}

export const DeviceContainersTab: React.FC<DeviceContainersTabProps> = ({ deviceId }) => {
  const { apiClient, user } = useAuth()
  const isAdmin = Boolean(user?.roles?.includes('gnm-admin'))

  const [workloads, setWorkloads] = useState<ContainerWorkloadDto[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selectedWorkload, setSelectedWorkload] = useState<ContainerWorkloadDto | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await listDeviceContainers(apiClient, deviceId)
      setWorkloads(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load containers')
    } finally {
      setLoading(false)
    }
  }, [apiClient, deviceId])

  useEffect(() => {
    void load()
  }, [load])

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
            <Box className="w-4 h-4 text-accent-primary" />
            Containers on This Host
          </h3>
          <p className="text-xs text-text-secondary">
            Workloads discovered from Portainer or Kubernetes environments linked to this device.
          </p>
        </div>
        <button
          onClick={() => void load()}
          className="px-3 py-1.5 rounded-lg bg-bg-surface border border-border-subtle text-xs font-medium text-text-primary hover:bg-bg-surface-raised inline-flex items-center gap-1.5 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-400">
          {error}
        </div>
      )}

      {!loading && workloads.length === 0 ? (
        <div className="p-6 rounded-xl bg-bg-surface border border-border-subtle text-center text-sm text-text-secondary">
          No container environments are linked to this device yet. Link a Portainer environment from
          the Containers page.
        </div>
      ) : (
        <div
          className="rounded-xl bg-bg-surface border border-border-subtle overflow-x-auto"
          role="region"
          aria-label="Device containers"
          tabIndex={0}
        >
          <table className="w-full text-left text-xs">
            <thead className="bg-bg-base/60 text-text-secondary border-b border-border-subtle">
              <tr>
                <th className="px-4 py-2.5 font-medium">Container</th>
                <th className="px-4 py-2.5 font-medium">Image</th>
                <th className="px-4 py-2.5 font-medium">State</th>
                <th className="px-4 py-2.5 font-medium">Update Status</th>
                <th className="px-4 py-2.5 font-medium text-right">Changelog</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {workloads.map((w) => (
                <tr key={w.id} className="hover:bg-bg-surface-raised/50">
                  <td className="px-4 py-3 font-medium text-text-primary">
                    {w.name}
                    {w.namespace && (
                      <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded bg-bg-base text-text-secondary">
                        {w.namespace}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-text-secondary">{w.imageReference}</td>
                  <td className="px-4 py-3">
                    <span className="px-2 py-0.5 rounded bg-bg-base text-text-secondary">
                      {w.state}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {w.availableUpdate ? (
                      <span className="inline-flex items-center gap-1.5 font-mono text-amber-400">
                        {w.availableUpdate.currentTag} &rarr; {w.availableUpdate.targetTag}
                        <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-[10px] font-semibold">
                          {w.availableUpdate.updateType}
                        </span>
                      </span>
                    ) : (
                      <span className="text-emerald-400">Up to date</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    {w.availableUpdate && (
                      <button
                        onClick={() => setSelectedWorkload(w)}
                        className="px-2.5 py-1 rounded-lg bg-accent-primary/15 text-accent-primary hover:bg-accent-primary/25 inline-flex items-center gap-1 font-medium cursor-pointer"
                      >
                        <FileText className="w-3 h-3" />
                        What Changed
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ChangelogDrawer
        workload={selectedWorkload}
        onClose={() => setSelectedWorkload(null)}
        isAdmin={isAdmin}
        apiClient={apiClient}
        onRepoOverrideSaved={() => void load()}
      />
    </div>
  )
}
