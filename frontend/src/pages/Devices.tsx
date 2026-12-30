import React, { useEffect, useState, useCallback } from 'react'
import { Link } from '@tanstack/react-router'
import { useAuth } from '../lib/auth/auth-context'
import {
  Grid,
  List,
  Search,
  ChevronRight,
  Compass,
  Cpu,
  Monitor,
  Database,
  Plus,
  Smartphone,
  AlertTriangle,
  Server
} from 'lucide-react'
import { AddDeviceModal } from '../components/AddDeviceModal'
import { ScannerProgressWidget } from '../components/ScannerProgressWidget'

interface Identity {
  ipAddress: string
  macAddress: string
  hostname: string
  current: boolean
}

interface Fingerprint {
  openPorts: number[]
  dhcpOption55: string
  sshBanner: string
}

interface Device {
  id: string
  displayName: string
  deviceType: string
  osFamily: string
  osVersion: string
  manufacturer: string
  model: string
  confidenceScore: number
  status: string
  managementState: string
  identities: Identity[]
  fingerprints: Fingerprint[]
  portScanState: string
  osProfile?: {
    id: string
    slug: string
    displayName: string
  }
  rebootRequired?: boolean
  updatesLastCheckedAt?: string
}

type DeviceScope = 'managed' | 'monitored' | 'all'

export const Devices: React.FC = () => {
  const { apiClient } = useAuth()
  const [devices, setDevices] = useState<Device[]>([])
  const [loading, setLoading] = useState(true)
  const [scope, setScope] = useState<DeviceScope>(() => {
    return (sessionStorage.getItem('devices_scope') as DeviceScope) || 'all'
  })
  const [search, setSearch] = useState(() => sessionStorage.getItem('devices_search') || '')
  const [statusFilter, setStatusFilter] = useState(() => sessionStorage.getItem('devices_statusFilter') || 'ALL')
  const [typeFilter, setTypeFilter] = useState(() => sessionStorage.getItem('devices_typeFilter') || 'ALL')
  const [mgmtStateFilter, setMgmtStateFilter] = useState(() => sessionStorage.getItem('devices_mgmtStateFilter') || 'ALL')
  const [viewMode, setViewMode] = useState<'grid' | 'table'>(() => (sessionStorage.getItem('devices_viewMode') as 'grid' | 'table') || 'table')
  const [showAddModal, setShowAddModal] = useState(false)

  useEffect(() => {
    sessionStorage.setItem('devices_scope', scope)
    sessionStorage.setItem('devices_search', search)
    sessionStorage.setItem('devices_statusFilter', statusFilter)
    sessionStorage.setItem('devices_typeFilter', typeFilter)
    sessionStorage.setItem('devices_mgmtStateFilter', mgmtStateFilter)
    sessionStorage.setItem('devices_viewMode', viewMode)
  }, [scope, search, statusFilter, typeFilter, mgmtStateFilter, viewMode])

  const fetchDevices = useCallback(() => {
    apiClient<Device[]>('/api/devices')
      .then((data) => {
        setDevices(data)
        setLoading(false)
      })
      .catch((err) => {
        console.error(err)
        setLoading(false)
      })
  }, [apiClient])

  useEffect(() => {
    fetchDevices()

    let ws: WebSocket | undefined
    let cancelled = false
    const timeoutId = setTimeout(async () => {
      try {
        const { ticket } = await apiClient<{ ticket: string }>('/api/auth/ticket', {
          method: 'POST',
          body: JSON.stringify({ purpose: 'ws-events', resourceId: null })
        })
        if (cancelled) return

        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
        const host = window.location.host
        ws = new WebSocket(`${protocol}//${host}/ws/events?ticket=${encodeURIComponent(ticket)}`)

        ws.onmessage = () => {
          fetchDevices()
        }
      } catch (err) {
        console.error('Failed to obtain events WebSocket ticket:', err)
      }
    }, 50)

    return () => {
      cancelled = true
      clearTimeout(timeoutId)
      if (ws) {
        ws.close()
      }
    }
  }, [fetchDevices, apiClient])

  const handlePromoteToManaged = async (e: React.MouseEvent, deviceId: string) => {
    e.preventDefault()
    e.stopPropagation()
    try {
      await apiClient(`/api/devices/${deviceId}/state`, {
        method: 'PUT',
        body: JSON.stringify({ managementState: 'MANAGED' })
      })
      fetchDevices()
    } catch (err) {
      console.error('Failed to promote device to managed state:', err)
    }
  }

  const managedCount = devices.filter((d) => d.managementState === 'MANAGED').length
  const monitoredCount = devices.filter((d) => d.managementState !== 'MANAGED').length
  const onlineCount = devices.filter((d) => d.status === 'ONLINE').length

  const filteredDevices = devices.filter((d) => {
    if (scope === 'managed' && d.managementState !== 'MANAGED') return false
    if (scope === 'monitored' && d.managementState === 'MANAGED') return false

    const currentIdentity = d.identities?.find((id) => id.current)
    const q = search.toLowerCase()
    const matchesSearch =
      !q ||
      d.displayName.toLowerCase().includes(q) ||
      (d.manufacturer ? d.manufacturer.toLowerCase().includes(q) : false) ||
      (d.model ? d.model.toLowerCase().includes(q) : false) ||
      (currentIdentity?.ipAddress ? currentIdentity.ipAddress.includes(search) : false) ||
      (currentIdentity?.hostname ? currentIdentity.hostname.toLowerCase().includes(q) : false) ||
      (currentIdentity?.macAddress ? currentIdentity.macAddress.toLowerCase().includes(q) : false)

    const matchesStatus = statusFilter === 'ALL' || d.status === statusFilter
    const matchesType = typeFilter === 'ALL' || d.deviceType === typeFilter
    const matchesMgmtState = mgmtStateFilter === 'ALL' || d.managementState === mgmtStateFilter

    return matchesSearch && matchesStatus && matchesType && matchesMgmtState
  })

  const getDeviceIcon = (type: string) => {
    switch (type) {
      case 'ROUTER':
        return <Compass className="w-3.5 h-3.5 text-blue-400" />
      case 'SERVER':
        return <Cpu className="w-3.5 h-3.5 text-sky-400" />
      case 'NAS':
        return <Database className="w-3.5 h-3.5 text-emerald-400" />
      case 'PHONE':
        return <Smartphone className="w-3.5 h-3.5 text-amber-400" />
      default:
        return <Monitor className="w-3.5 h-3.5 text-text-secondary" />
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="w-6 h-6 border-2 border-accent-primary border-t-transparent rounded-full animate-spin" />
      </div>
    )
  }

  return (
    <div className="space-y-3 w-full">
      {/* Compact Header + Inline Scanner Pill + Primary Action */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle">
        <div className="flex items-baseline gap-3">
          <h1 className="text-base font-semibold text-text-primary tracking-tight">Devices</h1>
          <span className="font-mono text-xs text-text-secondary">
            {devices.length} total · {onlineCount} online
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ScannerProgressWidget />
          <button
            onClick={() => setShowAddModal(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-accent-primary hover:bg-blue-600 text-white text-xs font-medium cursor-pointer transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            Add Device
          </button>
        </div>
      </div>

      {/* Single Consolidated Toolbar (Scope + Search + Filters + View Toggle) */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {/* Segmented Scope Control */}
          <div className="inline-flex items-center bg-bg-surface border border-border-subtle rounded-md p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setScope('all')}
              className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                scope === 'all' ? 'bg-bg-surface-raised text-text-primary' : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              All <span className="font-mono text-[11px] text-text-muted ml-1">{devices.length}</span>
            </button>
            <button
              type="button"
              onClick={() => setScope('managed')}
              className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                scope === 'managed' ? 'bg-bg-surface-raised text-text-primary' : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              Managed <span className="font-mono text-[11px] text-text-muted ml-1">{managedCount}</span>
            </button>
            <button
              type="button"
              onClick={() => setScope('monitored')}
              className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                scope === 'monitored' ? 'bg-bg-surface-raised text-text-primary' : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              Presence <span className="font-mono text-[11px] text-text-muted ml-1">{monitoredCount}</span>
            </button>
          </div>

          {/* Search */}
          <div className="relative w-full sm:w-auto">
            <Search className="w-3.5 h-3.5 text-text-muted absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full sm:w-64 bg-bg-surface border border-border-subtle rounded-md py-1.5 pl-8 pr-3 text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent-primary transition-colors"
              placeholder="Filter name, IP, hostname, MAC..."
            />
          </div>

          {/* Category */}
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="bg-bg-surface border border-border-subtle rounded-md py-1.5 px-2.5 text-xs text-text-primary focus:outline-none focus:border-accent-primary cursor-pointer"
          >
            <option value="ALL">Category: All</option>
            <option value="ROUTER">Routers</option>
            <option value="NAS">NAS Storage</option>
            <option value="SERVER">Servers</option>
            <option value="PHONE">Mobile Phones</option>
            <option value="IOT">IoT Devices</option>
            <option value="WORKSTATION">Workstations</option>
          </select>

          {/* Status */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-bg-surface border border-border-subtle rounded-md py-1.5 px-2.5 text-xs text-text-primary focus:outline-none focus:border-accent-primary cursor-pointer"
          >
            <option value="ALL">Status: All</option>
            <option value="ONLINE">Online</option>
            <option value="OFFLINE">Offline</option>
          </select>

          {scope === 'all' && (
            <select
              value={mgmtStateFilter}
              onChange={(e) => setMgmtStateFilter(e.target.value)}
              className="bg-bg-surface border border-border-subtle rounded-md py-1.5 px-2.5 text-xs text-text-primary focus:outline-none focus:border-accent-primary cursor-pointer"
            >
              <option value="ALL">State: All</option>
              <option value="MANAGED">Managed</option>
              <option value="DISCOVERED">Unmanaged</option>
              <option value="IGNORED">Ignored</option>
            </select>
          )}
        </div>

        {/* View Toggle */}
        <div className="inline-flex items-center bg-bg-surface border border-border-subtle rounded-md p-0.5 text-xs">
          <button
            onClick={() => setViewMode('table')}
            title="Table view"
            className={`inline-flex items-center gap-1 px-2 py-1 rounded cursor-pointer transition-colors ${
              viewMode === 'table' ? 'bg-bg-surface-raised text-text-primary font-medium' : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            <List className="w-3.5 h-3.5" />
            <span>Table</span>
          </button>
          <button
            onClick={() => setViewMode('grid')}
            title="Grid view"
            className={`inline-flex items-center gap-1 px-2 py-1 rounded cursor-pointer transition-colors ${
              viewMode === 'grid' ? 'bg-bg-surface-raised text-text-primary font-medium' : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            <Grid className="w-3.5 h-3.5" />
            <span>Grid</span>
          </button>
        </div>
      </div>

      {/* Empty State */}
      {filteredDevices.length === 0 && (
        <div className="p-10 text-center border border-dashed border-border-subtle rounded-lg bg-bg-surface space-y-2.5">
          {scope === 'managed' && managedCount === 0 ? (
            <div>
              <Server className="w-8 h-8 text-text-muted mx-auto mb-2" />
              <h3 className="font-semibold text-sm text-text-primary">No Managed Infrastructure Yet</h3>
              <p className="text-text-secondary text-xs max-w-md mx-auto mt-1 mb-3">
                Promote discovered devices (servers, workstations, routers) to Managed Nodes from the Presence tab.
              </p>
              <button
                type="button"
                onClick={() => setScope('monitored')}
                className="px-3 py-1.5 rounded-md bg-bg-surface-raised border border-border-subtle text-text-primary text-xs font-medium hover:border-accent-primary transition-colors cursor-pointer"
              >
                Switch to Presence ({monitoredCount})
              </button>
            </div>
          ) : (
            <p className="text-text-secondary text-xs">No devices match the selected filters.</p>
          )}
        </div>
      )}

      {/* High-Density Table Mode (Default) */}
      {viewMode === 'table' && filteredDevices.length > 0 && (
        <div className="bg-bg-surface border border-border-subtle rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle bg-[#0c0c0e] text-[11px] uppercase tracking-wider font-medium text-text-muted">
                  <th className="py-2 px-4">Device</th>
                  <th className="py-2 px-4">IP / Hostname</th>
                  <th className="py-2 px-4">Role</th>
                  <th className="py-2 px-4">Category</th>
                  <th className="py-2 px-4">OS / Profile</th>
                  <th className="py-2 px-4">Fingerprint</th>
                  <th className="py-2 px-4">Scan Status</th>
                  <th className="py-2 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle/70 text-xs">
                {filteredDevices.map((device) => {
                  const currentIdentity = device.identities?.find((id) => id.current)
                  const isManaged = device.managementState === 'MANAGED'
                  const fpPct = Math.round(device.confidenceScore * 100)

                  return (
                    <tr key={device.id} className="hover:bg-bg-surface-raised/60 transition-colors">
                      <td className="py-2 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-2.5">
                          <span
                            title={device.status}
                            className={`w-2 h-2 rounded-full shrink-0 ${
                              device.status === 'ONLINE' ? 'bg-emerald-400' : 'bg-zinc-600'
                            }`}
                          />
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <Link
                                to="/devices/$id"
                                params={{ id: device.id }}
                                className="font-medium text-text-primary hover:text-accent-primary transition-colors"
                              >
                                {device.displayName}
                              </Link>
                              {device.rebootRequired && (
                                <span className="inline-flex items-center gap-0.5 px-1.5 py-0.2 rounded bg-amber-500/15 text-amber-400 text-[10px] font-medium">
                                  <AlertTriangle className="w-2.5 h-2.5" /> Reboot
                                </span>
                              )}
                            </div>
                            {(device.manufacturer || device.model) && (
                              <div className="text-[11px] text-text-muted truncate max-w-[220px]">
                                {device.manufacturer} {device.model}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>

                      <td className="py-2 px-4 whitespace-nowrap">
                        <div className="font-mono text-text-primary flex items-center gap-1.5">
                          <span>{currentIdentity?.ipAddress || '—'}</span>
                          {currentIdentity?.hostname && (
                            <span className="text-[11px] text-text-muted font-sans truncate max-w-[140px]">
                              {currentIdentity.hostname}
                            </span>
                          )}
                        </div>
                        {currentIdentity?.macAddress && (
                          <div className="font-mono text-[11px] text-text-muted">{currentIdentity.macAddress}</div>
                        )}
                      </td>

                      <td className="py-2 px-4 whitespace-nowrap">
                        <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium ${
                          isManaged
                            ? 'bg-bg-surface-raised border border-border-subtle text-text-primary'
                            : 'text-text-muted'
                        }`}>
                          {isManaged ? 'Managed' : 'Presence'}
                        </span>
                      </td>

                      <td className="py-2 px-4 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5 text-text-secondary">
                          {getDeviceIcon(device.deviceType)}
                          <span>{device.deviceType}</span>
                        </div>
                      </td>

                      <td className="py-2 px-4 whitespace-nowrap text-text-secondary">
                        <div className="text-text-primary">
                          {device.osProfile?.displayName || `${device.osFamily || ''} ${device.osVersion || ''}`.trim() || '—'}
                        </div>
                      </td>

                      <td className="py-2 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <div className="w-10 h-1.5 rounded-full bg-zinc-800 overflow-hidden">
                            <div
                              className={`h-full rounded-full ${fpPct >= 85 ? 'bg-emerald-400' : 'bg-amber-400'}`}
                              style={{ width: `${Math.min(100, Math.max(0, fpPct))}%` }}
                            />
                          </div>
                          <span className="font-mono text-text-secondary">{fpPct}%</span>
                        </div>
                      </td>

                      <td className="py-2 px-4 whitespace-nowrap">
                        <span className={`text-[11px] font-medium ${
                          device.portScanState === 'FULLY_SCANNED'
                            ? 'text-emerald-400'
                            : device.portScanState === 'SCAN_IN_PROGRESS'
                            ? 'text-blue-400'
                            : 'text-text-muted'
                        }`}>
                          {device.portScanState ? device.portScanState.replace(/_/g, ' ').toLowerCase().replace(/^\w/, c => c.toUpperCase()) : 'Pending'}
                        </span>
                      </td>

                      <td className="py-2 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          {!isManaged && (
                            <button
                              type="button"
                              onClick={(e) => void handlePromoteToManaged(e, device.id)}
                              className="px-2 py-0.5 rounded bg-bg-surface-raised hover:bg-accent-primary hover:text-white border border-border-subtle text-text-primary text-[11px] font-medium transition-colors cursor-pointer"
                              title="Promote to Managed Node"
                            >
                              Manage
                            </button>
                          )}
                          <Link
                            to="/devices/$id"
                            params={{ id: device.id }}
                            className="inline-flex items-center gap-0.5 px-2 py-0.5 rounded text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised transition-colors"
                          >
                            Details <ChevronRight className="w-3.5 h-3.5" />
                          </Link>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Compact Grid Mode (Optional) */}
      {viewMode === 'grid' && filteredDevices.length > 0 && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
          {filteredDevices.map((device) => {
            const currentIdentity = device.identities?.find((id) => id.current)
            const isManaged = device.managementState === 'MANAGED'
            const fpPct = Math.round(device.confidenceScore * 100)

            return (
              <Link
                key={device.id}
                to="/devices/$id"
                params={{ id: device.id }}
                className="bg-bg-surface border border-border-subtle hover:border-zinc-600 rounded-lg p-3.5 flex flex-col justify-between gap-3 group transition-colors"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${
                        device.status === 'ONLINE' ? 'bg-emerald-400' : 'bg-zinc-600'
                      }`} />
                      <h3 className="font-medium text-[13px] text-text-primary group-hover:text-accent-primary truncate transition-colors">
                        {device.displayName}
                      </h3>
                    </div>
                    <span className={`text-[10px] font-medium px-1.5 py-0.5 rounded shrink-0 ${
                      isManaged ? 'bg-bg-surface-raised border border-border-subtle text-text-secondary' : 'text-text-muted'
                    }`}>
                      {isManaged ? 'Managed' : 'Presence'}
                    </span>
                  </div>

                  <div className="font-mono text-xs text-text-secondary truncate">
                    {currentIdentity?.ipAddress || 'No IP'}
                    {currentIdentity?.hostname && (
                      <span className="text-text-muted font-sans ml-1.5">({currentIdentity.hostname})</span>
                    )}
                  </div>
                </div>

                <div className="pt-2 border-t border-border-subtle flex items-center justify-between text-[11px]">
                  <span className="font-mono text-text-secondary">{fpPct}% match</span>
                  <div className="flex items-center gap-2">
                    {!isManaged && (
                      <button
                        type="button"
                        onClick={(e) => void handlePromoteToManaged(e, device.id)}
                        className="px-2 py-0.5 rounded bg-bg-surface-raised hover:bg-accent-primary hover:text-white border border-border-subtle text-text-primary font-medium transition-colors cursor-pointer"
                      >
                        Manage
                      </button>
                    )}
                    <span className={device.portScanState === 'FULLY_SCANNED' ? 'text-emerald-400' : 'text-text-muted'}>
                      {device.portScanState === 'FULLY_SCANNED' ? 'Scanned' : 'Pending'}
                    </span>
                  </div>
                </div>
              </Link>
            )
          })}
        </div>
      )}

      {showAddModal && (
        <AddDeviceModal
          onClose={() => setShowAddModal(false)}
          onDeviceAdded={() => fetchDevices()}
        />
      )}
    </div>
  )
}
