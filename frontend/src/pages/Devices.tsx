import React, { useEffect, useState, useCallback } from 'react'
import { Link } from '@tanstack/react-router'
import { useAuth } from '../lib/auth/auth-context'
import {
  Grid,
  List,
  Search,
  SlidersHorizontal,
  ChevronRight,
  ShieldCheck,
  Compass,
  Cpu,
  Monitor,
  Database,
  Plus,
  Radio,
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
  const [viewMode, setViewMode] = useState<'grid' | 'table'>(() => (sessionStorage.getItem('devices_viewMode') as 'grid' | 'table') || 'grid')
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
    // Initial fetch
    fetchDevices()

    // Establish WebSocket listener to refresh devices list in real-time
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
          console.log('Discovered Devices: Refreshing list due to real-time event...')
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

  // Filter logic
  const filteredDevices = devices.filter((d) => {
    if (scope === 'managed' && d.managementState !== 'MANAGED') return false
    if (scope === 'monitored' && d.managementState === 'MANAGED') return false

    const currentIdentity = d.identities?.find((id) => id.current)
    const matchesSearch =
      d.displayName.toLowerCase().includes(search.toLowerCase()) ||
      (d.manufacturer ? d.manufacturer.toLowerCase().includes(search.toLowerCase()) : false) ||
      (d.model ? d.model.toLowerCase().includes(search.toLowerCase()) : false) ||
      (currentIdentity?.ipAddress ? currentIdentity.ipAddress.includes(search) : false) ||
      (currentIdentity?.macAddress ? currentIdentity.macAddress.toLowerCase().includes(search.toLowerCase()) : false)

    const matchesStatus = statusFilter === 'ALL' || d.status === statusFilter
    const matchesType = typeFilter === 'ALL' || d.deviceType === typeFilter
    const matchesMgmtState = mgmtStateFilter === 'ALL' || d.managementState === mgmtStateFilter

    return matchesSearch && matchesStatus && matchesType && matchesMgmtState
  })

  const getDeviceIcon = (type: string) => {
    switch (type) {
      case 'ROUTER':
        return <Compass className="w-5 h-5 text-accent-primary" />
      case 'SERVER':
        return <Cpu className="w-5 h-5 text-accent-info" />
      case 'NAS':
        return <Database className="w-5 h-5 text-accent-success" />
      case 'PHONE':
        return <Smartphone className="w-5 h-5 text-accent-warning" />
      default:
        return <Monitor className="w-5 h-5 text-text-secondary" />
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="w-8 h-8 border-4 border-accent-primary border-t-transparent rounded-full animate-spin" />
      </div>
    )
  }

  return (
    <div className="space-y-6 animate-fade-in select-none">
      {/* Title */}
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Devices & Infrastructure</h1>
          <p className="text-text-secondary text-sm">
            {scope === 'managed'
              ? 'Operational servers and managed nodes with package & patch management'
              : scope === 'monitored'
              ? 'Connected network clients, mobile devices, IoT, and presence monitoring'
              : 'Review and manage all identified systems on your local subnets'}
          </p>
        </div>
        <button
          onClick={() => setShowAddModal(true)}
          className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-accent-primary hover:bg-accent-primary/90 text-text-primary text-xs font-bold uppercase tracking-wider cursor-pointer transition-colors shadow-lg"
        >
          <Plus className="w-4 h-4" />
          Add Device
        </button>
      </div>

      {/* Scope Selector: Managed vs Monitored */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-2 rounded-2xl bg-bg-surface border border-border-subtle">
        <div className="flex items-center gap-2 overflow-x-auto w-full sm:w-auto">
          <button
            type="button"
            onClick={() => setScope('managed')}
            className={`flex items-center gap-2.5 px-4 py-2.5 rounded-xl text-xs font-bold uppercase tracking-wider transition-all cursor-pointer whitespace-nowrap ${
              scope === 'managed'
                ? 'bg-accent-primary text-text-primary shadow-md'
                : 'text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised'
            }`}
          >
            <Server className="w-4 h-4" />
            Managed Nodes
            <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono ${
              scope === 'managed' ? 'bg-black/25 text-text-primary' : 'bg-bg-surface-raised text-text-secondary'
            }`}>
              {managedCount}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setScope('monitored')}
            className={`flex items-center gap-2.5 px-4 py-2.5 rounded-xl text-xs font-bold uppercase tracking-wider transition-all cursor-pointer whitespace-nowrap ${
              scope === 'monitored'
                ? 'bg-accent-primary text-text-primary shadow-md'
                : 'text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised'
            }`}
          >
            <Radio className="w-4 h-4" />
            Monitored Presence
            <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono ${
              scope === 'monitored' ? 'bg-black/25 text-text-primary' : 'bg-bg-surface-raised text-text-secondary'
            }`}>
              {monitoredCount}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setScope('all')}
            className={`flex items-center gap-2 px-3 py-2.5 rounded-xl text-xs font-bold uppercase tracking-wider transition-all cursor-pointer whitespace-nowrap ${
              scope === 'all'
                ? 'bg-accent-primary text-text-primary shadow-md'
                : 'text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised'
            }`}
          >
            All ({devices.length})
          </button>
        </div>

        <div className="hidden lg:flex items-center gap-2 text-xs text-text-muted pr-2">
          {scope === 'managed' && (
            <span className="flex items-center gap-1.5 text-accent-primary font-medium">
              <ShieldCheck className="w-4 h-4" />
              Showing only nodes with active/locked management
            </span>
          )}
          {scope === 'monitored' && (
            <span className="flex items-center gap-1.5 text-text-secondary font-medium">
              <Radio className="w-4 h-4 text-accent-warning" />
              Showing unmanaged sightings & mobile clients
            </span>
          )}
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-4 rounded-2xl bg-bg-surface border border-border-subtle">
        <div className="flex flex-wrap items-center gap-3 flex-1">
          {/* Search */}
          <div className="relative w-full sm:w-64">
            <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-text-muted">
              <Search className="w-4 h-4" />
            </div>
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-bg-surface-raised border border-border-subtle rounded-xl py-2 pl-10 pr-4 text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent-primary transition-colors"
              placeholder="Search by name, IP, MAC..."
            />
          </div>

          {/* Type Filter */}
          <div className="relative">
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="bg-bg-surface-raised border border-border-subtle rounded-xl py-2 px-4 pr-8 text-xs text-text-primary focus:outline-none focus:border-accent-primary appearance-none cursor-pointer"
            >
              <option value="ALL">All Categories</option>
              <option value="ROUTER">Routers</option>
              <option value="NAS">NAS Storage</option>
              <option value="SERVER">Servers</option>
              <option value="PHONE">Mobile Phones</option>
              <option value="IOT">IoT Devices</option>
              <option value="WORKSTATION">Workstations</option>
            </select>
            <SlidersHorizontal className="w-3.5 h-3.5 absolute right-3.5 top-1/2 -translate-y-1/2 text-text-secondary pointer-events-none" />
          </div>

          {/* Status Filter */}
          <div className="relative">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="bg-bg-surface-raised border border-border-subtle rounded-xl py-2 px-4 pr-8 text-xs text-text-primary focus:outline-none focus:border-accent-primary appearance-none cursor-pointer"
            >
              <option value="ALL">All Statuses</option>
              <option value="ONLINE">Online Only</option>
              <option value="OFFLINE">Offline Only</option>
            </select>
            <SlidersHorizontal className="w-3.5 h-3.5 absolute right-3.5 top-1/2 -translate-y-1/2 text-text-secondary pointer-events-none" />
          </div>

          {/* Mgmt State Filter (only in 'all' scope) */}
          {scope === 'all' && (
            <div className="relative">
              <select
                value={mgmtStateFilter}
                onChange={(e) => setMgmtStateFilter(e.target.value)}
                className="bg-bg-surface-raised border border-border-subtle rounded-xl py-2 px-4 pr-8 text-xs text-text-primary focus:outline-none focus:border-accent-primary appearance-none cursor-pointer"
              >
                <option value="ALL">All States</option>
                <option value="MANAGED">Managed (Locked)</option>
                <option value="DISCOVERED">Unmanaged</option>
                <option value="IGNORED">Ignored</option>
              </select>
              <SlidersHorizontal className="w-3.5 h-3.5 absolute right-3.5 top-1/2 -translate-y-1/2 text-text-secondary pointer-events-none" />
            </div>
          )}
        </div>

        {/* View Toggle */}
        <div className="flex items-center gap-1.5 p-1 rounded-xl bg-bg-surface-raised border border-border-subtle">
          <button
            onClick={() => setViewMode('grid')}
            className={`p-2 rounded-lg cursor-pointer transition-colors ${
              viewMode === 'grid'
                ? 'bg-bg-surface border border-border-subtle text-accent-primary shadow-sm glow-primary'
                : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            <Grid className="w-4.5 h-4.5" />
          </button>
          <button
            onClick={() => setViewMode('table')}
            className={`p-2 rounded-lg cursor-pointer transition-colors ${
              viewMode === 'table'
                ? 'bg-bg-surface border border-border-subtle text-accent-primary shadow-sm glow-primary'
                : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            <List className="w-4.5 h-4.5" />
          </button>
        </div>
      </div>

      <div className="mb-6">
        <ScannerProgressWidget />
      </div>

      {/* Empty State */}
      {filteredDevices.length === 0 && (
        <div className="p-12 text-center border border-dashed border-border-subtle rounded-2xl bg-bg-surface/30 space-y-3">
          {scope === 'managed' && managedCount === 0 ? (
            <div>
              <Server className="w-10 h-10 text-accent-primary mx-auto mb-3 opacity-60" />
              <h3 className="font-bold text-sm text-text-primary">No Managed Infrastructure Yet</h3>
              <p className="text-text-secondary text-xs max-w-md mx-auto mt-1 mb-4">
                Discovered devices on your network (such as servers, workstations, and routers) can be promoted to Managed Nodes from the Monitored Presence tab.
              </p>
              <button
                type="button"
                onClick={() => setScope('monitored')}
                className="px-4 py-2 rounded-xl bg-accent-primary/10 border border-accent-primary/30 text-accent-primary text-xs font-bold uppercase tracking-wider hover:bg-accent-primary hover:text-text-primary transition-all cursor-pointer"
              >
                Switch to Monitored Presence ({monitoredCount})
              </button>
            </div>
          ) : (
            <p className="text-text-secondary text-sm">No devices found matching the selected search criteria.</p>
          )}
        </div>
      )}

      {/* Grid Mode */}
      {viewMode === 'grid' && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-6">
          {filteredDevices.map((device) => {
            const currentIdentity = device.identities?.find((id) => id.current)
            const isManaged = device.managementState === 'MANAGED'

            return (
              <Link
                key={device.id}
                to="/devices/$id"
                params={{ id: device.id }}
                className="bg-bg-surface border border-border-subtle hover:border-accent-primary/20 rounded-2xl p-5 shadow-md flex flex-col justify-between min-h-[250px] group transition-all duration-300 hover:-translate-y-1 hover:shadow-accent-primary/5 glow-primary"
              >
                <div>
                  <div className="flex justify-between items-start gap-2">
                    <div className="p-2.5 rounded-xl bg-bg-surface-raised border border-border-subtle">
                      {getDeviceIcon(device.deviceType)}
                    </div>

                    {/* Status & Management badges */}
                    <div className="flex flex-col items-end gap-1.5">
                      <div className="flex items-center gap-1.5">
                        <span className={`w-2 h-2 rounded-full ${
                          device.status === 'ONLINE' ? 'bg-accent-success animate-pulse' : 'bg-accent-danger'
                        }`} />
                        <span className="text-[10px] uppercase font-bold tracking-wider text-text-secondary">
                          {device.status}
                        </span>
                      </div>

                      {isManaged ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-accent-primary/15 border border-accent-primary/30 text-accent-primary text-[9px] font-bold uppercase tracking-wider">
                          <ShieldCheck className="w-3 h-3" />
                          Managed Node
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-bg-surface-raised border border-border-subtle text-text-muted text-[9px] font-bold uppercase tracking-wider">
                          <Radio className="w-3 h-3 text-accent-warning" />
                          Monitored
                        </span>
                      )}

                      {device.rebootRequired && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-accent-warning/20 border border-accent-warning/40 text-accent-warning text-[9px] font-bold uppercase tracking-wider animate-pulse">
                          <AlertTriangle className="w-3 h-3" />
                          Reboot
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="mt-4 space-y-1">
                    <h3 className="font-bold text-sm text-text-primary group-hover:text-accent-primary transition-colors truncate">
                      {device.displayName}
                    </h3>
                    <p className="font-mono text-xs text-text-secondary truncate flex items-center gap-1.5">
                      <span>{currentIdentity?.ipAddress || 'No IP'}</span>
                      {currentIdentity?.hostname && (
                        <span className="text-[10px] text-text-muted font-sans truncate">
                          ({currentIdentity.hostname})
                        </span>
                      )}
                    </p>
                    {device.osProfile?.displayName && (
                      <p className="text-[10px] text-accent-info font-medium truncate">
                        {device.osProfile.displayName}
                      </p>
                    )}
                  </div>
                </div>

                <div className="mt-4 flex flex-col gap-2">
                  <div className="border-t border-border-subtle pt-3 flex items-center justify-between text-[11px] text-text-muted">
                    <div className="flex flex-col">
                      <span className="uppercase text-[9px] font-bold text-text-muted tracking-wider">Fingerprint</span>
                      <div className="flex items-center gap-1.5 mt-0.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-accent-info" />
                        <span className="font-semibold text-text-secondary">
                          {Math.round(device.confidenceScore * 100)}% Match
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {!isManaged && (
                        <button
                          type="button"
                          onClick={(e) => handlePromoteToManaged(e, device.id)}
                          className="px-2.5 py-1 rounded-lg bg-accent-primary/10 hover:bg-accent-primary hover:text-white border border-accent-primary/20 text-accent-primary text-[10px] font-bold uppercase tracking-wider transition-all cursor-pointer"
                          title="Promote to Managed Node"
                        >
                          Manage
                        </button>
                      )}
                      <ChevronRight className="w-4 h-4 text-text-muted group-hover:text-text-primary group-hover:translate-x-0.5 transition-all" />
                    </div>
                  </div>

                  <div className="border-t border-border-subtle pt-2 flex items-center justify-between text-[11px] text-text-muted">
                    <span className="uppercase text-[9px] font-bold text-text-muted tracking-wider">Scan Status</span>
                    <span className={`inline-flex items-center px-1.5 py-0.5 rounded-md text-[9px] font-bold uppercase tracking-wider ${
                      device.portScanState === 'FULLY_SCANNED' ? 'bg-emerald-500/10 border border-emerald-500/20 text-emerald-400' :
                      device.portScanState === 'SCAN_IN_PROGRESS' ? 'bg-blue-500/10 border border-blue-500/20 text-blue-400 animate-pulse' :
                      'bg-slate-500/10 border border-slate-500/20 text-slate-400'
                    }`}>
                      {device.portScanState?.replace(/_/g, ' ') || 'PENDING'}
                    </span>
                  </div>
                </div>
              </Link>
            )
          })}
        </div>
      )}

      {/* Table Mode */}
      {viewMode === 'table' && filteredDevices.length > 0 && (
        <div className="bg-bg-surface border border-border-subtle rounded-2xl overflow-hidden shadow-lg">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border-subtle bg-bg-surface-raised/40 text-[10px] uppercase tracking-wider font-semibold text-text-secondary">
                  <th className="py-4 px-6">Status</th>
                  <th className="py-4 px-6">Role</th>
                  <th className="py-4 px-6">Name</th>
                  <th className="py-4 px-6">IP / MAC</th>
                  <th className="py-4 px-6">Category</th>
                  <th className="py-4 px-6">Operating System</th>
                  <th className="py-4 px-6">Scan Status</th>
                  <th className="py-4 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {filteredDevices.map((device) => {
                  const currentIdentity = device.identities?.find((id) => id.current)
                  const isManaged = device.managementState === 'MANAGED'

                  return (
                    <tr key={device.id} className="hover:bg-bg-surface-raised/30 transition-colors">
                      <td className="py-4 px-6">
                        <div className="flex items-center gap-2">
                          <span className={`w-2.5 h-2.5 rounded-full ${
                            device.status === 'ONLINE' ? 'bg-accent-success animate-pulse' : 'bg-accent-danger'
                          }`} />
                          <span className="uppercase text-[10px] font-bold text-text-secondary">
                            {device.status}
                          </span>
                        </div>
                        {device.rebootRequired && (
                          <div className="mt-1">
                            <span className="px-1.5 py-0.5 rounded-md bg-accent-warning/20 border border-accent-warning/40 text-accent-warning text-[9px] font-bold uppercase tracking-wider animate-pulse">
                              Reboot
                            </span>
                          </div>
                        )}
                      </td>
                      <td className="py-4 px-6">
                        {isManaged ? (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-accent-primary/10 border border-accent-primary/30 text-accent-primary text-[10px] font-bold uppercase tracking-wider">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            Managed
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-bg-surface-raised border border-border-subtle text-text-muted text-[10px] font-bold uppercase tracking-wider">
                            <Radio className="w-3.5 h-3.5 text-accent-warning" />
                            Monitored
                          </span>
                        )}
                      </td>
                      <td className="py-4 px-6">
                        <div className="font-semibold text-text-primary">{device.displayName}</div>
                        <div className="text-[10px] text-text-secondary mt-0.5">{device.manufacturer} {device.model}</div>
                      </td>
                      <td className="py-4 px-6">
                        <div className="font-mono text-text-primary flex items-center gap-1.5">
                          <span>{currentIdentity?.ipAddress || '-'}</span>
                          {currentIdentity?.hostname && (
                            <span className="text-[10px] text-text-secondary font-sans">
                              ({currentIdentity.hostname})
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[10px] text-text-secondary mt-0.5">{currentIdentity?.macAddress || '-'}</div>
                      </td>
                      <td className="py-4 px-6">
                        <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-bg-surface-raised border border-border-subtle font-semibold">
                          {getDeviceIcon(device.deviceType)}
                          <span className="text-[10px] text-text-secondary">{device.deviceType}</span>
                        </div>
                      </td>
                      <td className="py-4 px-6 text-text-primary">
                        <div>{device.osFamily} {device.osVersion}</div>
                        {device.osProfile?.displayName && (
                          <div className="text-[10px] text-accent-info font-medium">{device.osProfile.displayName}</div>
                        )}
                      </td>
                      <td className="py-4 px-6">
                        <span className={`inline-flex items-center px-2 py-1 rounded-md text-[10px] font-bold uppercase tracking-wider ${
                          device.portScanState === 'FULLY_SCANNED' ? 'bg-emerald-500/10 border border-emerald-500/20 text-emerald-400' :
                          device.portScanState === 'SCAN_IN_PROGRESS' ? 'bg-blue-500/10 border border-blue-500/20 text-blue-400 animate-pulse' :
                          'bg-slate-500/10 border border-slate-500/20 text-slate-400'
                        }`}>
                          {device.portScanState?.replace(/_/g, ' ') || 'PENDING'}
                        </span>
                      </td>
                      <td className="py-4 px-6 text-right">
                        <div className="flex items-center justify-end gap-2">
                          {!isManaged && (
                            <button
                              type="button"
                              onClick={(e) => handlePromoteToManaged(e, device.id)}
                              className="px-2.5 py-1 rounded-lg bg-accent-primary/10 hover:bg-accent-primary hover:text-white border border-accent-primary/20 text-accent-primary text-[10px] font-bold uppercase tracking-wider transition-all cursor-pointer"
                              title="Promote to Managed Node"
                            >
                              Manage
                            </button>
                          )}
                          <Link
                            to="/devices/$id"
                            params={{ id: device.id }}
                            className="inline-flex items-center justify-center p-2 rounded-xl bg-bg-surface-raised border border-border-subtle hover:bg-accent-primary/10 hover:border-accent-primary/30 text-text-secondary hover:text-accent-primary cursor-pointer transition-colors"
                          >
                            <ChevronRight className="w-4 h-4" />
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

      {showAddModal && (
        <AddDeviceModal 
          onClose={() => setShowAddModal(false)} 
          onDeviceAdded={() => fetchDevices()} 
        />
      )}
    </div>
  )
}

