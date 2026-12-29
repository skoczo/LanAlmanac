import React, { useEffect, useState } from 'react'
import { Link, useParams } from '@tanstack/react-router'
import { useAuth } from '../lib/auth/auth-context'
import { useVault } from '../lib/vault/vault-context'
import {
  ArrowLeft,
  Calendar,
  Eye,
  EyeOff,
  KeyRound,
  MapPin,
  ShieldCheck,
  Clock,
  Plus,
  Edit2,
  Save,
  X,
  Trash2,
  Wifi,
  Terminal as TerminalIcon,
  RefreshCcw,
  Radio,
  AlertTriangle,
  ExternalLink,
} from 'lucide-react'
import { Terminal } from '../components/Terminal'
import { DevicePackagesTab } from '../components/packages/DevicePackagesTab'
import { DeviceVulnerabilitiesTab } from '../components/packages/DeviceVulnerabilitiesTab'
import { DeviceContainersTab } from '../components/device/DeviceContainersTab'
import { DeviceIdentitiesTab } from '../components/device/DeviceIdentitiesTab'
import { DeviceFingerprintTab } from '../components/device/DeviceFingerprintTab'
import { DeviceCorrelationTab } from '../components/device/DeviceCorrelationTab'
import { DeviceStatusHistoryTab } from '../components/device/DeviceStatusHistoryTab'
import {
  CorrelationEvent,
  CREDENTIAL_CATEGORIES,
  Device,
  NetworkLink,
  StatusHistoryEvent,
} from '../components/device/types'
import { useNavigate } from '@tanstack/react-router'

type TabType =
  | 'overview'
  | 'packages'
  | 'containers'
  | 'vulnerabilities'
  | 'identities'
  | 'fingerprint'
  | 'correlation'
  | 'status_history'
  | 'services'
  | 'credentials'
  | 'connections'
  | 'settings'

export const DeviceDetail: React.FC = () => {
  const { id: deviceId } = useParams({ strict: false }) as { id: string }
  const { apiClient } = useAuth()

  const [device, setDevice] = useState<Device | null>(null)
  const [correlationHistory, setCorrelationHistory] = useState<CorrelationEvent[]>([])
  const [statusHistory, setStatusHistory] = useState<StatusHistoryEvent[]>([])
  const [links, setLinks] = useState<NetworkLink[]>([])
  const [allDevices, setAllDevices] = useState<Device[]>([])
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState<TabType>(() => {
    const param =
      typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('tab') : null
    if (param === 'updates') return 'packages'
    const validTabs: TabType[] = [
      'overview',
      'packages',
      'containers',
      'vulnerabilities',
      'identities',
      'fingerprint',
      'correlation',
      'status_history',
      'services',
      'credentials',
      'connections',
      'settings',
    ]
    if (param && validTabs.includes(param as TabType)) {
      return param as TabType
    }
    return 'overview'
  })
  const [newLabel, setNewLabel] = useState('')
  const [showAddLink, setShowAddLink] = useState(false)
  const [newLink, setNewLink] = useState({ targetDeviceId: '' })
  const [deviceSearch, setDeviceSearch] = useState('')

  const { sealed, setShowUnsealModal } = useVault()

  const [showAddCred, setShowAddCred] = useState(false)
  const [editingCredId, setEditingCredId] = useState<string | null>(null)
  const [newCred, setNewCred] = useState<{
    label: string
    type: string
    username: string
    secret: string
    port: string
    categories: string[]
    reassignExclusiveCategories: boolean
  }>({
    label: '',
    type: 'SSH_KEY',
    username: '',
    secret: '',
    port: '',
    categories: [],
    reassignExclusiveCategories: true,
  })
  const [revealedCreds, setRevealedCreds] = useState<Record<string, string>>({})

  const [showAddService, setShowAddService] = useState(false)
  const [editingServiceId, setEditingServiceId] = useState<string | null>(null)
  const [newService, setNewService] = useState({
    label: '',
    type: 'SSH',
    protocol: 'TCP',
    port: '22',
    credentialId: '',
  })
  const [activeTerminalCredId, setActiveTerminalCredId] = useState<string | null>(null)
  const [activeTerminalSessionId, setActiveTerminalSessionId] = useState<string | null>(null)
  const [terminalSessions, setTerminalSessions] = useState<
    {
      id: string
      deviceId: string
      credentialId: string
      username: string
      ipAddress: string
      port: number
      createdAt: string
      lastActiveAt: string
      attached: boolean
    }[]
  >([])

  const fetchTerminalSessions = React.useCallback(async () => {
    if (!deviceId) return
    try {
      const data = await apiClient<
        {
          id: string
          deviceId: string
          credentialId: string
          username: string
          ipAddress: string
          port: number
          createdAt: string
          lastActiveAt: string
          attached: boolean
        }[]
      >(`/api/devices/${deviceId}/terminal/sessions`)
      setTerminalSessions(data || [])
    } catch {
      // Ignore background fetch error
    }
  }, [deviceId, apiClient])

  useEffect(() => {
    void fetchTerminalSessions()
  }, [fetchTerminalSessions])

  const handleTerminateSession = async (sessionId: string) => {
    try {
      await apiClient(`/api/devices/${deviceId}/terminal/sessions/${sessionId}`, {
        method: 'DELETE',
      })
      await fetchTerminalSessions()
    } catch (err) {
      console.error('Failed to terminate session', err)
    }
  }

  const [isEditing, setIsEditing] = useState(false)
  const [editForm, setEditForm] = useState({
    displayName: '',
    deviceType: '',
    manufacturer: '',
    model: '',
    osFamily: '',
    osVersion: '',
    locationNote: '',
  })

  useEffect(() => {
    if (!deviceId) return

    Promise.all([
      apiClient<Device>(`/api/devices/${deviceId}`),
      apiClient<CorrelationEvent[]>(`/api/devices/${deviceId}/correlation-history`).catch(() => []),
      apiClient<StatusHistoryEvent[]>(`/api/devices/${deviceId}/status-history`).catch(() => []),
      apiClient<NetworkLink[]>(`/api/devices/${deviceId}/links`).catch(() => []),
    ])
      .then(([deviceData, correlationData, statusData, linksData]) => {
        setDevice(deviceData)
        setCorrelationHistory(correlationData)
        setStatusHistory(statusData)
        setLinks(linksData)
        setLoading(false)
      })
      .catch((err) => {
        console.error(err)
        setLoading(false)
      })
  }, [deviceId, apiClient])

  const navigate = useNavigate()
  const isManaged = device?.managementState === 'MANAGED'

  useEffect(() => {
    if (device && !isManaged) {
      const managedOnlyTabs: TabType[] = ['packages', 'vulnerabilities', 'credentials']
      if (managedOnlyTabs.includes(activeTab)) {
        setActiveTab('overview')
      }
    }
  }, [device, isManaged, activeTab])

  const handleDeleteDevice = async () => {
    if (
      !window.confirm(
        'Are you sure you want to permanently delete this device? This will remove all associated credentials and fingerprints.'
      )
    ) {
      return
    }
    try {
      await apiClient(`/api/devices/${deviceId}`, { method: 'DELETE' })
      void navigate({ to: '/devices' })
    } catch (err: unknown) {
      alert('Failed to delete device: ' + (err instanceof Error ? err.message : 'Unknown error'))
    }
  }

  const handleSaveEdits = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!device) return
    try {
      await apiClient(`/api/devices/${deviceId}`, {
        method: 'PUT',
        body: JSON.stringify(editForm),
      })
      const deviceData = await apiClient<Device>(`/api/devices/${deviceId}`)
      setDevice(deviceData)
      setIsEditing(false)
    } catch (err) {
      console.error(err)
    }
  }

  const handleUpdateManagementState = async (state: string) => {
    try {
      const updatedDevice = await apiClient<Device>(`/api/devices/${deviceId}/state`, {
        method: 'PUT',
        body: JSON.stringify({ managementState: state }),
      })
      setDevice(updatedDevice)
    } catch (e) {
      console.error(e)
    }
  }

  const handleTrustSshKey = async (serviceId: string) => {
    try {
      const updatedDevice = await apiClient<Device>(
        `/api/devices/${deviceId}/services/${serviceId}/trust-ssh-key`,
        {
          method: 'PUT',
        }
      )
      setDevice(updatedDevice)
    } catch (e) {
      console.error(e)
    }
  }

  const handleAddLabel = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newLabel || !device) return
    const updatedLabels = [...(device.labels || []), newLabel]
    try {
      const updatedDevice = await apiClient<Device>(`/api/devices/${deviceId}/labels`, {
        method: 'PUT',
        body: JSON.stringify(updatedLabels),
      })
      setDevice(updatedDevice)
      setNewLabel('')
    } catch (e) {
      console.error(e)
    }
  }

  const handleRemoveLabel = async (labelToRemove: string) => {
    if (!device) return
    const updatedLabels = (device.labels || []).filter((l) => l !== labelToRemove)
    try {
      const updatedDevice = await apiClient<Device>(`/api/devices/${deviceId}/labels`, {
        method: 'PUT',
        body: JSON.stringify(updatedLabels),
      })
      setDevice(updatedDevice)
    } catch (e) {
      console.error(e)
    }
  }

  const handleSaveCredential = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      if (editingCredId) {
        await apiClient(`/api/credentials/${editingCredId}`, {
          method: 'PUT',
          body: JSON.stringify(newCred),
        })
      } else {
        await apiClient(`/api/credentials/device/${deviceId}`, {
          method: 'POST',
          body: JSON.stringify(newCred),
        })
      }
      const deviceData = await apiClient<Device>(`/api/devices/${deviceId}`)
      setDevice(deviceData)
      setShowAddCred(false)
      setEditingCredId(null)
      setNewCred({
        label: '',
        type: 'SSH_KEY',
        username: '',
        secret: '',
        port: '',
        categories: [],
        reassignExclusiveCategories: true,
      })
    } catch (err) {
      console.error(err)
    }
  }

  const toggleRevealCred = async (credId: string) => {
    if (revealedCreds[credId]) {
      const newRevealed = { ...revealedCreds }
      delete newRevealed[credId]
      setRevealedCreds(newRevealed)
    } else {
      if (sealed) {
        setShowUnsealModal(true)
        return
      }
      try {
        const res = await apiClient<{ secret: string }>(`/api/credentials/${credId}/reveal`)
        setRevealedCreds((prev) => ({ ...prev, [credId]: res.secret }))
      } catch (err) {
        console.error(err)
      }
    }
  }

  const handleRescan = async () => {
    try {
      await apiClient(`/api/scanner/scan/${deviceId}`, { method: 'POST' })
      const deviceData = await apiClient<Device>(`/api/devices/${deviceId}`)
      setDevice(deviceData)
    } catch (err) {
      console.error(err)
    }
  }

  const handleDeleteCred = async (credId: string) => {
    try {
      await apiClient(`/api/credentials/${credId}`, { method: 'DELETE' })
      const deviceData = await apiClient<Device>(`/api/devices/${deviceId}`)
      setDevice(deviceData)
    } catch (err) {
      console.error(err)
    }
  }

  const handleAddLink = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await apiClient(`/api/devices/${deviceId}/links`, {
        method: 'POST',
        body: JSON.stringify(newLink),
      })
      const linksData = await apiClient<NetworkLink[]>(`/api/devices/${deviceId}/links`)
      setLinks(linksData)
      setShowAddLink(false)
      setNewLink({ targetDeviceId: '' })
      setDeviceSearch('')
    } catch (err) {
      console.error(err)
    }
  }

  const handleDeleteLink = async (linkId: string) => {
    try {
      await apiClient(`/api/devices/links/${linkId}`, { method: 'DELETE' })
      const linksData = await apiClient<NetworkLink[]>(`/api/devices/${deviceId}/links`)
      setLinks(linksData)
    } catch (err) {
      console.error(err)
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="w-8 h-8 border-4 border-accent-primary border-t-transparent rounded-full animate-spin" />
      </div>
    )
  }

  if (!device) {
    return (
      <div className="text-center p-8 bg-bg-surface border border-border-subtle rounded-2xl">
        <p className="text-text-secondary">Device not found or error loading.</p>
        <Link to="/devices" className="text-accent-primary mt-4 inline-block hover:underline">
          Back to Devices List
        </Link>
      </div>
    )
  }

  const currentIdentity = device.identities?.find((id) => id.current)
  const latestFingerprint = device.fingerprints?.[0]

  return (
    <div className="space-y-6 animate-fade-in select-none">
      {activeTerminalCredId && (
        <div className="fixed inset-0 z-50 bg-bg-base/90 backdrop-blur-sm flex items-center justify-center p-8 animate-fade-in">
          <div className="w-full h-full max-w-6xl max-h-[800px]">
            <Terminal
              deviceId={device.id}
              credentialId={activeTerminalCredId}
              sessionId={activeTerminalSessionId}
              onClose={() => {
                setActiveTerminalCredId(null)
                setActiveTerminalSessionId(null)
                void fetchTerminalSessions()
              }}
            />
          </div>
        </div>
      )}

      {/* Header */}
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <Link
            to="/devices"
            className="p-2.5 rounded-xl bg-bg-surface border border-border-subtle hover:bg-bg-surface-raised text-text-secondary hover:text-text-primary transition-all cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex items-center gap-3">
              <h1 className="text-xl font-bold tracking-tight">{device.displayName}</h1>
              <span
                className={`w-2 h-2 rounded-full ${
                  device.status === 'ONLINE'
                    ? 'bg-accent-success animate-pulse'
                    : 'bg-accent-danger'
                }`}
              />
              <span className="text-[10px] font-bold uppercase tracking-wider text-text-secondary">
                {device.status}
              </span>

              {isManaged ? (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[9px] font-bold uppercase tracking-wider bg-accent-primary/10 border border-accent-primary/20 text-accent-primary">
                  <ShieldCheck className="w-3 h-3" />
                  Managed Node
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[9px] font-bold uppercase tracking-wider bg-bg-surface-raised border border-border-subtle text-text-secondary">
                  <Radio className="w-3 h-3 text-accent-warning" />
                  Monitored Presence
                </span>
              )}

              {device.rebootRequired && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[9px] font-bold uppercase tracking-wider bg-accent-danger/10 border border-accent-danger/20 text-accent-danger animate-pulse">
                  <AlertTriangle className="w-3 h-3" />
                  Reboot Required
                </span>
              )}

              <span
                className={`inline-flex items-center px-1.5 py-0.5 rounded-md text-[9px] font-bold uppercase tracking-wider ${
                  device.portScanState === 'FULLY_SCANNED'
                    ? 'bg-emerald-500/10 border border-emerald-500/20 text-emerald-400'
                    : device.portScanState === 'SCAN_IN_PROGRESS'
                      ? 'bg-blue-500/10 border border-blue-500/20 text-blue-400 animate-pulse'
                      : 'bg-slate-500/10 border border-slate-500/20 text-slate-400'
                }`}
              >
                {device.portScanState?.replace(/_/g, ' ') || 'PENDING'}
              </span>
            </div>
            <p className="text-xs text-text-secondary font-mono mt-0.5">
              {currentIdentity?.ipAddress || 'Unknown IP'} · {device.manufacturer} {device.model}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleRescan}
            disabled={device.portScanState === 'SCAN_IN_PROGRESS'}
            className="flex items-center gap-2 px-3 py-2 rounded-xl bg-bg-surface border border-border-subtle hover:bg-bg-surface-raised text-text-secondary hover:text-text-primary transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            title="Rescan Ports"
          >
            <RefreshCcw
              className={`w-4 h-4 ${device.portScanState === 'SCAN_IN_PROGRESS' ? 'animate-spin' : ''}`}
            />
            <span className="text-xs font-semibold uppercase tracking-wider">Rescan</span>
          </button>

          <button
            onClick={handleDeleteDevice}
            className="p-2.5 rounded-xl bg-bg-surface border border-border-subtle hover:bg-accent-danger/10 text-text-secondary hover:text-accent-danger transition-all cursor-pointer"
            title="Delete Device"
          >
            <Trash2 className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Navigation tabs */}
      <div className="flex items-center border-b border-border-subtle gap-2 overflow-x-auto">
        {(isManaged
          ? [
              { id: 'overview', label: 'Overview' },
              { id: 'packages', label: 'Packages & Updates' },
              { id: 'containers', label: 'Containers' },
              { id: 'vulnerabilities', label: 'Vulnerabilities' },
              { id: 'services', label: 'Services' },
              { id: 'credentials', label: 'Credentials' },
              { id: 'identities', label: 'Identities' },
              { id: 'fingerprint', label: 'Fingerprint' },
              { id: 'correlation', label: 'Correlation' },
              { id: 'status_history', label: 'Status History' },
              { id: 'connections', label: 'Connections' },
              { id: 'settings', label: 'Settings' },
            ]
          : [
              { id: 'overview', label: 'Overview' },
              { id: 'identities', label: 'Identities' },
              { id: 'fingerprint', label: 'Fingerprint' },
              { id: 'services', label: 'Services' },
              { id: 'correlation', label: 'Correlation' },
              { id: 'status_history', label: 'Status History' },
              { id: 'connections', label: 'Connections' },
              { id: 'settings', label: 'Settings' },
            ]
        ).map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id as TabType)}
            className={`py-3.5 px-5 text-xs font-semibold uppercase tracking-wider border-b-2 cursor-pointer transition-all whitespace-nowrap ${
              activeTab === tab.id
                ? 'border-accent-primary text-accent-primary'
                : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Tab Contents */}
      <div className="mt-6">
        {/* OVERVIEW TAB */}
        {activeTab === 'overview' && (
          <div className="space-y-6">
            {!isManaged && (
              <div className="p-4 rounded-2xl bg-bg-surface border border-border-subtle shadow-md flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-xl bg-accent-warning/10 border border-accent-warning/20 text-accent-warning shrink-0">
                    <Radio className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-text-primary text-sm">
                        Monitored Network Device
                      </span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider bg-bg-surface-raised border border-border-subtle text-text-secondary">
                        Presence Only
                      </span>
                    </div>
                    <p className="text-xs text-text-secondary mt-0.5">
                      This system is discovered and tracked for network presence, traffic, and
                      fingerprint changes. Promote to a Managed Node to unlock package inventory,
                      system updates, and credential management.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleUpdateManagementState('MANAGED')}
                  className="px-4 py-2 rounded-xl bg-accent-primary hover:bg-accent-primary/90 text-white font-semibold text-xs transition-all shadow-md cursor-pointer whitespace-nowrap flex items-center gap-2 shrink-0"
                >
                  <ShieldCheck className="w-4 h-4" />
                  Promote to Managed Node
                </button>
              </div>
            )}

            {isManaged && device.rebootRequired && (
              <div className="p-4 rounded-2xl bg-accent-danger/10 border border-accent-danger/30 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-xl bg-accent-danger/20 text-accent-danger shrink-0">
                    <AlertTriangle className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="font-semibold text-text-primary text-sm">
                      System Reboot Required
                    </div>
                    <p className="text-xs text-text-secondary mt-0.5">
                      Recent kernel or package updates require a system reboot to take full effect.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab('packages')}
                  className="px-3 py-1.5 rounded-xl bg-accent-danger/20 hover:bg-accent-danger/30 border border-accent-danger/40 text-accent-danger font-semibold text-xs transition-all cursor-pointer whitespace-nowrap"
                >
                  View Packages & Updates
                </button>
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Specs card */}
              <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 shadow-lg relative">
                <div className="flex justify-between items-center mb-5">
                  <h3 className="font-bold text-sm tracking-tight">System Specifications</h3>
                  {!isEditing && (
                    <button
                      onClick={() => {
                        setEditForm({
                          displayName: device.displayName || '',
                          deviceType: device.deviceType || 'UNKNOWN',
                          manufacturer: device.manufacturer || '',
                          model: device.model || '',
                          osFamily: device.osFamily || '',
                          osVersion: device.osVersion || '',
                          locationNote: device.locationNote || '',
                        })
                        setIsEditing(true)
                      }}
                      className="text-text-secondary hover:text-accent-primary transition-colors cursor-pointer p-1 rounded-lg hover:bg-bg-surface-raised"
                    >
                      <Edit2 className="w-4 h-4" />
                    </button>
                  )}
                </div>

                {isEditing ? (
                  <form onSubmit={handleSaveEdits} className="space-y-4 text-xs">
                    <div>
                      <label htmlFor="edit-display-name" className="text-text-secondary block mb-1">
                        Display Name
                      </label>
                      <input
                        id="edit-display-name"
                        type="text"
                        value={editForm.displayName}
                        onChange={(e) => setEditForm({ ...editForm, displayName: e.target.value })}
                        className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg px-3 py-2 text-text-primary focus:border-accent-primary focus:outline-none"
                        required
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label
                          htmlFor="edit-device-type"
                          className="text-text-secondary block mb-1"
                        >
                          Device Type
                        </label>
                        <select
                          id="edit-device-type"
                          value={editForm.deviceType}
                          onChange={(e) => setEditForm({ ...editForm, deviceType: e.target.value })}
                          className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg px-3 py-2 text-text-primary focus:border-accent-primary focus:outline-none"
                        >
                          <option value="ROUTER">Router</option>
                          <option value="SWITCH">Switch</option>
                          <option value="FIREWALL">Firewall</option>
                          <option value="SERVER">Server</option>
                          <option value="NAS">NAS</option>
                          <option value="PRINTER">Printer</option>
                          <option value="IOT">IoT</option>
                          <option value="WORKSTATION">Workstation</option>
                          <option value="LAPTOP">Laptop</option>
                          <option value="PHONE">Phone</option>
                          <option value="TABLET">Tablet</option>
                          <option value="UNKNOWN">Unknown</option>
                        </select>
                      </div>
                      <div>
                        <label htmlFor="edit-location" className="text-text-secondary block mb-1">
                          Location
                        </label>
                        <input
                          id="edit-location"
                          type="text"
                          value={editForm.locationNote}
                          onChange={(e) =>
                            setEditForm({ ...editForm, locationNote: e.target.value })
                          }
                          className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg px-3 py-2 text-text-primary focus:border-accent-primary focus:outline-none"
                        />
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label
                          htmlFor="edit-manufacturer"
                          className="text-text-secondary block mb-1"
                        >
                          Manufacturer
                        </label>
                        <input
                          id="edit-manufacturer"
                          type="text"
                          value={editForm.manufacturer}
                          onChange={(e) =>
                            setEditForm({ ...editForm, manufacturer: e.target.value })
                          }
                          className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg px-3 py-2 text-text-primary focus:border-accent-primary focus:outline-none"
                        />
                      </div>
                      <div>
                        <label htmlFor="edit-model" className="text-text-secondary block mb-1">
                          Model
                        </label>
                        <input
                          id="edit-model"
                          type="text"
                          value={editForm.model}
                          onChange={(e) => setEditForm({ ...editForm, model: e.target.value })}
                          className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg px-3 py-2 text-text-primary focus:border-accent-primary focus:outline-none"
                        />
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label htmlFor="edit-os-family" className="text-text-secondary block mb-1">
                          OS Family
                        </label>
                        <input
                          id="edit-os-family"
                          type="text"
                          value={editForm.osFamily}
                          onChange={(e) => setEditForm({ ...editForm, osFamily: e.target.value })}
                          className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg px-3 py-2 text-text-primary focus:border-accent-primary focus:outline-none"
                        />
                      </div>
                      <div>
                        <label htmlFor="edit-os-version" className="text-text-secondary block mb-1">
                          OS Version
                        </label>
                        <input
                          id="edit-os-version"
                          type="text"
                          value={editForm.osVersion}
                          onChange={(e) => setEditForm({ ...editForm, osVersion: e.target.value })}
                          className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg px-3 py-2 text-text-primary focus:border-accent-primary focus:outline-none"
                        />
                      </div>
                    </div>
                    <div className="flex justify-end gap-2 pt-2 border-t border-border-subtle/50">
                      <button
                        type="button"
                        onClick={() => setIsEditing(false)}
                        className="px-3 py-1.5 rounded-lg border border-border-subtle hover:bg-bg-surface-raised cursor-pointer flex items-center gap-1 font-semibold"
                      >
                        <X className="w-3 h-3" /> Cancel
                      </button>
                      <button
                        type="submit"
                        className="px-3 py-1.5 rounded-lg bg-accent-primary text-text-primary hover:bg-accent-primary/90 cursor-pointer flex items-center gap-1 font-semibold"
                      >
                        <Save className="w-3 h-3" /> Save
                      </button>
                    </div>
                  </form>
                ) : (
                  <div className="space-y-3.5 text-xs">
                    <div className="flex justify-between border-b border-border-subtle/50 pb-2">
                      <span className="text-text-secondary">Device Category</span>
                      <span className="font-semibold text-text-primary uppercase">
                        {device.deviceType}
                      </span>
                    </div>
                    <div className="flex justify-between border-b border-border-subtle/50 pb-2">
                      <span className="text-text-secondary">Manufacturer</span>
                      <span className="font-semibold text-text-primary">
                        {device.manufacturer || '-'}
                      </span>
                    </div>
                    <div className="flex justify-between border-b border-border-subtle/50 pb-2">
                      <span className="text-text-secondary">Model Number</span>
                      <span className="font-semibold text-text-primary">{device.model || '-'}</span>
                    </div>
                    <div className="flex justify-between border-b border-border-subtle/50 pb-2">
                      <span className="text-text-secondary">OS / Kernel</span>
                      <span className="font-semibold text-text-primary">
                        {device.osFamily} {device.osVersion}
                      </span>
                    </div>
                    <div className="flex justify-between items-center border-b border-border-subtle/50 pb-2">
                      <span className="text-text-secondary">Physical Location</span>
                      <span className="font-semibold text-text-primary flex items-center gap-1.5">
                        <MapPin className="w-3.5 h-3.5 text-accent-danger" />
                        {device.locationNote || 'Not configured'}
                      </span>
                    </div>
                  </div>
                )}
              </div>

              {/* Timestamps & Fingerprint Match */}
              <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-5 shadow-lg flex flex-col justify-between">
                <div>
                  <h3 className="font-bold text-sm tracking-tight">Fingerprint Integrity</h3>
                  <div className="flex items-center gap-3.5 mt-4 p-4 rounded-xl bg-bg-surface-raised border border-border-subtle">
                    <ShieldCheck className="w-8 h-8 text-accent-info" />
                    <div>
                      <h4 className="font-extrabold text-base text-text-primary">
                        {Math.round(device.confidenceScore * 100)}% Match
                      </h4>
                      <p className="text-[10px] text-text-muted mt-0.5 uppercase tracking-wider">
                        Fingerprint vector confidence
                      </p>
                    </div>
                  </div>
                </div>

                <div className="space-y-3.5 text-xs">
                  <div className="flex justify-between border-b border-border-subtle/50 pb-2">
                    <span className="text-text-secondary flex items-center gap-1.5">
                      <Calendar className="w-3.5 h-3.5 text-accent-primary" />
                      First Sighted
                    </span>
                    <span className="font-mono text-text-primary">
                      {new Date(device.firstSeen).toLocaleDateString()}
                    </span>
                  </div>
                  <div className="flex justify-between border-b border-border-subtle/50 pb-2">
                    <span className="text-text-secondary flex items-center gap-1.5">
                      <Clock className="w-3.5 h-3.5 text-accent-success" />
                      Last Sighted
                    </span>
                    <span className="font-mono text-text-primary">
                      {new Date(device.lastSeen).toLocaleTimeString()}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* IDENTITIES TAB */}
        {activeTab === 'identities' && <DeviceIdentitiesTab identities={device.identities} />}

        {/* FINGERPRINT TAB */}
        {activeTab === 'fingerprint' && latestFingerprint && (
          <DeviceFingerprintTab fingerprint={latestFingerprint} />
        )}

        {/* CORRELATION HISTORY TAB */}
        {activeTab === 'correlation' && (
          <DeviceCorrelationTab correlationHistory={correlationHistory} />
        )}

        {/* CREDENTIALS TAB */}
        {activeTab === 'credentials' && (
          <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-6 shadow-lg">
            <div className="flex justify-between items-center pb-4 border-b border-border-subtle">
              <h3 className="font-bold text-lg tracking-tight">Access Credentials</h3>
              <button
                onClick={() => {
                  setEditingCredId(null)
                  setNewCred({
                    label: '',
                    type: 'SSH_KEY',
                    username: '',
                    secret: '',
                    port: '',
                    categories: [],
                    reassignExclusiveCategories: true,
                  })
                  setShowAddCred(true)
                }}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-accent-primary text-white rounded-lg text-sm font-semibold hover:bg-accent-primary-hover transition-colors"
              >
                <Plus className="w-4 h-4" /> Add Credential
              </button>
            </div>

            {device.credentials && device.credentials.length > 0 ? (
              <div className="space-y-4">
                {device.credentials.map((cred) => (
                  <div
                    key={cred.id}
                    className="flex justify-between items-center p-4 rounded-xl bg-bg-surface-raised border border-border-subtle hover:border-accent-primary/50 transition-colors"
                  >
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <KeyRound className="w-4 h-4 text-text-secondary" />
                        <span className="font-bold text-text-primary">{cred.label}</span>
                        <span className="text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded-full bg-border-subtle/50 text-text-secondary">
                          {cred.credentialType.replace('_', ' ')}
                        </span>
                        {(cred.categories || []).map((catId) => {
                          const catMeta = CREDENTIAL_CATEGORIES.find((c) => c.id === catId)
                          return (
                            <span
                              key={catId}
                              className={`text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded-full border ${catMeta?.badgeClass || 'bg-border-subtle/50 text-text-secondary border-border-subtle'}`}
                            >
                              {catMeta?.label || catId}
                            </span>
                          )
                        })}
                      </div>
                      <div className="text-sm text-text-secondary mt-1 ml-6">
                        {cred.username ? (
                          <span className="font-mono">{cred.username}</span>
                        ) : (
                          'No Username'
                        )}
                        {cred.port ? (
                          <span className="ml-2 font-mono text-xs">Port: {cred.port}</span>
                        ) : null}
                      </div>
                      {revealedCreds[cred.id] && (
                        <div className="mt-3 ml-6 p-3 bg-bg-base rounded border border-border-subtle font-mono text-xs text-text-primary overflow-x-auto whitespace-pre-wrap">
                          {revealedCreds[cred.id]}
                        </div>
                      )}
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => toggleRevealCred(cred.id)}
                        className={`p-2 rounded-lg transition-colors border ${
                          revealedCreds[cred.id]
                            ? 'bg-accent-primary/10 text-accent-primary border-accent-primary/20 hover:bg-accent-primary/20'
                            : 'bg-bg-surface border-border-subtle text-text-secondary hover:text-text-primary hover:border-text-primary/30'
                        }`}
                        title={
                          sealed
                            ? 'Unlock Vault to Reveal'
                            : revealedCreds[cred.id]
                              ? 'Hide Secret'
                              : 'Reveal Secret'
                        }
                      >
                        {sealed ? (
                          <ShieldCheck className="w-4 h-4 text-accent-warning" />
                        ) : revealedCreds[cred.id] ? (
                          <EyeOff className="w-4 h-4" />
                        ) : (
                          <Eye className="w-4 h-4" />
                        )}
                      </button>
                      <button
                        onClick={() => {
                          setNewCred({
                            label: cred.label,
                            type: cred.credentialType,
                            username: cred.username || '',
                            port: cred.port ? String(cred.port) : '',
                            secret: '',
                            categories: cred.categories || [],
                            reassignExclusiveCategories: true,
                          })
                          setEditingCredId(cred.id)
                          setShowAddCred(true)
                        }}
                        className="p-2 bg-bg-surface border border-border-subtle text-text-secondary rounded-lg hover:text-accent-primary hover:border-accent-primary/30 transition-colors"
                        title="Edit Credential"
                      >
                        <Edit2 className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => handleDeleteCred(cred.id)}
                        className="p-2 bg-bg-surface border border-border-subtle text-accent-danger rounded-lg hover:bg-accent-danger/10 hover:border-accent-danger/30 transition-colors"
                        title="Delete Credential"
                      >
                        <X className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-center py-8 text-text-secondary">
                <KeyRound className="w-12 h-12 mx-auto text-border-subtle mb-3" />
                <p>No credentials stored for this device.</p>
              </div>
            )}

            {showAddCred && (
              <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
                <div className="bg-bg-surface rounded-2xl w-full max-w-md shadow-2xl border border-border-subtle flex flex-col max-h-[90vh]">
                  <div className="p-6 border-b border-border-subtle flex justify-between items-center sticky top-0 bg-bg-surface z-10 rounded-t-2xl">
                    <h3 className="font-bold text-xl">
                      {editingCredId ? 'Edit Credential' : 'Add Credential'}
                    </h3>
                    <button
                      onClick={() => {
                        setShowAddCred(false)
                        setEditingCredId(null)
                      }}
                      className="text-text-muted hover:text-text-primary transition-colors p-1"
                    >
                      <X className="w-5 h-5" />
                    </button>
                  </div>

                  <div className="p-6 overflow-y-auto">
                    {sealed && (
                      <div className="mb-6 p-4 rounded-xl bg-accent-warning/10 border border-accent-warning/20 flex gap-3 items-start">
                        <ShieldCheck className="w-5 h-5 text-accent-warning shrink-0 mt-0.5" />
                        <div className="text-sm">
                          <p className="font-bold text-accent-warning mb-1">Vault is Sealed</p>
                          <p className="text-accent-warning/80">
                            You must unlock the secure vault before you can add credentials.
                          </p>
                          <button
                            onClick={(e) => {
                              e.preventDefault()
                              setShowUnsealModal(true)
                            }}
                            className="mt-3 px-3 py-1.5 bg-accent-warning text-black rounded text-xs font-bold hover:bg-yellow-400 transition-colors"
                          >
                            Unlock Vault
                          </button>
                        </div>
                      </div>
                    )}

                    <form id="add-cred-form" onSubmit={handleSaveCredential} className="space-y-4">
                      <div>
                        <label
                          htmlFor="cred-label"
                          className="block text-xs font-bold text-text-secondary uppercase tracking-wider mb-1.5"
                        >
                          Label
                        </label>
                        <input
                          id="cred-label"
                          autoFocus
                          type="text"
                          required
                          value={newCred.label}
                          onChange={(e) => setNewCred({ ...newCred, label: e.target.value })}
                          placeholder="e.g. Root SSH Key"
                          className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-primary"
                        />
                      </div>

                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <label
                            htmlFor="cred-type"
                            className="block text-xs font-bold text-text-secondary uppercase tracking-wider mb-1.5"
                          >
                            Type
                          </label>
                          <select
                            id="cred-type"
                            value={newCred.type}
                            onChange={(e) => setNewCred({ ...newCred, type: e.target.value })}
                            className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-primary appearance-none"
                          >
                            <option value="SSH_KEY">SSH Key</option>
                            <option value="PASSWORD">Password</option>
                            <option value="SNMP">SNMP Community</option>
                            <option value="API_TOKEN">API Token</option>
                            <option value="CERTIFICATE">Certificate</option>
                          </select>
                        </div>
                        <div>
                          <label
                            htmlFor="cred-port"
                            className="block text-xs font-bold text-text-secondary uppercase tracking-wider mb-1.5"
                          >
                            Port (Optional)
                          </label>
                          <input
                            id="cred-port"
                            type="number"
                            value={newCred.port}
                            onChange={(e) => setNewCred({ ...newCred, port: e.target.value })}
                            placeholder="e.g. 22"
                            className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-primary"
                          />
                        </div>
                      </div>

                      <div>
                        <label
                          htmlFor="cred-username"
                          className="block text-xs font-bold text-text-secondary uppercase tracking-wider mb-1.5"
                        >
                          Username
                        </label>
                        <input
                          id="cred-username"
                          type="text"
                          value={newCred.username}
                          onChange={(e) => setNewCred({ ...newCred, username: e.target.value })}
                          placeholder="e.g. root"
                          className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-primary"
                        />
                      </div>

                      <div>
                        <label
                          htmlFor="cred-secret"
                          className="block text-xs font-bold text-text-secondary uppercase tracking-wider mb-1.5"
                        >
                          Secret / Key
                        </label>
                        <textarea
                          id="cred-secret"
                          required={!editingCredId}
                          value={newCred.secret}
                          onChange={(e) => setNewCred({ ...newCred, secret: e.target.value })}
                          placeholder={
                            editingCredId
                              ? 'Leave blank to keep existing secret...'
                              : 'Enter password, token, or paste private key here...'
                          }
                          rows={4}
                          className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary font-mono focus:outline-none focus:border-accent-primary"
                        />
                      </div>

                      <div>
                        <span className="block text-xs font-bold text-text-secondary uppercase tracking-wider mb-1.5">
                          Categories & Roles
                        </span>
                        <div className="flex flex-wrap gap-2">
                          {CREDENTIAL_CATEGORIES.map((cat) => {
                            const selected = newCred.categories.includes(cat.id)
                            return (
                              <button
                                key={cat.id}
                                type="button"
                                onClick={() => {
                                  const next = selected
                                    ? newCred.categories.filter((c) => c !== cat.id)
                                    : [...newCred.categories, cat.id]
                                  setNewCred({ ...newCred, categories: next })
                                }}
                                className={`px-2.5 py-1 rounded-full text-xs font-semibold border transition-colors cursor-pointer ${
                                  selected
                                    ? 'bg-accent-primary/20 text-accent-primary border-accent-primary'
                                    : 'bg-bg-base text-text-secondary border-border-subtle hover:border-text-secondary'
                                }`}
                              >
                                {cat.label}
                              </button>
                            )
                          })}
                        </div>
                        <p className="text-[11px] text-text-muted mt-1.5">
                          Assigning <code>Pkg Management (Primary)</code> or <code>(Fallback)</code>{' '}
                          automatically moves that role from any other credential on this device.
                        </p>
                      </div>
                    </form>
                  </div>

                  <div className="p-6 border-t border-border-subtle bg-bg-surface-raised rounded-b-2xl flex justify-end gap-3 sticky bottom-0">
                    <button
                      type="button"
                      onClick={() => {
                        setShowAddCred(false)
                        setEditingCredId(null)
                      }}
                      className="px-4 py-2 bg-transparent border border-border-subtle text-text-primary rounded-lg text-sm font-semibold hover:bg-bg-base transition-colors"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      form="add-cred-form"
                      disabled={sealed}
                      className="px-4 py-2 bg-accent-primary text-white rounded-lg text-sm font-semibold hover:bg-accent-primary-hover transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                      {editingCredId ? 'Update Credential' : 'Save Credential'}
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* STATUS HISTORY TAB */}
        {activeTab === 'status_history' && <DeviceStatusHistoryTab statusHistory={statusHistory} />}

        {/* SERVICES TAB */}
        {activeTab === 'services' && (
          <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-6 shadow-lg">
            <div className="flex justify-between items-center">
              <div>
                <h3 className="font-bold text-sm tracking-tight">Network Services & Connections</h3>
                <p className="text-xs text-text-secondary">
                  Manage discovered and manually added services (SSH, Web UI, etc)
                </p>
              </div>
              <button
                onClick={() => {
                  setNewService({
                    label: '',
                    type: 'SSH',
                    protocol: 'TCP',
                    port: '22',
                    credentialId: '',
                  })
                  setEditingServiceId(null)
                  setShowAddService(true)
                }}
                className="flex items-center gap-1.5 px-3 py-2 bg-accent-primary hover:bg-accent-primary/90 text-text-primary rounded-xl text-xs font-semibold transition-colors cursor-pointer"
              >
                <Plus className="w-4 h-4" />
                Add Service
              </button>
            </div>

            {/* Active Background SSH Sessions */}
            {terminalSessions.length > 0 && (
              <div className="bg-bg-surface-raised border border-border-subtle rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <TerminalIcon className="w-4 h-4 text-accent-primary" />
                    <h4 className="text-xs font-bold uppercase tracking-wider text-text-primary">
                      Active Background SSH Sessions ({terminalSessions.length})
                    </h4>
                  </div>
                  <button
                    type="button"
                    onClick={() => void fetchTerminalSessions()}
                    className="text-[11px] text-text-secondary hover:text-text-primary underline cursor-pointer"
                  >
                    Refresh
                  </button>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {terminalSessions.map((s) => (
                    <div
                      key={s.id}
                      className="p-3 bg-bg-surface border border-border-subtle rounded-lg flex items-center justify-between"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-text-primary">
                            {s.username}@{s.ipAddress}:{s.port}
                          </span>
                          <span
                            className={`text-[10px] px-1.5 py-0.5 rounded font-mono ${
                              s.attached
                                ? 'bg-accent-success/15 text-accent-success border border-accent-success/30'
                                : 'bg-accent-warning/15 text-accent-warning border border-accent-warning/30'
                            }`}
                          >
                            {s.attached ? 'Attached' : 'Background'}
                          </span>
                        </div>
                        <div className="text-[10px] text-text-muted font-mono">
                          Session {s.id.slice(0, 8)} &bull; Started{' '}
                          {new Date(s.createdAt).toLocaleTimeString()}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setActiveTerminalCredId(s.credentialId)
                            setActiveTerminalSessionId(s.id)
                          }}
                          className="px-2.5 py-1 rounded bg-accent-primary hover:bg-accent-primary/90 text-text-primary text-[11px] font-medium cursor-pointer transition-colors"
                        >
                          Reattach
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            window.open(
                              `/terminal/${device.id}/${s.credentialId}?sessionId=${s.id}`,
                              '_blank'
                            )
                          }}
                          title="Open in new window"
                          className="p-1 rounded bg-bg-surface-raised hover:bg-bg-surface-hover border border-border-subtle text-text-secondary hover:text-text-primary cursor-pointer transition-colors"
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleTerminateSession(s.id)}
                          title="Terminate session"
                          className="p-1 rounded bg-accent-danger/10 hover:bg-accent-danger/20 text-accent-danger cursor-pointer transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {showAddService && (
              <form
                onSubmit={async (e) => {
                  e.preventDefault()
                  const payload = {
                    label: newService.label,
                    serviceType: newService.type,
                    protocol: newService.protocol,
                    port: parseInt(newService.port),
                    credential: newService.credentialId ? { id: newService.credentialId } : null,
                  }

                  if (editingServiceId) {
                    await apiClient(`/api/devices/${deviceId}/services/${editingServiceId}`, {
                      method: 'PUT',
                      body: JSON.stringify(payload),
                    })
                  } else {
                    await apiClient(`/api/devices/${deviceId}/services`, {
                      method: 'POST',
                      body: JSON.stringify(payload),
                    })
                  }

                  setShowAddService(false)
                  setEditingServiceId(null)
                  // Refresh device
                  const updatedDevice = await apiClient<Device>(`/api/devices/${deviceId}`)
                  setDevice(updatedDevice)
                }}
                className="p-5 rounded-xl border border-border-subtle bg-bg-surface-raised space-y-4"
              >
                <h4 className="text-xs font-bold uppercase tracking-wider text-text-secondary">
                  {editingServiceId ? 'Edit Service' : 'New Service'}
                </h4>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label
                      htmlFor="svc-label"
                      className="block text-[10px] font-bold text-text-secondary uppercase tracking-wider mb-1"
                    >
                      Label
                    </label>
                    <input
                      id="svc-label"
                      type="text"
                      placeholder="e.g. Ubuntu SSH"
                      required
                      className="bg-bg-surface border border-border-subtle rounded-lg py-2 px-3 text-xs w-full focus:outline-none focus:border-accent-primary"
                      value={newService.label}
                      onChange={(e) => setNewService({ ...newService, label: e.target.value })}
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="svc-type"
                      className="block text-[10px] font-bold text-text-secondary uppercase tracking-wider mb-1"
                    >
                      Type
                    </label>
                    <select
                      id="svc-type"
                      className="bg-bg-surface border border-border-subtle rounded-lg py-2 px-3 text-xs w-full focus:outline-none focus:border-accent-primary"
                      value={newService.type}
                      onChange={(e) => setNewService({ ...newService, type: e.target.value })}
                    >
                      <option value="SSH">SSH</option>
                      <option value="HTTP">HTTP</option>
                      <option value="HTTPS">HTTPS</option>
                      <option value="SNMP">SNMP</option>
                    </select>
                  </div>
                  <div>
                    <label
                      htmlFor="svc-port"
                      className="block text-[10px] font-bold text-text-secondary uppercase tracking-wider mb-1"
                    >
                      Port
                    </label>
                    <input
                      id="svc-port"
                      type="number"
                      placeholder="Port"
                      required
                      className="bg-bg-surface border border-border-subtle rounded-lg py-2 px-3 text-xs w-full focus:outline-none focus:border-accent-primary"
                      value={newService.port}
                      onChange={(e) => setNewService({ ...newService, port: e.target.value })}
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="svc-cred"
                      className="block text-[10px] font-bold text-text-secondary uppercase tracking-wider mb-1"
                    >
                      Credential (Optional)
                    </label>
                    <select
                      id="svc-cred"
                      className="bg-bg-surface border border-border-subtle rounded-lg py-2 px-3 text-xs w-full focus:outline-none focus:border-accent-primary"
                      value={newService.credentialId}
                      onChange={(e) =>
                        setNewService({ ...newService, credentialId: e.target.value })
                      }
                    >
                      <option value="">-- None --</option>
                      {device.credentials?.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.label} ({c.username})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div className="flex justify-end gap-2 mt-4">
                  <button
                    type="button"
                    onClick={() => {
                      setShowAddService(false)
                      setEditingServiceId(null)
                    }}
                    className="px-4 py-2 rounded-lg border border-border-subtle text-xs font-semibold hover:bg-bg-surface cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-lg bg-accent-primary text-text-primary text-xs font-semibold hover:bg-accent-primary/90 cursor-pointer"
                  >
                    Save Service
                  </button>
                </div>
              </form>
            )}

            {!device.services || device.services.length === 0 ? (
              <div className="p-8 text-center border border-dashed border-border-subtle rounded-xl text-text-secondary text-xs">
                No network services discovered or added for this system.
              </div>
            ) : (
              <div className="space-y-4">
                {device.services.map((svc) => (
                  <div
                    key={svc.id}
                    className="p-4 rounded-xl bg-bg-surface-raised border border-border-subtle flex items-center justify-between gap-4"
                  >
                    <div className="flex items-center gap-3.5">
                      <div className="p-2.5 rounded-xl bg-accent-primary/10 border border-accent-primary/20 text-accent-primary">
                        <TerminalIcon className="w-4 h-4" />
                      </div>
                      <div>
                        <h4 className="font-bold text-xs text-text-primary">{svc.label}</h4>
                        <p className="text-[10px] text-text-secondary uppercase tracking-wider mt-0.5">
                          {svc.serviceType} · Port:{' '}
                          <span className="font-mono text-text-primary">{svc.port}</span>
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-3">
                      <button
                        onClick={() => {
                          setNewService({
                            label: svc.label || '',
                            type: svc.serviceType || 'SSH',
                            protocol: svc.protocol || 'TCP',
                            port: svc.port?.toString() || '22',
                            credentialId: svc.credential?.id || '',
                          })
                          setEditingServiceId(svc.id)
                          setShowAddService(true)
                        }}
                        className="p-1.5 rounded-lg border border-border-subtle text-text-secondary hover:text-text-primary hover:bg-bg-surface transition-colors cursor-pointer"
                        title="Edit Service"
                      >
                        <Edit2 className="w-3.5 h-3.5" />
                      </button>

                      {svc.serviceType === 'SSH' && (
                        <div className="flex flex-col gap-1.5 mr-4 border-r border-border-subtle pr-4 w-64">
                          <span className="text-[10px] font-bold text-text-secondary uppercase tracking-wider">
                            Host Key (SHA256)
                          </span>
                          {svc.sshHostKey ? (
                            <div className="space-y-1.5">
                              <p className="font-mono text-[10px] text-text-primary break-all bg-bg-base p-1.5 rounded border border-border-subtle">
                                {svc.sshHostKey}
                              </p>
                              {svc.sshHostKeyTrusted ? (
                                <span className="px-2 py-0.5 rounded bg-accent-success/15 text-accent-success text-[9px] font-bold border border-accent-success/20 flex items-center gap-1 w-fit">
                                  <ShieldCheck className="w-2.5 h-2.5" /> Trusted
                                </span>
                              ) : (
                                <div className="flex items-center gap-2 justify-between">
                                  <span className="px-2 py-0.5 rounded bg-accent-danger/15 text-accent-danger text-[9px] font-bold border border-accent-danger/20">
                                    Untrusted
                                  </span>
                                  <button
                                    onClick={() => handleTrustSshKey(svc.id)}
                                    className="px-2 py-0.5 bg-accent-primary hover:bg-accent-primary/90 text-text-primary font-bold rounded text-[9px] cursor-pointer transition-colors"
                                  >
                                    Trust
                                  </button>
                                </div>
                              )}
                            </div>
                          ) : (
                            <span className="text-[9px] text-text-muted italic mt-1">
                              Connect to capture
                            </span>
                          )}
                        </div>
                      )}

                      {svc.serviceType === 'SSH' && (
                        <button
                          onClick={() => {
                            if (svc.credential) {
                              setActiveTerminalCredId(svc.credential.id)
                              return
                            }
                            // Find matching credential (exact port match, or one without a specific port)
                            const matchingCred =
                              device.credentials?.find((c) => c.port === svc.port) ||
                              device.credentials?.find((c) => !c.port || c.port === 0)

                            if (matchingCred) {
                              setActiveTerminalCredId(matchingCred.id)
                            } else {
                              alert(
                                'No credential found for this SSH service port. Add a credential first.'
                              )
                            }
                          }}
                          className="px-3 py-1.5 rounded-lg bg-accent-primary hover:bg-accent-primary/90 text-text-primary text-[10px] font-bold uppercase tracking-wider cursor-pointer transition-colors flex items-center gap-1.5"
                        >
                          <TerminalIcon className="w-3 h-3" /> Connect SSH
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* CONNECTIONS TAB */}
        {activeTab === 'connections' && (
          <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-6 shadow-lg">
            <div className="flex justify-between items-center pb-4 border-b border-border-subtle">
              <h3 className="font-bold text-lg tracking-tight">Network Connections</h3>
              <button
                onClick={() => {
                  setShowAddLink(true)
                  if (allDevices.length === 0) {
                    apiClient<Device[]>('/api/devices')
                      .then((devs) => setAllDevices(devs.filter((d) => d.id !== deviceId)))
                      .catch((e) => console.error(e))
                  }
                }}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-accent-primary text-white rounded-lg text-sm font-semibold hover:bg-accent-primary-hover transition-colors"
              >
                <Plus className="w-4 h-4" /> Add Connection
              </button>
            </div>

            {showAddLink && (
              <form
                onSubmit={handleAddLink}
                className="p-5 rounded-xl border border-border-subtle bg-bg-surface-raised space-y-4"
              >
                <h4 className="text-xs font-bold uppercase tracking-wider text-text-secondary">
                  New Connection
                </h4>

                <div className="border border-border-subtle rounded-lg overflow-hidden flex flex-col h-56 bg-bg-base">
                  <div className="p-2 border-b border-border-subtle bg-bg-surface-raised sticky top-0">
                    <input
                      type="text"
                      placeholder="Search and select target device..."
                      className="w-full bg-bg-base border border-border-subtle rounded-md px-3 py-2 text-xs focus:outline-none focus:border-accent-primary transition-colors"
                      value={deviceSearch}
                      onChange={(e) => setDeviceSearch(e.target.value)}
                      autoFocus
                    />
                  </div>
                  <div className="overflow-y-auto flex-1 p-1 space-y-0.5">
                    {allDevices
                      .filter((d) => {
                        const isConnected = links.some(
                          (l) => l.sourceDevice.id === d.id || l.targetDevice.id === d.id
                        )
                        return (
                          !isConnected &&
                          d.displayName.toLowerCase().includes(deviceSearch.toLowerCase())
                        )
                      })
                      .map((d) => (
                        <label
                          key={d.id}
                          className={`flex items-center gap-3 p-2.5 rounded-md cursor-pointer transition-colors ${
                            newLink.targetDeviceId === d.id
                              ? 'bg-accent-primary/10 border border-accent-primary/30'
                              : 'hover:bg-bg-surface-raised border border-transparent'
                          }`}
                        >
                          <input
                            type="radio"
                            name="targetDevice"
                            value={d.id}
                            checked={newLink.targetDeviceId === d.id}
                            onChange={() => setNewLink({ ...newLink, targetDeviceId: d.id })}
                            className="accent-accent-primary w-3.5 h-3.5"
                            required
                          />
                          <div className="flex flex-col">
                            <span className="text-xs font-semibold text-text-primary">
                              {d.displayName}
                            </span>
                            <span className="text-[10px] text-text-muted">{d.deviceType}</span>
                          </div>
                        </label>
                      ))}
                    {allDevices.filter((d) =>
                      d.displayName.toLowerCase().includes(deviceSearch.toLowerCase())
                    ).length === 0 && (
                      <div className="p-6 text-center text-xs text-text-muted italic">
                        No devices found matching your search.
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex justify-end gap-2 mt-4">
                  <button
                    type="button"
                    onClick={() => {
                      setShowAddLink(false)
                      setDeviceSearch('')
                    }}
                    className="px-4 py-2 rounded-lg border border-border-subtle text-xs font-semibold hover:bg-bg-surface cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-lg bg-accent-primary text-text-primary text-xs font-semibold hover:bg-accent-primary/90 cursor-pointer"
                  >
                    Save Connection
                  </button>
                </div>
              </form>
            )}

            {links.length === 0 ? (
              <div className="p-8 text-center border border-dashed border-border-subtle rounded-xl text-text-secondary text-xs">
                No connections added or discovered for this device.
              </div>
            ) : (
              <div className="space-y-4">
                {links.map((link) => {
                  const isSource = link.sourceDevice.id === deviceId
                  const peerDevice = isSource ? link.targetDevice : link.sourceDevice

                  return (
                    <div
                      key={link.id}
                      className="p-4 rounded-xl bg-bg-surface-raised border border-border-subtle flex items-center justify-between gap-4"
                    >
                      <div className="flex items-center gap-3.5">
                        <div className="p-2.5 rounded-xl bg-accent-primary/10 border border-accent-primary/20 text-accent-primary">
                          <Wifi className="w-4 h-4" />
                        </div>
                        <div>
                          <h4 className="font-bold text-xs text-text-primary">
                            <Link
                              to="/devices/$id"
                              params={{ id: peerDevice.id }}
                              className="hover:underline text-accent-primary"
                            >
                              {peerDevice.displayName}
                            </Link>
                          </h4>
                          <p className="text-[10px] text-text-muted mt-0.5">
                            Protocol:{' '}
                            {link.discoveryProtocol === 'MANUAL'
                              ? 'Manual Connection'
                              : link.discoveryProtocol}
                          </p>
                        </div>
                      </div>
                      <button
                        onClick={() => handleDeleteLink(link.id)}
                        className="p-2 bg-bg-surface border border-border-subtle text-accent-danger rounded-lg hover:bg-accent-danger/10 hover:border-accent-danger/30 transition-colors"
                        title="Delete Connection"
                      >
                        <X className="w-4 h-4" />
                      </button>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )}

        {/* SETTINGS TAB */}
        {activeTab === 'settings' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-6 shadow-lg">
              <div>
                <h3 className="font-bold text-sm tracking-tight">Lifecycle Management</h3>
                <p className="text-xs text-text-secondary mt-1">
                  Control how the Discovery Engine interacts with this device.
                </p>
              </div>

              <div className="space-y-3">
                <label className="flex items-start gap-3 p-3 rounded-xl border border-border-subtle bg-bg-surface-raised cursor-pointer hover:border-accent-primary/50 transition-colors">
                  <input
                    type="radio"
                    name="mgmtState"
                    value="DISCOVERED"
                    checked={device.managementState === 'DISCOVERED'}
                    onChange={() => handleUpdateManagementState('DISCOVERED')}
                    className="mt-1"
                  />
                  <div>
                    <span className="block text-xs font-bold text-text-primary">
                      Discovered (Auto-Merge)
                    </span>
                    <span className="text-[10px] text-text-secondary">
                      The discovery engine will automatically update the hostname and device type as
                      it learns more.
                    </span>
                  </div>
                </label>

                <label className="flex items-start gap-3 p-3 rounded-xl border border-border-subtle bg-bg-surface-raised cursor-pointer hover:border-accent-primary/50 transition-colors">
                  <input
                    type="radio"
                    name="mgmtState"
                    value="MANAGED"
                    checked={device.managementState === 'MANAGED'}
                    onChange={() => handleUpdateManagementState('MANAGED')}
                    className="mt-1"
                  />
                  <div>
                    <span className="block text-xs font-bold text-text-primary">
                      Managed (Locked)
                    </span>
                    <span className="text-[10px] text-text-secondary">
                      Your custom edits are preserved. The discovery engine will NOT overwrite the
                      display name or device type.
                    </span>
                  </div>
                </label>

                <label className="flex items-start gap-3 p-3 rounded-xl border border-border-subtle bg-bg-surface-raised cursor-pointer hover:border-accent-primary/50 transition-colors">
                  <input
                    type="radio"
                    name="mgmtState"
                    value="IGNORED"
                    checked={device.managementState === 'IGNORED'}
                    onChange={() => handleUpdateManagementState('IGNORED')}
                    className="mt-1"
                  />
                  <div>
                    <span className="block text-xs font-bold text-text-primary">Ignored</span>
                    <span className="text-[10px] text-text-secondary">
                      Hide this device from topology maps and active scanning.
                    </span>
                  </div>
                </label>
              </div>
            </div>

            {isManaged ? (
              <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-6 shadow-lg">
                <div>
                  <h3 className="font-bold text-sm tracking-tight text-accent-primary">
                    Package & Patch Operations
                  </h3>
                  <p className="text-xs text-text-secondary mt-1">
                    Manage updates, vulnerability remediation, and live SSH patch execution.
                  </p>
                </div>
                <div className="p-4 rounded-xl border border-border-subtle bg-bg-surface-raised">
                  <h4 className="text-xs font-bold text-text-primary">
                    Agentless Package & Patch Manager
                  </h4>
                  <p className="text-[10px] text-text-secondary mt-1 mb-3">
                    Check available package updates or run OS-profile-aware upgrades with live
                    console streaming.
                  </p>
                  <button
                    type="button"
                    onClick={() => setActiveTab('packages')}
                    className="px-4 py-2 bg-accent-primary hover:bg-accent-primary/90 text-white rounded-lg text-xs font-bold transition-colors cursor-pointer"
                  >
                    Open Packages & Patching
                  </button>
                </div>
              </div>
            ) : (
              <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-6 shadow-lg">
                <div>
                  <h3 className="font-bold text-sm tracking-tight text-text-secondary">
                    Package & Patch Operations
                  </h3>
                  <p className="text-xs text-text-secondary mt-1">
                    Management features are disabled for monitored network devices.
                  </p>
                </div>
                <div className="p-4 rounded-xl border border-border-subtle bg-bg-surface-raised">
                  <h4 className="text-xs font-bold text-text-primary">Monitored Device</h4>
                  <p className="text-[10px] text-text-secondary mt-1 mb-3">
                    This device is monitored for network presence only. Promote this device to a
                    Managed Node to configure credentials, scan packages, and install updates.
                  </p>
                  <button
                    type="button"
                    onClick={() => handleUpdateManagementState('MANAGED')}
                    className="px-4 py-2 bg-accent-primary hover:bg-accent-primary/90 text-white rounded-lg text-xs font-bold transition-colors cursor-pointer flex items-center gap-2"
                  >
                    <ShieldCheck className="w-4 h-4" />
                    Promote to Managed Node
                  </button>
                </div>
              </div>
            )}

            <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-6 shadow-lg">
              <div>
                <h3 className="font-bold text-sm tracking-tight">Tags & Labels</h3>
                <p className="text-xs text-text-secondary mt-1">
                  Group devices with custom tags (e.g., 'esphome', 'office').
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                {(!device.labels || device.labels.length === 0) && (
                  <span className="text-xs text-text-muted italic">No labels added yet.</span>
                )}
                {device.labels?.map((label) => (
                  <span
                    key={label}
                    className="px-3 py-1 rounded-lg bg-accent-primary/10 border border-accent-primary/20 text-accent-primary text-xs font-bold flex items-center gap-2"
                  >
                    {label}
                    <button
                      onClick={() => handleRemoveLabel(label)}
                      className="hover:text-text-primary"
                    >
                      &times;
                    </button>
                  </span>
                ))}
              </div>

              <form onSubmit={handleAddLabel} className="flex gap-2 pt-2">
                <input
                  type="text"
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder="New label..."
                  className="bg-bg-surface-raised border border-border-subtle rounded-lg py-2 px-3 text-xs w-full focus:outline-none focus:border-accent-primary"
                />
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-bg-surface border border-border-subtle text-text-primary text-xs font-semibold hover:bg-bg-surface-raised cursor-pointer whitespace-nowrap"
                >
                  Add Label
                </button>
              </form>
            </div>
          </div>
        )}

        {activeTab === 'packages' && (
          <DevicePackagesTab deviceId={device.id} rebootRequired={device.rebootRequired} />
        )}
        {activeTab === 'containers' && <DeviceContainersTab deviceId={device.id} />}
        {activeTab === 'vulnerabilities' && <DeviceVulnerabilitiesTab deviceId={device.id} />}
      </div>
    </div>
  )
}
