import React, { useState, useEffect, useCallback } from 'react'
import { Loader2, AlertCircle, Plus, Trash2, Layers, KeyRound, X } from 'lucide-react'
import { useAuth } from '../lib/auth/auth-context'

interface DeviceGroupDto {
  id: string
  name: string
  description: string | null
  createdAt: string
  memberIds: string[]
}

interface AccessGrantDto {
  id: string
  subjectType: 'USER' | 'OIDC_GROUP'
  subjectId: string
  scopeType: 'ALL' | 'GROUP' | 'DEVICE'
  scopeId: string | null
  permissions: string[]
  createdBy: string
  createdAt: string
  expiresAt: string | null
}

interface DeviceSummary {
  id: string
  displayName: string
  identities?: { ipAddress: string; current: boolean }[]
}

interface UserSummary {
  username: string
  role: string
}

const ALL_PERMISSIONS = [
  'device.view',
  'device.edit',
  'device.terminal',
  'credential.use',
  'credential.reveal',
  'package.inventory',
  'package.patch',
  'threat.resolve',
] as const

export const AccessControlTab: React.FC = () => {
  const { apiClient } = useAuth()
  const [groups, setGroups] = useState<DeviceGroupDto[]>([])
  const [grants, setGrants] = useState<AccessGrantDto[]>([])
  const [devices, setDevices] = useState<DeviceSummary[]>([])
  const [users, setUsers] = useState<UserSummary[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [newGroupName, setNewGroupName] = useState('')
  const [newGroupDesc, setNewGroupDesc] = useState('')
  const [memberSelection, setMemberSelection] = useState<Record<string, string>>({})

  const [subjectType, setSubjectType] = useState<'USER' | 'OIDC_GROUP'>('USER')
  const [subjectId, setSubjectId] = useState('')
  const [scopeType, setScopeType] = useState<'ALL' | 'GROUP' | 'DEVICE'>('GROUP')
  const [scopeId, setScopeId] = useState('')
  const [selectedPerms, setSelectedPerms] = useState<string[]>(['device.view'])
  const [expiresAt, setExpiresAt] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const loadAll = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const [grpData, grnData, devData, usrData] = await Promise.all([
        apiClient<DeviceGroupDto[]>('/api/access/groups'),
        apiClient<AccessGrantDto[]>('/api/access/grants'),
        apiClient<DeviceSummary[]>('/api/devices?size=200'),
        apiClient<UserSummary[]>('/api/users'),
      ])
      setGroups(grpData)
      setGrants(grnData)
      setDevices(devData)
      setUsers(usrData)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }, [apiClient])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  const deviceLabel = (id: string) => {
    const dev = devices.find(d => d.id === id)
    if (!dev) return id
    const ip = dev.identities?.find(i => i.current)?.ipAddress || dev.identities?.[0]?.ipAddress
    return ip ? `${dev.displayName} (${ip})` : dev.displayName
  }

  const scopeLabel = (grant: AccessGrantDto) => {
    if (grant.scopeType === 'ALL') return 'All Devices'
    if (grant.scopeType === 'GROUP') {
      const grp = groups.find(g => g.id === grant.scopeId)
      return grp ? `Group: ${grp.name}` : `Group: ${grant.scopeId}`
    }
    return grant.scopeId ? `Device: ${deviceLabel(grant.scopeId)}` : 'Device'
  }

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newGroupName.trim()) return
    setSubmitting(true)
    try {
      await apiClient('/api/access/groups', {
        method: 'POST',
        body: JSON.stringify({ name: newGroupName.trim(), description: newGroupDesc.trim() || null }),
      })
      setNewGroupName('')
      setNewGroupDesc('')
      await loadAll()
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : String(err))
    } finally {
      setSubmitting(false)
    }
  }

  const handleDeleteGroup = async (groupId: string) => {
    if (!window.confirm('Delete this device group and any grants targeting it?')) return
    try {
      await apiClient(`/api/access/groups/${groupId}`, { method: 'DELETE' })
      await loadAll()
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : String(err))
    }
  }

  const handleAddMember = async (groupId: string) => {
    const devId = memberSelection[groupId]
    if (!devId) return
    try {
      await apiClient(`/api/access/groups/${groupId}/members`, {
        method: 'POST',
        body: JSON.stringify({ deviceId: devId }),
      })
      setMemberSelection(prev => ({ ...prev, [groupId]: '' }))
      await loadAll()
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : String(err))
    }
  }

  const handleRemoveMember = async (groupId: string, deviceId: string) => {
    try {
      await apiClient(`/api/access/groups/${groupId}/members/${deviceId}`, { method: 'DELETE' })
      await loadAll()
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : String(err))
    }
  }

  const togglePerm = (perm: string) => {
    setSelectedPerms(prev =>
      prev.includes(perm) ? prev.filter(p => p !== perm) : [...prev, perm]
    )
  }

  const handleCreateGrant = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!subjectId.trim() || selectedPerms.length === 0) return
    if (scopeType !== 'ALL' && !scopeId) {
      alert('Please select a target group or device.')
      return
    }
    setSubmitting(true)
    try {
      await apiClient('/api/access/grants', {
        method: 'POST',
        body: JSON.stringify({
          subjectType,
          subjectId: subjectId.trim(),
          scopeType,
          scopeId: scopeType === 'ALL' ? null : scopeId,
          permissions: selectedPerms,
          expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        }),
      })
      setSubjectId('')
      setScopeId('')
      setExpiresAt('')
      await loadAll()
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : String(err))
    } finally {
      setSubmitting(false)
    }
  }

  const handleDeleteGrant = async (grantId: string) => {
    try {
      await apiClient(`/api/access/grants/${grantId}`, { method: 'DELETE' })
      await loadAll()
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : String(err))
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center py-12">
        <Loader2 className="w-6 h-6 animate-spin text-accent-primary" />
      </div>
    )
  }

  if (error) {
    return (
      <div className="flex items-center gap-3 p-4 rounded-xl bg-accent-danger/10 border border-accent-danger/20 text-accent-danger text-sm">
        <AlertCircle className="w-5 h-5" />
        <span>{error}</span>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="glass-panel rounded-2xl border border-border-subtle p-6 space-y-4">
        <h2 className="text-lg font-semibold text-text-primary flex items-center gap-2">
          <Layers className="w-5 h-5 text-accent-primary" />
          Device Groups
        </h2>
        <p className="text-sm text-text-secondary">
          Organize devices into logical groups (e.g. Lab Servers, Core Infra, IoT VLAN) so non-admin users can be scoped cleanly.
        </p>

        <form onSubmit={handleCreateGroup} className="flex flex-col md:flex-row gap-3">
          <input
            type="text"
            value={newGroupName}
            onChange={e => setNewGroupName(e.target.value)}
            placeholder="Group name (e.g. Lab Servers)"
            className="flex-1 bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-primary"
            required
          />
          <input
            type="text"
            value={newGroupDesc}
            onChange={e => setNewGroupDesc(e.target.value)}
            placeholder="Optional description"
            className="flex-1 bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-primary"
          />
          <button
            type="submit"
            disabled={submitting || !newGroupName.trim()}
            className="px-4 py-2 bg-accent-primary text-bg-base rounded-lg text-sm font-semibold hover:bg-accent-primary/90 disabled:opacity-50 flex items-center justify-center gap-1.5"
          >
            <Plus className="w-4 h-4" /> Create Group
          </button>
        </form>

        <div className="space-y-3">
          {groups.length === 0 ? (
            <p className="text-sm text-text-muted py-2">No device groups defined yet.</p>
          ) : (
            groups.map(group => {
              const availableDevices = devices.filter(d => !group.memberIds.includes(d.id))
              return (
                <div key={group.id} className="p-4 rounded-xl bg-bg-surface border border-border-subtle space-y-3">
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <h3 className="text-sm font-semibold text-text-primary">{group.name}</h3>
                      {group.description && <p className="text-xs text-text-secondary">{group.description}</p>}
                    </div>
                    <button
                      onClick={() => void handleDeleteGroup(group.id)}
                      className="text-text-muted hover:text-accent-danger p-1 rounded"
                      title="Delete group"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {group.memberIds.length === 0 ? (
                      <span className="text-xs text-text-muted">No devices assigned</span>
                    ) : (
                      group.memberIds.map(devId => (
                        <span
                          key={devId}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-bg-base border border-border-subtle text-xs text-text-primary"
                        >
                          {deviceLabel(devId)}
                          <button
                            onClick={() => void handleRemoveMember(group.id, devId)}
                            className="text-text-muted hover:text-accent-danger"
                            title="Remove device from group"
                          >
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))
                    )}
                  </div>

                  {availableDevices.length > 0 && (
                    <div className="flex gap-2 items-center pt-1">
                      <select
                        value={memberSelection[group.id] || ''}
                        onChange={e => setMemberSelection(prev => ({ ...prev, [group.id]: e.target.value }))}
                        className="flex-1 bg-bg-base border border-border-subtle rounded-lg px-3 py-1.5 text-xs text-text-primary focus:outline-none focus:border-accent-primary"
                      >
                        <option value="">Add device to group...</option>
                        {availableDevices.map(d => (
                          <option key={d.id} value={d.id}>
                            {deviceLabel(d.id)}
                          </option>
                        ))}
                      </select>
                      <button
                        onClick={() => void handleAddMember(group.id)}
                        disabled={!memberSelection[group.id]}
                        className="px-3 py-1.5 bg-bg-surface-raised border border-border-subtle rounded-lg text-xs font-medium text-text-primary hover:border-accent-primary disabled:opacity-50"
                      >
                        Add
                      </button>
                    </div>
                  )}
                </div>
              )
            })
          )}
        </div>
      </div>

      <div className="glass-panel rounded-2xl border border-border-subtle p-6 space-y-4">
        <h2 className="text-lg font-semibold text-text-primary flex items-center gap-2">
          <KeyRound className="w-5 h-5 text-accent-info" />
          Access Grants (Deny-by-Default for Non-Admins)
        </h2>
        <p className="text-sm text-text-secondary">
          Grant non-admin users or OIDC groups specific capabilities across all devices, a device group, or an individual device. Admins implicitly hold full access.
        </p>

        <form onSubmit={handleCreateGrant} className="p-4 rounded-xl bg-bg-surface border border-border-subtle space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
            <div>
              <label className="block text-xs font-medium text-text-secondary mb-1">Subject Type</label>
              <select
                value={subjectType}
                onChange={e => {
                  setSubjectType(e.target.value as 'USER' | 'OIDC_GROUP')
                  setSubjectId('')
                }}
                className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary"
              >
                <option value="USER">Local / OIDC User</option>
                <option value="OIDC_GROUP">OIDC Role / Group</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-text-secondary mb-1">Subject Identifier</label>
              {subjectType === 'USER' && users.length > 0 ? (
                <input
                  list="gnm-user-list"
                  type="text"
                  value={subjectId}
                  onChange={e => setSubjectId(e.target.value)}
                  placeholder="Username (e.g. alice)"
                  className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary"
                  required
                />
              ) : (
                <input
                  type="text"
                  value={subjectId}
                  onChange={e => setSubjectId(e.target.value)}
                  placeholder="Role or group name (e.g. gnm-operator)"
                  className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary"
                  required
                />
              )}
              <datalist id="gnm-user-list">
                {users.map(u => (
                  <option key={u.username} value={u.username} />
                ))}
              </datalist>
            </div>

            <div>
              <label className="block text-xs font-medium text-text-secondary mb-1">Scope</label>
              <select
                value={scopeType}
                onChange={e => {
                  setScopeType(e.target.value as 'ALL' | 'GROUP' | 'DEVICE')
                  setScopeId('')
                }}
                className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary"
              >
                <option value="GROUP">Device Group</option>
                <option value="DEVICE">Single Device</option>
                <option value="ALL">All Devices</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-text-secondary mb-1">Target</label>
              {scopeType === 'ALL' ? (
                <input
                  type="text"
                  disabled
                  value="All managed devices"
                  className="w-full bg-bg-base/50 border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-muted"
                />
              ) : scopeType === 'GROUP' ? (
                <select
                  value={scopeId}
                  onChange={e => setScopeId(e.target.value)}
                  className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary"
                  required
                >
                  <option value="">Select group...</option>
                  {groups.map(g => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              ) : (
                <select
                  value={scopeId}
                  onChange={e => setScopeId(e.target.value)}
                  className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-2 text-sm text-text-primary"
                  required
                >
                  <option value="">Select device...</option>
                  {devices.map(d => (
                    <option key={d.id} value={d.id}>
                      {deviceLabel(d.id)}
                    </option>
                  ))}
                </select>
              )}
            </div>
          </div>

          <div>
            <span className="block text-xs font-medium text-text-secondary mb-2">Permissions</span>
            <div className="flex flex-wrap gap-2">
              {ALL_PERMISSIONS.map(perm => {
                const checked = selectedPerms.includes(perm)
                return (
                  <button
                    type="button"
                    key={perm}
                    onClick={() => togglePerm(perm)}
                    className={`px-2.5 py-1 rounded-lg text-xs font-mono border transition-colors ${
                      checked
                        ? 'bg-accent-primary/20 border-accent-primary text-accent-primary'
                        : 'bg-bg-base border-border-subtle text-text-secondary hover:text-text-primary'
                    }`}
                  >
                    {perm}
                  </button>
                )
              })}
            </div>
          </div>

          <div className="flex flex-col sm:flex-row gap-3 items-end justify-between">
            <div className="w-full sm:w-64">
              <label className="block text-xs font-medium text-text-secondary mb-1">Optional Expiry</label>
              <input
                type="datetime-local"
                value={expiresAt}
                onChange={e => setExpiresAt(e.target.value)}
                className="w-full bg-bg-base border border-border-subtle rounded-lg px-3 py-1.5 text-sm text-text-primary"
              />
            </div>
            <button
              type="submit"
              disabled={submitting || !subjectId.trim() || selectedPerms.length === 0}
              className="w-full sm:w-auto px-4 py-2 bg-accent-primary text-bg-base rounded-lg text-sm font-semibold hover:bg-accent-primary/90 disabled:opacity-50 flex items-center justify-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> Grant Access
            </button>
          </div>
        </form>

        <div className="space-y-2">
          {grants.length === 0 ? (
            <p className="text-sm text-text-muted py-2">No explicit access grants configured.</p>
          ) : (
            grants.map(grant => (
              <div
                key={grant.id}
                className="flex flex-col md:flex-row md:items-center justify-between gap-3 p-3.5 rounded-xl bg-bg-surface border border-border-subtle"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="px-2 py-0.5 rounded bg-bg-base border border-border-subtle text-xs font-mono text-text-secondary">
                      {grant.subjectType}
                    </span>
                    <span className="font-semibold text-text-primary">{grant.subjectId}</span>
                    <span className="text-text-muted">→</span>
                    <span className="text-accent-info font-medium">{scopeLabel(grant)}</span>
                    {grant.expiresAt && (
                      <span className="text-xs text-text-muted">
                        (expires {new Date(grant.expiresAt).toLocaleString()})
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {grant.permissions.map(p => (
                      <span
                        key={p}
                        className="px-2 py-0.5 rounded bg-accent-primary/10 border border-accent-primary/20 text-xs font-mono text-accent-primary"
                      >
                        {p}
                      </span>
                    ))}
                  </div>
                </div>
                <button
                  onClick={() => void handleDeleteGrant(grant.id)}
                  className="self-end md:self-center text-text-muted hover:text-accent-danger p-1.5 rounded-lg hover:bg-accent-danger/10"
                  title="Revoke grant"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  )
}

