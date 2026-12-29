import { useState, useEffect, useCallback } from 'react'
import { Save, Loader2, AlertCircle, Settings as SettingsIcon, Users, Terminal, Shield } from 'lucide-react'
import { useAuth } from '../lib/auth/auth-context'
import { UsersTab } from './UsersTab'
import { BackupSettingsTab } from './BackupSettingsTab'
import { OsProfilesSettingsTab } from './OsProfilesSettingsTab'
import { AccessControlTab } from './AccessControlTab'

interface Setting {
  key: string
  value: string
}

export const Settings = () => {
  const [activeTab, setActiveTab] = useState<'system' | 'users' | 'access' | 'backup' | 'os-profiles'>('system')
  const [settings, setSettings] = useState<Setting[]>([])
  const [interfaces, setInterfaces] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [savingKey, setSavingKey] = useState<string | null>(null)
  const [editedValues, setEditedValues] = useState<Record<string, string>>({})

  const { apiClient, user } = useAuth()
  const isAdmin = user?.roles.includes('gnm-admin')

  const fetchSettings = useCallback(async () => {
    try {
      setLoading(true)
      const data = await apiClient<Setting[]>('/api/settings')

      // Ensure specific keys are always present with safe defaults
      const requiredKeys: Record<string, string> = {
        'gnm.listen.interface': '',
        'oidc.enabled': 'false',
        'oidc.authority.url': '',
        'oidc.client.id': '',
        'oidc.role.claim.path': '',
        'retention.status_history.days': '30',
        'retention.correlation_event.days': '90',
        'retention.patch_job.days': '180',
        'retention.package_scan.days': '90',
        'retention.resolved_threat.days': '90',
        'retention.uptime_rollup.enabled': 'true',
        'backup.schedule.enabled': 'false',
        'backup.schedule.cron': '0 2 * * *',
        'backup.schedule.retain-count': '7',
      }
      Object.entries(requiredKeys).forEach(([k, defaultVal]) => {
        if (!data.some((s: Setting) => s.key === k)) {
          data.push({ key: k, value: defaultVal })
        }
      })

      setSettings(data)

      try {
        const ifaces = await apiClient<string[]>('/api/settings/interfaces')
        setInterfaces(ifaces)
      } catch (err) {
        console.error('Failed to fetch network interfaces', err)
      }

      const initialEdits: Record<string, string> = {}
      data.forEach((s: Setting) => {
        initialEdits[s.key] = s.value
      })
      setEditedValues(initialEdits)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }, [apiClient])

  useEffect(() => {
    void fetchSettings()
  }, [fetchSettings])

  const handleSave = async (settingKey: string) => {
    try {
      setSavingKey(settingKey)
      const newValue = editedValues[settingKey]

      await apiClient(`/api/settings/${settingKey}`, {
        method: 'PUT',
        body: JSON.stringify({ key: settingKey, value: newValue })
      })

      setSettings(settings.map((s: Setting) => s.key === settingKey ? { ...s, value: newValue } : s))
    } catch (err: unknown) {
      alert(`Error saving ${settingKey}: ${err instanceof Error ? err.message : String(err)}`)
    } finally {
      setSavingKey(null)
    }
  }

  const handleValueChange = (key: string, value: string) => {
    setEditedValues(prev => ({
      ...prev,
      [key]: value
    }))
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <Loader2 className="w-8 h-8 animate-spin text-accent-primary" />
      </div>
    )
  }

  if (error) {
    return (
      <div className="flex flex-col items-center justify-center h-full text-accent-danger gap-4">
        <AlertCircle className="w-12 h-12" />
        <p>{error}</p>
        <button
          onClick={fetchSettings}
          className="px-4 py-2 bg-accent-danger/10 border border-accent-danger/20 rounded-xl hover:bg-accent-danger/20 transition-colors"
        >
          Retry
        </button>
      </div>
    )
  }

  return (
    <div className="w-full max-w-[1680px] space-y-3">
      {/* Compact Header */}
      <div className="flex items-center justify-between pb-3 border-b border-border-subtle">
        <div>
          <h1 className="text-base font-semibold text-text-primary tracking-tight">Settings</h1>
          <p className="text-xs text-text-secondary">
            Configure global system settings, users, access control, backups, and OS profiles.
          </p>
        </div>
      </div>

      {/* Consistent Underline Tabs */}
      <div className="flex items-center gap-4 border-b border-border-subtle overflow-x-auto">
        <button
          onClick={() => setActiveTab('system')}
          className={`flex items-center gap-1.5 pb-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
            activeTab === 'system'
              ? 'border-accent-primary text-text-primary'
              : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          <SettingsIcon className="w-3.5 h-3.5" /> Global Settings
        </button>
        {isAdmin && (
          <button
            onClick={() => setActiveTab('users')}
            className={`flex items-center gap-1.5 pb-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'users'
                ? 'border-accent-primary text-text-primary'
                : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            <Users className="w-3.5 h-3.5" /> Users
          </button>
        )}
        {isAdmin && (
          <button
            onClick={() => setActiveTab('access')}
            className={`flex items-center gap-1.5 pb-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'access'
                ? 'border-accent-primary text-text-primary'
                : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            <Shield className="w-3.5 h-3.5" /> Access Control
          </button>
        )}
        {isAdmin && (
          <button
            onClick={() => setActiveTab('backup')}
            className={`flex items-center gap-1.5 pb-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'backup'
                ? 'border-accent-primary text-text-primary'
                : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            <Save className="w-3.5 h-3.5" /> Backup &amp; Restore
          </button>
        )}
        <button
          onClick={() => setActiveTab('os-profiles')}
          className={`flex items-center gap-1.5 pb-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
            activeTab === 'os-profiles'
              ? 'border-accent-primary text-text-primary'
              : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          <Terminal className="w-3.5 h-3.5" /> OS Profiles
        </button>
      </div>

      {activeTab === 'system' ? (
        <div className="bg-bg-surface rounded-lg border border-border-subtle overflow-hidden">
          {settings.length === 0 ? (
            <div className="text-center py-8 text-xs text-text-muted">No settings found.</div>
          ) : (
            <div className="divide-y divide-border-subtle">
              {settings.map((setting) => {
                const isChanged = setting.value !== editedValues[setting.key]
                const isSaving = savingKey === setting.key

                return (
                  <div
                    key={setting.key}
                    className="px-4 py-2.5 flex flex-col md:flex-row md:items-center gap-3 hover:bg-bg-surface-raised/40 transition-colors"
                  >
                    <label className="md:w-72 shrink-0 text-xs font-mono font-medium text-text-primary">
                      {setting.key}
                    </label>
                    <div className="flex-1 min-w-0">
                      {setting.key === 'gnm.listen.interface' ? (
                        <select
                          value={editedValues[setting.key] || ''}
                          onChange={(e) => handleValueChange(setting.key, e.target.value)}
                          className="w-full bg-bg-base border border-border-subtle rounded-md px-2.5 py-1.5 text-xs text-text-primary focus:outline-none focus:border-accent-primary transition-colors"
                        >
                          <option value="" disabled>Select an interface</option>
                          {interfaces.map((iface) => (
                            <option key={iface} value={iface}>
                              {iface}
                            </option>
                          ))}
                          {editedValues[setting.key] && !interfaces.includes(editedValues[setting.key]) && (
                            <option value={editedValues[setting.key]}>{editedValues[setting.key]} (Not found)</option>
                          )}
                        </select>
                      ) : (setting.key === 'oidc.enabled' ||
                        setting.key === 'retention.uptime_rollup.enabled' ||
                        setting.key === 'backup.schedule.enabled' ||
                        setting.key === 'vuln.sync.auto.enabled' ||
                        setting.key === 'vuln.sync.auto.detect') ? (
                        <select
                          value={editedValues[setting.key] || 'false'}
                          onChange={(e) => handleValueChange(setting.key, e.target.value)}
                          className="w-full bg-bg-base border border-border-subtle rounded-md px-2.5 py-1.5 text-xs text-text-primary focus:outline-none focus:border-accent-primary transition-colors"
                        >
                          <option value="true">True</option>
                          <option value="false">False</option>
                        </select>
                      ) : (
                        <input
                          type="text"
                          value={editedValues[setting.key] || ''}
                          onChange={(e) => handleValueChange(setting.key, e.target.value)}
                          placeholder={setting.key === 'oidc.role.claim.path' ? 'e.g. groups or realm_access/roles' : ''}
                          className="w-full bg-bg-base border border-border-subtle rounded-md px-2.5 py-1.5 text-xs font-mono text-text-primary focus:outline-none focus:border-accent-primary transition-colors"
                        />
                      )}
                    </div>

                    <div className="shrink-0">
                      <button
                        onClick={() => void handleSave(setting.key)}
                        disabled={!isChanged || isSaving}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                          isChanged
                            ? 'bg-accent-primary text-white hover:bg-blue-600 cursor-pointer'
                            : 'bg-bg-surface-raised text-text-muted border border-border-subtle cursor-not-allowed'
                        }`}
                      >
                        {isSaving ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Save className="w-3.5 h-3.5" />
                        )}
                        <span>Save</span>
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      ) : activeTab === 'users' ? (
        <UsersTab />
      ) : activeTab === 'access' ? (
        <AccessControlTab />
      ) : activeTab === 'os-profiles' ? (
        <OsProfilesSettingsTab />
      ) : (
        <BackupSettingsTab />
      )}
    </div>
  )
}
