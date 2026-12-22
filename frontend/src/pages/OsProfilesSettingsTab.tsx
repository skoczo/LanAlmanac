import React, { useCallback, useEffect, useState } from 'react'
import { useAuth } from '../lib/auth/auth-context'
import {
  Activity,
  Code,
  Copy,
  Download,
  Edit3,
  Play,
  Plus,
  Shield,
  Sliders,
  Terminal,
  Trash2,
  Upload,
  X,
  Package,
  Layers,
  Lock,
} from 'lucide-react'

interface DetectionCondition {
  fact: string
  op: string
  value: string
}

interface DetectionRules {
  matchMode: string
  verifyCommand?: string
  conditions: DetectionCondition[]
}

interface InventorySpec {
  command: string
  requiresPrivilege: boolean
  timeoutSeconds: number
  parserType: string
  purlTemplate: string
  parserConfig?: Record<string, unknown>
}

interface UpdateCheckSpec {
  refreshCommand?: string
  refreshRequiresPrivilege?: boolean
  checkCommand: string
  checkRequiresPrivilege?: boolean
  timeoutSeconds?: number
  parserType?: string
  parserConfig?: Record<string, unknown>
  updatesAvailableExitCodes?: number[]
  noUpdatesExitCodes?: number[]
}

interface PatchExecSpec {
  preCheckCommand?: string
  refreshCommand?: string
  fullUpgradeCommand: string
  securityUpgradeCommand?: string
  selectedUpgradeTemplate?: string
  rebootCheckCommand?: string
  rebootRequiredExitCodes?: number[]
  requiresPrivilege?: boolean
  timeoutSeconds?: number
  idleTimeoutSeconds?: number
  nonInteractiveEnv?: Record<string, string>
}

interface VulnerabilitySpec {
  enabled: boolean
  osvEcosystemTemplate: string
  queryField: string
}

interface PrivilegeSpec {
  elevationMode: string
  wrapperTemplate?: string
  passwordWrapperTemplate?: string
  passwordPromptRegex?: string
}

interface LockSpec {
  retryableExitCodes?: number[]
  lockErrorPattern?: string
  maxRetries?: number
  backoffSeconds?: number[]
}

interface OsProfileFull {
  id: string
  slug: string
  displayName: string
  transportType: string
  priority: number
  enabled: boolean
  isSystem: boolean
  detectionRules: DetectionRules
  environmentVars: Record<string, string>
  inventorySpec: InventorySpec
  updateCheckSpec: UpdateCheckSpec
  patchExecSpec: PatchExecSpec
  vulnerabilitySpec: VulnerabilitySpec
  privilegeSpec: PrivilegeSpec
  lockSpec: LockSpec
}

interface WorkerHealthStatus {
  reachable: boolean
  workerHealth: {
    status: string
    contractVersion: string
    workerVersion: string
    implementation: string
    supportedParsers: string[]
  } | null
  errorMessage: string | null
}

interface DryRunResponse {
  matchedDetectionRules: boolean
  osFacts: Record<string, string>
  samplePackages: Array<{
    name: string
    version: string
    arch: string
    sourceName: string
    purl: string
  }>
  totalParsed: number
  skippedLines: number
  sampleSkippedLines: string[]
  durationMs: number
  credentialUsername: string
  usedFallback: boolean
}

interface DeviceOption {
  id: string
  displayName: string
}

type EditorSubTab = 'general' | 'privilege' | 'inventory' | 'updates' | 'vuln' | 'lock'

export const OsProfilesSettingsTab: React.FC = () => {
  const { apiClient, user } = useAuth()
  const isAdmin = Boolean(user?.roles.includes('gnm-admin'))

  const [profiles, setProfiles] = useState<OsProfileFull[]>([])
  const [devices, setDevices] = useState<DeviceOption[]>([])
  const [workerHealth, setWorkerHealth] = useState<WorkerHealthStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  // Editor modal state
  const [editingProfile, setEditingProfile] = useState<OsProfileFull | null>(null)
  const [isCreatingNew, setIsCreatingNew] = useState(false)
  const [editorMode, setEditorMode] = useState<'gui' | 'json'>('gui')
  const [activeSubTab, setActiveSubTab] = useState<EditorSubTab>('general')
  const [formData, setFormData] = useState<Partial<OsProfileFull>>({})
  const [jsonEditorText, setJsonEditorText] = useState('')
  const [jsonParseError, setJsonParseError] = useState<string | null>(null)

  // Dry run state
  const [dryRunDeviceId, setDryRunDeviceId] = useState('')
  const [dryRunning, setDryRunning] = useState(false)
  const [dryRunResult, setDryRunResult] = useState<DryRunResponse | null>(null)

  // Import modal state
  const [importModalOpen, setImportModalOpen] = useState(false)
  const [importJsonText, setImportJsonText] = useState('')

  const loadData = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const [profilesData, healthData, devicesData] = await Promise.all([
        apiClient<OsProfileFull[]>('/api/os-profiles'),
        apiClient<WorkerHealthStatus>('/api/os-profiles/worker-health').catch(() => null),
        apiClient<DeviceOption[]>('/api/devices').catch(() => []),
      ])
      setProfiles(profilesData)
      setWorkerHealth(healthData)
      setDevices(devicesData)
      if (devicesData.length > 0 && !dryRunDeviceId) {
        setDryRunDeviceId(devicesData[0].id)
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load OS profiles')
    } finally {
      setLoading(false)
    }
  }, [apiClient, dryRunDeviceId])

  useEffect(() => {
    void loadData()
  }, [loadData])

  const handleClone = async (profile: OsProfileFull) => {
    setErrorMsg(null)
    try {
      const cloned = await apiClient<OsProfileFull>(`/api/os-profiles/${profile.id}/clone`, {
        method: 'POST',
        body: JSON.stringify({
          newSlug: `${profile.slug}-custom-${Date.now().toString().slice(-4)}`,
          newDisplayName: `${profile.displayName} (Clone)`,
        }),
      })
      setProfiles((prev) => [...prev, cloned])
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to clone profile')
    }
  }

  const handleExport = async (profile: OsProfileFull) => {
    try {
      const data = await apiClient<Record<string, unknown>>(`/api/os-profiles/${profile.id}/export`)
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `os-profile-${profile.slug}.json`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(url)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to export profile')
    }
  }

  const handleDelete = async (profile: OsProfileFull) => {
    if (!window.confirm(`Delete custom OS profile "${profile.displayName}"?`)) return
    try {
      await apiClient(`/api/os-profiles/${profile.id}`, { method: 'DELETE' })
      setProfiles((prev) => prev.filter((p) => p.id !== profile.id))
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete profile')
    }
  }

  const openEditor = (profile: OsProfileFull) => {
    setIsCreatingNew(false)
    setEditingProfile(profile)
    setDryRunResult(null)
    setJsonParseError(null)
    setEditorMode('gui')
    setActiveSubTab('general')

    const cloneData = JSON.parse(JSON.stringify(profile)) as OsProfileFull
    setFormData(cloneData)
    setJsonEditorText(JSON.stringify(extractEditablePayload(cloneData), null, 2))
  }

  const openCreateModal = () => {
    setIsCreatingNew(true)
    const newProfile: Partial<OsProfileFull> = {
      slug: 'custom-linux-profile',
      displayName: 'Custom Linux Profile',
      transportType: 'SSH',
      priority: 10,
      enabled: true,
      isSystem: false,
      detectionRules: {
        matchMode: 'ALL',
        verifyCommand: 'command -v dpkg-query >/dev/null 2>&1',
        conditions: [
          { fact: 'kernel', op: 'EQUALS', value: 'Linux' },
          { fact: 'os.id_or_like', op: 'CONTAINS_TOKEN', value: 'debian' },
        ],
      },
      environmentVars: { LANG: 'C', LC_ALL: 'C' },
      inventorySpec: {
        command: "dpkg-query -W -f='${Status}\\t${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\n'",
        requiresPrivilege: false,
        timeoutSeconds: 60,
        parserType: 'DELIMITED',
        purlTemplate: 'pkg:deb/{{os.id}}/{{name}}@{{version}}?arch={{arch}}',
        parserConfig: {
          delimiter: '\t',
          filterColumn: 0,
          filterEquals: 'install ok installed',
          columns: { name: 1, version: 2, arch: 3, sourceName: 4, sourceVersion: 5 },
        },
      },
      updateCheckSpec: {
        refreshCommand: 'apt-get update -qq',
        refreshRequiresPrivilege: true,
        checkCommand: 'apt-get -s -o Debug::NoLocking=true upgrade',
        checkRequiresPrivilege: false,
        timeoutSeconds: 120,
        parserType: 'REGEX_LINE',
        parserConfig: {
          pattern: '^Inst\\s+(?<packageName>\\S+)\\s+\\[(?<currentVersion>[^\\]]+)\\]\\s+\\((?<candidateVersion>\\S+)\\s+([^\\)]*)\\)',
        },
        updatesAvailableExitCodes: [0],
        noUpdatesExitCodes: [0],
      },
      patchExecSpec: {
        refreshCommand: 'apt-get update -qq',
        fullUpgradeCommand: 'apt-get -y -o DPkg::Lock::Timeout=60 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade',
        selectedUpgradeTemplate: 'apt-get -y -o DPkg::Lock::Timeout=60 -o DPkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --only-upgrade -- {{packages}}',
        rebootCheckCommand: 'test -f /var/run/reboot-required',
        rebootRequiredExitCodes: [0],
        requiresPrivilege: true,
        timeoutSeconds: 1800,
        idleTimeoutSeconds: 300,
        nonInteractiveEnv: { LC_ALL: 'C', DEBIAN_FRONTEND: 'noninteractive', NEEDRESTART_MODE: 'a' },
      },
      vulnerabilitySpec: {
        enabled: true,
        osvEcosystemTemplate: 'Debian:{{os.version_major}}',
        queryField: 'SOURCE_PACKAGE',
      },
      privilegeSpec: {
        elevationMode: 'SUDO',
        wrapperTemplate: "sudo -S -p '[sudo] password: ' {{command}}",
        passwordPromptRegex: '(?i)\\[sudo\\] password:',
      },
      lockSpec: {
        lockErrorPattern: '(Could not get lock|Unable to acquire the dpkg frontend lock|Waiting for process with pid)',
        maxRetries: 3,
        retryableExitCodes: [100],
        backoffSeconds: [15, 30, 60],
      },
    }

    setEditingProfile(newProfile as OsProfileFull)
    setFormData(newProfile)
    setDryRunResult(null)
    setJsonParseError(null)
    setEditorMode('gui')
    setActiveSubTab('general')
    setJsonEditorText(JSON.stringify(newProfile, null, 2))
  }

  const extractEditablePayload = (p: Partial<OsProfileFull>) => ({
    slug: p.slug,
    displayName: p.displayName,
    transportType: p.transportType || 'SSH',
    priority: p.priority ?? 10,
    enabled: p.enabled ?? true,
    detectionRules: p.detectionRules,
    environmentVars: p.environmentVars,
    inventorySpec: p.inventorySpec,
    updateCheckSpec: p.updateCheckSpec,
    patchExecSpec: p.patchExecSpec,
    vulnerabilitySpec: p.vulnerabilitySpec,
    privilegeSpec: p.privilegeSpec,
    lockSpec: p.lockSpec,
  })

  // Synchronize GUI edits into JSON text
  const updateFormField = <K extends keyof OsProfileFull>(field: K, val: OsProfileFull[K]) => {
    const updated = { ...formData, [field]: val }
    setFormData(updated)
    setJsonEditorText(JSON.stringify(extractEditablePayload(updated), null, 2))
  }

  const updateNestedField = (section: keyof OsProfileFull, key: string, val: unknown) => {
    const currentSection = (formData[section] || {}) as Record<string, unknown>
    const updatedSection = { ...currentSection, [key]: val }
    const updated = { ...formData, [section]: updatedSection }
    setFormData(updated)
    setJsonEditorText(JSON.stringify(extractEditablePayload(updated), null, 2))
  }

  const handleModeSwitch = (mode: 'gui' | 'json') => {
    if (mode === 'gui') {
      try {
        const parsed = JSON.parse(jsonEditorText)
        setFormData(parsed)
        setJsonParseError(null)
      } catch (e) {
        setJsonParseError((e as Error).message)
        return
      }
    } else {
      setJsonEditorText(JSON.stringify(extractEditablePayload(formData), null, 2))
      setJsonParseError(null)
    }
    setEditorMode(mode)
  }

  const handleSaveEditedProfile = async () => {
    if (!editingProfile) return
    setErrorMsg(null)
    try {
      let payloadToSave: unknown
      if (editorMode === 'json') {
        payloadToSave = JSON.parse(jsonEditorText)
      } else {
        payloadToSave = extractEditablePayload(formData)
      }

      if (isCreatingNew) {
        const created = await apiClient<OsProfileFull>('/api/os-profiles/import', {
          method: 'POST',
          body: JSON.stringify(payloadToSave),
        })
        setProfiles((prev) => [...prev, created])
      } else {
        const updated = await apiClient<OsProfileFull>(`/api/os-profiles/${editingProfile.id}`, {
          method: 'PUT',
          body: JSON.stringify(payloadToSave),
        })
        setProfiles((prev) => prev.map((p) => (p.id === updated.id ? updated : p)))
      }
      setEditingProfile(null)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save OS profile')
    }
  }

  const handleDryRun = async () => {
    if (!dryRunDeviceId) return
    setDryRunning(true)
    setErrorMsg(null)
    setDryRunResult(null)
    try {
      const parsed = editorMode === 'json' ? JSON.parse(jsonEditorText) : extractEditablePayload(formData)
      const res = await apiClient<DryRunResponse>('/api/os-profiles/test', {
        method: 'POST',
        body: JSON.stringify({
          deviceId: dryRunDeviceId,
          profile: parsed,
        }),
      })
      setDryRunResult(res)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Dry-run test failed')
    } finally {
      setDryRunning(false)
    }
  }

  const handleImportProfile = async () => {
    setErrorMsg(null)
    try {
      const parsed = JSON.parse(importJsonText)
      const created = await apiClient<OsProfileFull>('/api/os-profiles/import', {
        method: 'POST',
        body: JSON.stringify(parsed),
      })
      setProfiles((prev) => [...prev, created])
      setImportModalOpen(false)
      setImportJsonText('')
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to import profile JSON')
    }
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 flex flex-wrap items-center justify-between gap-4 shadow-lg">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-lg font-bold text-text-primary">
              Declarative OS & Package Manager Profiles ({profiles.length})
            </h2>
            {workerHealth && (
              <span
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold inline-flex items-center gap-1.5 ${workerHealth.reachable
                    ? 'bg-accent-success/15 text-accent-success border border-accent-success/30'
                    : 'bg-accent-warning/15 text-accent-warning border border-accent-warning/30'
                  }`}
              >
                <Activity className="w-3 h-3" />
                {workerHealth.reachable
                  ? `Worker Online (${workerHealth.workerHealth?.implementation || 'go'} ${workerHealth.workerHealth?.contractVersion || 'v1'})`
                  : 'Worker Unreachable'}
              </span>
            )}
          </div>
          <p className="text-xs text-text-secondary mt-1">
            Configure OS detection rules, privilege elevation (sudo/nopasswd), generic output parsers, and test with live dry-runs.
          </p>
        </div>

        {isAdmin && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={openCreateModal}
              className="px-3.5 py-1.5 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:bg-accent-primary/90 flex items-center gap-1.5 cursor-pointer shadow-md"
            >
              <Plus className="w-3.5 h-3.5" />
              New Profile
            </button>
            <button
              type="button"
              onClick={() => setImportModalOpen(true)}
              className="px-3.5 py-1.5 rounded-lg border border-border-subtle bg-bg-surface-raised text-xs font-semibold text-text-primary hover:border-accent-primary flex items-center gap-1.5 cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Import JSON
            </button>
          </div>
        )}
      </div>

      {errorMsg && (
        <div className="p-4 rounded-xl bg-accent-danger/10 border border-accent-danger/30 text-accent-danger text-xs font-semibold">
          {errorMsg}
        </div>
      )}

      {/* Profiles Table */}
      {loading ? (
        <div className="py-12 text-center text-xs text-text-muted">Loading OS profiles...</div>
      ) : (
        <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 shadow-lg overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-border-subtle text-text-secondary uppercase tracking-wider text-[10px]">
                <th className="py-2.5 px-3">Priority</th>
                <th className="py-2.5 px-3">Slug</th>
                <th className="py-2.5 px-3">Display Name</th>
                <th className="py-2.5 px-3">Elevation</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle/50">
              {profiles.map((p) => (
                <tr key={p.id} className="hover:bg-bg-surface-raised/60">
                  <td className="py-2.5 px-3 font-mono text-text-secondary">{p.priority}</td>
                  <td className="py-2.5 px-3 font-mono font-bold text-text-primary">{p.slug}</td>
                  <td className="py-2.5 px-3 text-text-primary font-semibold">{p.displayName}</td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`px-2 py-0.5 rounded font-mono text-[10px] ${p.privilegeSpec?.elevationMode === 'SUDO_PASSWORD'
                          ? 'bg-accent-warning/15 text-accent-warning border border-accent-warning/30'
                          : p.privilegeSpec?.elevationMode === 'SUDO_NOPASSWD'
                            ? 'bg-accent-primary/15 text-accent-primary border border-accent-primary/30'
                            : 'bg-bg-surface-raised text-text-secondary border border-border-subtle'
                        }`}
                    >
                      {p.privilegeSpec?.elevationMode || 'NONE'}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    {p.isSystem ? (
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-accent-primary/15 text-accent-primary border border-accent-primary/30">
                        Built-In (Read-Only)
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-accent-success/15 text-accent-success border border-accent-success/30">
                        Custom
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleExport(p)}
                        className="px-2.5 py-1 rounded-lg border border-border-subtle bg-bg-surface-raised text-[11px] font-semibold text-text-primary hover:border-accent-primary inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Download className="w-3 h-3" />
                        Export
                      </button>

                      <button
                        type="button"
                        onClick={() => openEditor(p)}
                        className="px-2.5 py-1 rounded-lg border border-border-subtle bg-bg-surface-raised text-[11px] font-semibold text-text-primary hover:border-accent-primary inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Edit3 className="w-3 h-3" />
                        {p.isSystem || !isAdmin ? 'Inspect / Dry-Run' : 'Edit (GUI)'}
                      </button>

                      {isAdmin && (
                        <>
                          <button
                            type="button"
                            onClick={() => handleClone(p)}
                            className="px-2.5 py-1 rounded-lg border border-border-subtle bg-bg-surface-raised text-[11px] font-semibold text-text-primary hover:border-accent-primary inline-flex items-center gap-1 cursor-pointer"
                          >
                            <Copy className="w-3 h-3" />
                            Clone
                          </button>

                          {!p.isSystem && (
                            <button
                              type="button"
                              onClick={() => handleDelete(p)}
                              className="px-2 py-1 rounded-lg border border-accent-danger/30 bg-accent-danger/10 text-[11px] font-semibold text-accent-danger hover:bg-accent-danger/20 inline-flex items-center gap-1 cursor-pointer"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          )}
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Profile Form & JSON Editor Modal */}
      {editingProfile && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-bg-surface rounded-2xl w-full max-w-4xl shadow-2xl border border-border-subtle flex flex-col max-h-[90vh] overflow-hidden">
            {/* Modal Header */}
            <div className="p-4 px-6 border-b border-border-subtle flex items-center justify-between bg-bg-surface-raised">
              <div>
                <h3 className="font-bold text-base text-text-primary flex items-center gap-2">
                  <span>
                    {isCreatingNew
                      ? 'Create New OS Profile'
                      : `OS Profile: ${formData.displayName || editingProfile.displayName}`}
                  </span>
                  <span className="text-xs font-mono text-text-muted px-2 py-0.5 rounded bg-bg-surface border border-border-subtle">
                    {formData.slug || editingProfile.slug}
                  </span>
                </h3>
                <p className="text-xs text-text-secondary mt-0.5">
                  {editingProfile.isSystem
                    ? 'Built-in profiles are read-only templates. Clone this profile to customize it.'
                    : 'Configure detection, privilege escalation, package queries, and live dry-run verification.'}
                </p>
              </div>

              {/* Mode Toggle: GUI vs RAW JSON */}
              <div className="flex items-center gap-3">
                <div className="flex items-center p-1 rounded-lg bg-bg-base border border-border-subtle text-xs">
                  <button
                    type="button"
                    onClick={() => handleModeSwitch('gui')}
                    className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-medium transition-colors cursor-pointer ${editorMode === 'gui'
                        ? 'bg-accent-primary text-white shadow-sm'
                        : 'text-text-secondary hover:text-text-primary'
                      }`}
                  >
                    <Sliders className="w-3.5 h-3.5" />
                    Visual Form (GUI)
                  </button>
                  <button
                    type="button"
                    onClick={() => handleModeSwitch('json')}
                    className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-medium transition-colors cursor-pointer ${editorMode === 'json'
                        ? 'bg-accent-primary text-white shadow-sm'
                        : 'text-text-secondary hover:text-text-primary'
                      }`}
                  >
                    <Code className="w-3.5 h-3.5" />
                    Raw JSON
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => setEditingProfile(null)}
                  className="text-text-muted hover:text-text-primary p-1.5 rounded-lg hover:bg-bg-surface cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
            </div>

            {jsonParseError && (
              <div className="px-6 py-2 bg-accent-danger/10 border-b border-accent-danger/30 text-accent-danger text-xs font-mono">
                JSON Syntax Error: {jsonParseError}
              </div>
            )}

            {/* Modal Body */}
            <div className="flex-1 overflow-y-auto p-6 space-y-6">
              {editorMode === 'gui' ? (
                <div className="space-y-6">
                  {/* Sub-tabs for GUI Form */}
                  <div className="flex items-center gap-2 border-b border-border-subtle pb-3 overflow-x-auto text-xs">
                    <button
                      type="button"
                      onClick={() => setActiveSubTab('general')}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 cursor-pointer ${activeSubTab === 'general'
                          ? 'bg-accent-primary/15 text-accent-primary border border-accent-primary/30'
                          : 'text-text-secondary hover:text-text-primary bg-bg-surface-raised border border-border-subtle'
                        }`}
                    >
                      <Layers className="w-3.5 h-3.5" />
                      General & Detection
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveSubTab('privilege')}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 cursor-pointer ${activeSubTab === 'privilege'
                          ? 'bg-accent-primary/15 text-accent-primary border border-accent-primary/30'
                          : 'text-text-secondary hover:text-text-primary bg-bg-surface-raised border border-border-subtle'
                        }`}
                    >
                      <Shield className="w-3.5 h-3.5" />
                      Privilege Elevation (sudo)
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveSubTab('inventory')}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 cursor-pointer ${activeSubTab === 'inventory'
                          ? 'bg-accent-primary/15 text-accent-primary border border-accent-primary/30'
                          : 'text-text-secondary hover:text-text-primary bg-bg-surface-raised border border-border-subtle'
                        }`}
                    >
                      <Package className="w-3.5 h-3.5" />
                      Package Inventory
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveSubTab('updates')}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 cursor-pointer ${activeSubTab === 'updates'
                          ? 'bg-accent-primary/15 text-accent-primary border border-accent-primary/30'
                          : 'text-text-secondary hover:text-text-primary bg-bg-surface-raised border border-border-subtle'
                        }`}
                    >
                      <Terminal className="w-3.5 h-3.5" />
                      Updates & Patching
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveSubTab('vuln')}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 cursor-pointer ${activeSubTab === 'vuln'
                          ? 'bg-accent-primary/15 text-accent-primary border border-accent-primary/30'
                          : 'text-text-secondary hover:text-text-primary bg-bg-surface-raised border border-border-subtle'
                        }`}
                    >
                      <Activity className="w-3.5 h-3.5" />
                      Vulnerabilities
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveSubTab('lock')}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 cursor-pointer ${activeSubTab === 'lock'
                          ? 'bg-accent-primary/15 text-accent-primary border border-accent-primary/30'
                          : 'text-text-secondary hover:text-text-primary bg-bg-surface-raised border border-border-subtle'
                        }`}
                    >
                      <Lock className="w-3.5 h-3.5" />
                      Locks & Concurrency
                    </button>
                  </div>

                  {/* SUB-TAB 1: GENERAL */}
                  {activeSubTab === 'general' && (
                    <div className="space-y-4">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Display Name
                          </label>
                          <input
                            type="text"
                            value={formData.displayName || ''}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateFormField('displayName', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs text-text-primary disabled:opacity-60"
                            placeholder="Debian / Ubuntu Family (APT)"
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Slug (Unique Identifier)
                          </label>
                          <input
                            type="text"
                            value={formData.slug || ''}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateFormField('slug', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                            placeholder="debian-apt"
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Priority (Higher evaluated first)
                          </label>
                          <input
                            type="number"
                            value={formData.priority ?? 10}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateFormField('priority', parseInt(e.target.value) || 0)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Transport Protocol
                          </label>
                          <select
                            value={formData.transportType || 'SSH'}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateFormField('transportType', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs text-text-primary disabled:opacity-60"
                          >
                            <option value="SSH">SSH</option>
                          </select>
                        </div>
                      </div>

                      <div className="pt-2">
                        <label className="inline-flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={formData.enabled ?? true}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateFormField('enabled', e.target.checked)}
                            className="rounded border-border-subtle bg-bg-base text-accent-primary"
                          />
                          <span className="text-xs font-semibold text-text-primary">
                            Profile Enabled for Automatic OS Detection
                          </span>
                        </label>
                      </div>

                      <div className="p-4 rounded-xl border border-border-subtle bg-bg-surface-raised space-y-3">
                        <h4 className="text-xs font-bold text-text-primary">Detection Verification Command</h4>
                        <input
                          type="text"
                          value={formData.detectionRules?.verifyCommand || ''}
                          disabled={editingProfile.isSystem || !isAdmin}
                          onChange={(e) => updateNestedField('detectionRules', 'verifyCommand', e.target.value)}
                          className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          placeholder="command -v dpkg-query >/dev/null 2>&1"
                        />
                        <p className="text-[11px] text-text-muted">
                          Executed during discovery to verify that the target package manager binaries exist.
                        </p>
                      </div>
                    </div>
                  )}

                  {/* SUB-TAB 2: PRIVILEGE ELEVATION (SUDO) */}
                  {activeSubTab === 'privilege' && (
                    <div className="space-y-4">
                      <div className="p-4 rounded-xl border border-border-subtle bg-bg-surface-raised space-y-3">
                        <label className="block text-xs font-bold text-text-primary">
                          Privilege Elevation Mode
                        </label>
                        <select
                          value={formData.privilegeSpec?.elevationMode || 'SUDO'}
                          disabled={editingProfile.isSystem || !isAdmin}
                          onChange={(e) => {
                            const newMode = e.target.value
                            const currentPriv = formData.privilegeSpec || { elevationMode: newMode }
                            const updatedPriv = { ...currentPriv, elevationMode: newMode }
                            if (newMode === 'SUDO') {
                              updatedPriv.wrapperTemplate = "sudo -S -p '[sudo] password: ' {{command}}"
                              updatedPriv.passwordPromptRegex = '(?i)\\[sudo\\] password:'
                            }
                            updateFormField('privilegeSpec', updatedPriv)
                          }}
                          className="w-full px-3 py-2.5 rounded-xl bg-bg-base border border-border-subtle text-xs font-medium text-text-primary disabled:opacity-60"
                        >
                          <option value="SUDO">
                            SUDO &mdash; Automatic Sudo (supports both password and passwordless sudo seamlessly)
                          </option>
                          <option value="CUSTOM">
                            CUSTOM &mdash; Custom Escalation Command (e.g. doas, su, or custom wrapper)
                          </option>
                          <option value="NONE">
                            NONE &mdash; Direct execution (run directly as SSH user or root)
                          </option>
                          {formData.privilegeSpec?.elevationMode === 'SUDO_PASSWORD' && (
                            <option value="SUDO_PASSWORD">
                              SUDO_PASSWORD &mdash; Legacy Sudo with Password
                            </option>
                          )}
                          {formData.privilegeSpec?.elevationMode === 'SUDO_NOPASSWD' && (
                            <option value="SUDO_NOPASSWD">
                              SUDO_NOPASSWD &mdash; Legacy Passwordless Sudo
                            </option>
                          )}
                        </select>

                        <div className="text-[11px] text-text-secondary space-y-1 mt-2">
                          {(formData.privilegeSpec?.elevationMode === 'SUDO' || !formData.privilegeSpec?.elevationMode) && (
                            <p className="text-accent-info">
                              ✨ <strong>Automatic Sudo:</strong> Runs commands using <code>sudo -S -p '[sudo] password: '</code>. If the host requires a password, the worker detects the custom prompt and securely pipes the credential password. If the user has passwordless sudo (<code>NOPASSWD</code>), sudo executes immediately without prompting or consuming stdin.
                            </p>
                          )}
                          {formData.privilegeSpec?.elevationMode === 'CUSTOM' && (
                            <p className="text-accent-warning">
                              ⭐ <strong>Custom Escalation:</strong> Wrap commands with any custom tool (e.g. <code>doas</code>, <code>su -c</code>). If your tool prompts for a password, configure the prompt regex below so the worker can detect it and pipe the credential password.
                            </p>
                          )}
                          {formData.privilegeSpec?.elevationMode === 'NONE' && (
                            <p className="text-text-muted">
                              ℹ️ <strong>NONE Mode:</strong> Commands are invoked directly without any privilege elevation prefix.
                            </p>
                          )}
                        </div>
                      </div>

                      {formData.privilegeSpec?.elevationMode !== 'NONE' && (
                        <div className="space-y-4">
                          <div>
                            <div className="flex items-center justify-between mb-1">
                              <label className="text-xs font-semibold text-text-primary">
                                Escalation Command Template
                              </label>
                              {formData.privilegeSpec?.elevationMode !== 'CUSTOM' && (
                                <span className="text-[10px] uppercase font-bold tracking-wider text-accent-info bg-accent-info/10 px-2 py-0.5 rounded border border-accent-info/20">
                                  Built-in Template
                                </span>
                              )}
                            </div>
                            <input
                              type="text"
                              value={
                                formData.privilegeSpec?.elevationMode === 'CUSTOM'
                                  ? (formData.privilegeSpec?.wrapperTemplate ?? '')
                                  : "sudo -S -p '[sudo] password: ' {{command}}"
                              }
                              disabled={formData.privilegeSpec?.elevationMode !== 'CUSTOM' || editingProfile.isSystem || !isAdmin}
                              onChange={(e) => updateNestedField('privilegeSpec', 'wrapperTemplate', e.target.value)}
                              className={`w-full px-3 py-2 rounded-xl border border-border-subtle text-xs font-mono ${formData.privilegeSpec?.elevationMode === 'CUSTOM'
                                  ? 'bg-bg-base text-text-primary'
                                  : 'bg-bg-base/40 text-text-muted cursor-not-allowed opacity-75'
                                }`}
                              placeholder="sudo -S -p '[sudo] password: ' {{command}}"
                            />
                            <p className="text-[11px] text-text-muted mt-1">
                              {formData.privilegeSpec?.elevationMode === 'CUSTOM'
                                ? 'Use {{command}} as the placeholder for the underlying package manager command.'
                                : '🔒 Built-in automatic sudo command. Switch to CUSTOM mode above if you need a different escalation command.'}
                            </p>
                          </div>

                          <div>
                            <div className="flex items-center justify-between mb-1">
                              <label className="text-xs font-semibold text-text-primary">
                                Password Prompt Regex
                              </label>
                              {formData.privilegeSpec?.elevationMode !== 'CUSTOM' && (
                                <span className="text-[10px] uppercase font-bold tracking-wider text-accent-info bg-accent-info/10 px-2 py-0.5 rounded border border-accent-info/20">
                                  Built-in Regex
                                </span>
                              )}
                            </div>
                            <input
                              type="text"
                              value={
                                formData.privilegeSpec?.elevationMode === 'CUSTOM'
                                  ? (formData.privilegeSpec?.passwordPromptRegex ?? '')
                                  : "(?i)\\[sudo\\] password:"
                              }
                              disabled={formData.privilegeSpec?.elevationMode !== 'CUSTOM' || editingProfile.isSystem || !isAdmin}
                              onChange={(e) => updateNestedField('privilegeSpec', 'passwordPromptRegex', e.target.value)}
                              className={`w-full px-3 py-2 rounded-xl border border-border-subtle text-xs font-mono ${formData.privilegeSpec?.elevationMode === 'CUSTOM'
                                  ? 'bg-bg-base text-text-primary'
                                  : 'bg-bg-base/40 text-text-muted cursor-not-allowed opacity-75'
                                }`}
                              placeholder="(?i)\[sudo\] password:"
                            />
                            <p className="text-[11px] text-text-muted mt-1">
                              {formData.privilegeSpec?.elevationMode === 'CUSTOM'
                                ? 'Regular expression to detect when the escalation command prompts for a password. When matched, the credential password is piped into standard input and zeroized.'
                                : '🔒 Built-in pattern matching [sudo] password:. Switch to CUSTOM mode above to provide a custom prompt regex.'}
                            </p>
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {/* SUB-TAB 3: INVENTORY */}
                  {activeSubTab === 'inventory' && (
                    <div className="space-y-4">
                      <div>
                        <label className="block text-xs font-semibold text-text-primary mb-1">
                          Package Inventory Command
                        </label>
                        <input
                          type="text"
                          value={formData.inventorySpec?.command || ''}
                          disabled={editingProfile.isSystem || !isAdmin}
                          onChange={(e) => updateNestedField('inventorySpec', 'command', e.target.value)}
                          className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                        />
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Parser Type
                          </label>
                          <select
                            value={formData.inventorySpec?.parserType || 'DELIMITED'}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('inventorySpec', 'parserType', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs text-text-primary disabled:opacity-60"
                          >
                            <option value="DELIMITED">DELIMITED (TSV / CSV)</option>
                            <option value="REGEX_LINE">REGEX_LINE</option>
                            <option value="JSON_MAP">JSON_MAP</option>
                            <option value="KV_BLOCKS">KV_BLOCKS</option>
                          </select>
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Timeout (seconds)
                          </label>
                          <input
                            type="number"
                            value={formData.inventorySpec?.timeoutSeconds ?? 60}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('inventorySpec', 'timeoutSeconds', parseInt(e.target.value) || 60)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          />
                        </div>

                        <div className="flex items-center pt-5">
                          <label className="inline-flex items-center gap-2 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={formData.inventorySpec?.requiresPrivilege ?? false}
                              disabled={editingProfile.isSystem || !isAdmin}
                              onChange={(e) => updateNestedField('inventorySpec', 'requiresPrivilege', e.target.checked)}
                              className="rounded border-border-subtle bg-bg-base text-accent-primary"
                            />
                            <span className="text-xs font-semibold text-text-primary">
                              Requires Sudo Privilege
                            </span>
                          </label>
                        </div>
                      </div>

                      <div>
                        <label className="block text-xs font-semibold text-text-primary mb-1">
                          Package URL (PURL) Template
                        </label>
                        <input
                          type="text"
                          value={formData.inventorySpec?.purlTemplate || ''}
                          disabled={editingProfile.isSystem || !isAdmin}
                          onChange={(e) => updateNestedField('inventorySpec', 'purlTemplate', e.target.value)}
                          className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                        />
                      </div>
                    </div>
                  )}

                  {/* SUB-TAB 4: UPDATES & PATCHING */}
                  {activeSubTab === 'updates' && (
                    <div className="space-y-4">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Update Cache Refresh Command
                          </label>
                          <input
                            type="text"
                            value={formData.updateCheckSpec?.refreshCommand || ''}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('updateCheckSpec', 'refreshCommand', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                            placeholder="apt-get update -qq"
                          />
                          <label className="inline-flex items-center gap-2 cursor-pointer mt-1.5">
                            <input
                              type="checkbox"
                              checked={formData.updateCheckSpec?.refreshRequiresPrivilege ?? true}
                              disabled={editingProfile.isSystem || !isAdmin}
                              onChange={(e) => updateNestedField('updateCheckSpec', 'refreshRequiresPrivilege', e.target.checked)}
                              className="rounded border-border-subtle bg-bg-base text-accent-primary"
                            />
                            <span className="text-[11px] text-text-secondary">Refresh requires privilege</span>
                          </label>
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Dry-Run Update Check Command
                          </label>
                          <input
                            type="text"
                            value={formData.updateCheckSpec?.checkCommand || ''}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('updateCheckSpec', 'checkCommand', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                            placeholder="apt-get -s upgrade"
                          />
                          <label className="inline-flex items-center gap-2 cursor-pointer mt-1.5">
                            <input
                              type="checkbox"
                              checked={formData.updateCheckSpec?.checkRequiresPrivilege ?? false}
                              disabled={editingProfile.isSystem || !isAdmin}
                              onChange={(e) => updateNestedField('updateCheckSpec', 'checkRequiresPrivilege', e.target.checked)}
                              className="rounded border-border-subtle bg-bg-base text-accent-primary"
                            />
                            <span className="text-[11px] text-text-secondary">Check requires privilege</span>
                          </label>
                        </div>
                      </div>

                      <div>
                        <label className="block text-xs font-semibold text-text-primary mb-1">
                          Full Upgrade Command (for patch jobs)
                        </label>
                        <input
                          type="text"
                          value={formData.patchExecSpec?.fullUpgradeCommand || ''}
                          disabled={editingProfile.isSystem || !isAdmin}
                          onChange={(e) => updateNestedField('patchExecSpec', 'fullUpgradeCommand', e.target.value)}
                          className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                        />
                      </div>

                      <div>
                        <label className="block text-xs font-semibold text-text-primary mb-1">
                          Selected Packages Upgrade Template
                        </label>
                        <input
                          type="text"
                          value={formData.patchExecSpec?.selectedUpgradeTemplate || ''}
                          disabled={editingProfile.isSystem || !isAdmin}
                          onChange={(e) => updateNestedField('patchExecSpec', 'selectedUpgradeTemplate', e.target.value)}
                          className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          placeholder="apt-get -y install --only-upgrade -- {{packages}}"
                        />
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Reboot Check Command
                          </label>
                          <input
                            type="text"
                            value={formData.patchExecSpec?.rebootCheckCommand || ''}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('patchExecSpec', 'rebootCheckCommand', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                            placeholder="test -f /var/run/reboot-required"
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Update Check Timeout (seconds, 10–3600)
                          </label>
                          <input
                            type="number"
                            min={10}
                            max={3600}
                            value={formData.updateCheckSpec?.timeoutSeconds ?? 120}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('updateCheckSpec', 'timeoutSeconds', parseInt(e.target.value) || 120)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Patch Timeout (seconds, 60–14400)
                          </label>
                          <input
                            type="number"
                            min={60}
                            max={14400}
                            value={formData.patchExecSpec?.timeoutSeconds ?? 1800}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('patchExecSpec', 'timeoutSeconds', parseInt(e.target.value) || 1800)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          />
                        </div>
                      </div>
                    </div>
                  )}

                  {/* SUB-TAB 5: VULNERABILITIES */}
                  {activeSubTab === 'vuln' && (
                    <div className="space-y-4">
                      <div className="pt-1">
                        <label className="inline-flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={formData.vulnerabilitySpec?.enabled ?? true}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('vulnerabilitySpec', 'enabled', e.target.checked)}
                            className="rounded border-border-subtle bg-bg-base text-accent-primary"
                          />
                          <span className="text-xs font-semibold text-text-primary">
                            Enable CVE Vulnerability Matching for this OS Profile
                          </span>
                        </label>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            OSV Ecosystem Template
                          </label>
                          <input
                            type="text"
                            value={formData.vulnerabilitySpec?.osvEcosystemTemplate || ''}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('vulnerabilitySpec', 'osvEcosystemTemplate', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                            placeholder="Debian:{{os.version_major}}"
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Query Package Field
                          </label>
                          <select
                            value={formData.vulnerabilitySpec?.queryField || 'SOURCE_PACKAGE'}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('vulnerabilitySpec', 'queryField', e.target.value)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs text-text-primary disabled:opacity-60"
                          >
                            <option value="SOURCE_PACKAGE">SOURCE_PACKAGE (Recommended for Debian/Ubuntu)</option>
                            <option value="BINARY_PACKAGE">BINARY_PACKAGE</option>
                          </select>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* SUB-TAB 6: LOCKS & RETRIES */}
                  {activeSubTab === 'lock' && (
                    <div className="space-y-4">
                      <div>
                        <label className="block text-xs font-semibold text-text-primary mb-1">
                          Lock Error Pattern (Regex detected in stderr)
                        </label>
                        <input
                          type="text"
                          value={formData.lockSpec?.lockErrorPattern || ''}
                          disabled={editingProfile.isSystem || !isAdmin}
                          onChange={(e) => updateNestedField('lockSpec', 'lockErrorPattern', e.target.value)}
                          className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          placeholder="(Could not get lock|Unable to acquire the dpkg frontend lock)"
                        />
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Max Retries on Lock
                          </label>
                          <input
                            type="number"
                            value={formData.lockSpec?.maxRetries ?? 3}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) => updateNestedField('lockSpec', 'maxRetries', parseInt(e.target.value) || 0)}
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                          />
                        </div>

                        <div>
                          <label className="block text-xs font-semibold text-text-primary mb-1">
                            Backoff Seconds (Comma-separated)
                          </label>
                          <input
                            type="text"
                            value={(formData.lockSpec?.backoffSeconds || [15, 30, 60]).join(', ')}
                            disabled={editingProfile.isSystem || !isAdmin}
                            onChange={(e) =>
                              updateNestedField(
                                'lockSpec',
                                'backoffSeconds',
                                e.target.value
                                  .split(',')
                                  .map((s) => parseInt(s.trim()))
                                  .filter((n) => !isNaN(n))
                              )
                            }
                            className="w-full px-3 py-2 rounded-xl bg-bg-base border border-border-subtle text-xs font-mono text-text-primary disabled:opacity-60"
                            placeholder="15, 30, 60"
                          />
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                /* RAW JSON EDITOR */
                <div className="space-y-2">
                  <textarea
                    value={jsonEditorText}
                    onChange={(e) => setJsonEditorText(e.target.value)}
                    readOnly={editingProfile.isSystem || !isAdmin}
                    rows={18}
                    className="w-full p-4 rounded-xl bg-bg-base border border-border-subtle font-mono text-xs text-text-primary disabled:opacity-60"
                  />
                </div>
              )}

              {/* DRY-RUN TEST PANEL */}
              {isAdmin && (
                <div className="p-4 rounded-xl border border-border-subtle bg-bg-surface-raised space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h4 className="text-xs font-bold text-text-primary">
                        Dry-Run Test Against Target Device (Live SSH Verification)
                      </h4>
                      <p className="text-[11px] text-text-secondary">
                        Executes OS probe and inventory preview against a live machine using these exact profile specs
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <select
                        value={dryRunDeviceId}
                        onChange={(e) => setDryRunDeviceId(e.target.value)}
                        className="px-2.5 py-1.5 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                      >
                        {devices.map((d) => (
                          <option key={d.id} value={d.id}>
                            {d.displayName}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        onClick={handleDryRun}
                        disabled={dryRunning || !dryRunDeviceId}
                        className="px-3.5 py-1.5 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:bg-accent-primary/90 flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                      >
                        <Play className="w-3.5 h-3.5" />
                        {dryRunning ? 'Running Dry-Run...' : 'Run Dry-Run'}
                      </button>
                    </div>
                  </div>

                  {dryRunResult && (
                    <div className="p-3.5 rounded-xl bg-bg-base border border-border-subtle space-y-2 text-xs">
                      <div className="flex flex-wrap items-center gap-3 font-semibold">
                        <span>
                          Detection Match:{' '}
                          <strong
                            className={
                              dryRunResult.matchedDetectionRules
                                ? 'text-accent-success'
                                : 'text-accent-warning'
                            }
                          >
                            {dryRunResult.matchedDetectionRules ? 'MATCHED' : 'NOT MATCHED'}
                          </strong>
                        </span>
                        <span>Total Parsed: {dryRunResult.totalParsed}</span>
                        <span>Skipped Lines: {dryRunResult.skippedLines}</span>
                        <span>Duration: {dryRunResult.durationMs} ms</span>
                      </div>
                      {dryRunResult.samplePackages.length > 0 && (
                        <div className="font-mono text-[11px] text-text-secondary max-h-36 overflow-y-auto space-y-0.5 pt-1">
                          {dryRunResult.samplePackages.slice(0, 10).map((pkg) => (
                            <div key={`${pkg.name}-${pkg.version}`}>
                              {pkg.name} @ {pkg.version} ({pkg.purl})
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="p-4 px-6 border-t border-border-subtle flex justify-end gap-2 bg-bg-surface-raised">
              <button
                type="button"
                onClick={() => setEditingProfile(null)}
                className="px-4 py-1.5 rounded-lg border border-border-subtle bg-bg-surface text-xs font-semibold text-text-primary cursor-pointer hover:bg-bg-surface-hover"
              >
                Close
              </button>
              {isAdmin && (!editingProfile.isSystem || isCreatingNew) && (
                <button
                  type="button"
                  onClick={handleSaveEditedProfile}
                  className="px-4 py-1.5 rounded-lg bg-accent-primary text-white text-xs font-semibold cursor-pointer hover:bg-accent-primary/90 shadow-sm"
                >
                  {isCreatingNew ? 'Create Profile' : 'Save Profile Changes'}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Import Modal */}
      {importModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-bg-surface rounded-2xl w-full max-w-2xl shadow-2xl border border-border-subtle p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-base text-text-primary">Import Declarative OS Profile JSON</h3>
              <button
                type="button"
                onClick={() => setImportModalOpen(false)}
                className="text-text-muted hover:text-text-primary p-1 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <p className="text-xs text-text-secondary">
              Paste an exported OS Profile JSON specification. It will be validated and registered as a custom profile.
            </p>
            <textarea
              rows={12}
              value={importJsonText}
              onChange={(e) => setImportJsonText(e.target.value)}
              placeholder="Paste profile JSON here..."
              className="w-full p-4 rounded-xl bg-bg-base border border-border-subtle font-mono text-xs text-text-primary"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setImportModalOpen(false)}
                className="px-4 py-1.5 rounded-lg border border-border-subtle bg-bg-surface-raised text-xs font-semibold text-text-primary cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleImportProfile}
                disabled={!importJsonText.trim()}
                className="px-4 py-1.5 rounded-lg bg-accent-primary text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
              >
                Import Profile
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
