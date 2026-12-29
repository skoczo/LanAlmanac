import React, { useCallback, useEffect, useState } from 'react'
import {
  Box,
  CheckCircle2,
  FileText,
  KeyRound,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react'
import { useAuth } from '../lib/auth/auth-context'
import {
  ContainerPinPolicy,
  ContainerSourceDto,
  ContainerUpdateType,
  ContainerWorkloadDto,
  DiscoveredPortainerCandidateDto,
  RegistryCredentialDto,
  TrustedTlsCertDto,
  createContainerSource,
  deleteContainerSource,
  deleteRegistryCredential,
  discoverPortainerNodes,
  linkEnvironmentDevice,
  listContainerSources,
  listContainerWorkloads,
  listRegistryCredentials,
  listTrustedTlsCerts,
  revokeTrustedTlsCert,
  testContainerSource,
  triggerSourceScan,
  trustContainerSourceTls,
  updateContainerSource,
  updateWorkloadPolicy,
  upsertRegistryCredential,
} from '../lib/api/containers'
import { ChangelogDrawer } from '../components/containers/ChangelogDrawer'
import { PortainerSetupWizard } from '../components/containers/PortainerSetupWizard'

interface DeviceOption {
  id: string
  displayName: string
}

type ActiveTab = 'updates' | 'sources' | 'security'

export const ContainersPage: React.FC = () => {
  const { apiClient, user } = useAuth()
  const roles = user?.roles ?? []
  const isAdmin = roles.includes('gnm-admin')
  const isOperator = isAdmin || roles.includes('gnm-operator')

  const [activeTab, setActiveTab] = useState<ActiveTab>('updates')
  const [sources, setSources] = useState<ContainerSourceDto[]>([])
  const [workloads, setWorkloads] = useState<ContainerWorkloadDto[]>([])
  const [trustedCerts, setTrustedCerts] = useState<TrustedTlsCertDto[]>([])
  const [registries, setRegistries] = useState<RegistryCredentialDto[]>([])
  const [devices, setDevices] = useState<DeviceOption[]>([])
  const [discoveredNodes, setDiscoveredNodes] = useState<DiscoveredPortainerCandidateDto[]>([])
  const [discovering, setDiscovering] = useState(false)
  const [wizardOpen, setWizardOpen] = useState(false)
  const [wizardCandidate, setWizardCandidate] = useState<DiscoveredPortainerCandidateDto | null>(
    null
  )

  const [updatesOnly, setUpdatesOnly] = useState(false)
  const [updateTypeFilter, setUpdateTypeFilter] = useState<ContainerUpdateType | ''>('')
  const [selectedSourceId, setSelectedSourceId] = useState<string>('')
  const [selectedWorkload, setSelectedWorkload] = useState<ContainerWorkloadDto | null>(null)

  const [loading, setLoading] = useState(true)
  const [busySourceId, setBusySourceId] = useState<string | null>(null)
  const [statusBanner, setStatusBanner] = useState<string | null>(null)
  const [errorBanner, setErrorBanner] = useState<string | null>(null)

  // Add Portainer Source Form
  const [newName, setNewName] = useState('')
  const [newUrl, setNewUrl] = useState('')
  const [newApiKey, setNewApiKey] = useState('')
  const [newCron, setNewCron] = useState('0 */6 * * *')
  const [newIncludeStopped, setNewIncludeStopped] = useState(false)

  // Edit Source / Rotate Token Modal
  const [editingSource, setEditingSource] = useState<ContainerSourceDto | null>(null)
  const [editName, setEditName] = useState('')
  const [editUrl, setEditUrl] = useState('')
  const [editApiKey, setEditApiKey] = useState('')
  const [editCron, setEditCron] = useState('0 */6 * * *')
  const [editIncludeStopped, setEditIncludeStopped] = useState(false)
  const [editEnabled, setEditEnabled] = useState(true)
  const [savingEdit, setSavingEdit] = useState(false)

  // Add Registry / GitHub PAT Form
  const [regHost, setRegHost] = useState('')
  const [regUser, setRegUser] = useState('')
  const [regSecret, setRegSecret] = useState('')

  const loadAll = useCallback(async () => {
    setLoading(true)
    setErrorBanner(null)
    try {
      const [srcData, wlData] = await Promise.all([
        listContainerSources(apiClient),
        listContainerWorkloads(apiClient, {
          sourceId: selectedSourceId || undefined,
          updatesOnly,
          updateType: updateTypeFilter || undefined,
        }),
      ])
      setSources(srcData)
      setWorkloads(wlData)

      if (isAdmin) {
        const [certs, regs, devResp] = await Promise.all([
          listTrustedTlsCerts(apiClient).catch(() => []),
          listRegistryCredentials(apiClient).catch(() => []),
          apiClient<Array<{ id: string; displayName?: string; hostname?: string }>>(
            '/api/devices'
          ).catch(() => []),
        ])
        setTrustedCerts(certs)
        setRegistries(regs)
        setDevices(
          Array.isArray(devResp)
            ? devResp.map((d: { id: string; displayName?: string; hostname?: string }) => ({
                id: d.id,
                displayName: d.displayName || d.hostname || d.id,
              }))
            : []
        )
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to load container data')
    } finally {
      setLoading(false)
    }
  }, [apiClient, isAdmin, selectedSourceId, updatesOnly, updateTypeFilter])

  const runAutoDetect = useCallback(async () => {
    setDiscovering(true)
    try {
      const found = await discoverPortainerNodes(apiClient)
      setDiscoveredNodes(found)
    } catch {
      // Ignore discovery errors so main dashboard stays usable
    } finally {
      setDiscovering(false)
    }
  }, [apiClient])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  useEffect(() => {
    if (isAdmin) {
      void runAutoDetect()
    }
  }, [isAdmin, runAutoDetect])

  const handleCreateSource = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorBanner(null)
    setStatusBanner(null)
    try {
      const created = await createContainerSource(apiClient, {
        name: newName,
        sourceType: 'PORTAINER',
        baseUrl: newUrl,
        apiKey: newApiKey || undefined,
        cronSchedule: newCron,
        includeStopped: newIncludeStopped,
      })
      setNewName('')
      setNewUrl('')
      setNewApiKey('')
      setStatusBanner(`Added Portainer source "${created.name}". Testing connection...`)
      await testContainerSource(apiClient, created.id)
      await loadAll()
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to add Portainer source')
    }
  }

  const handleTestSource = async (sourceId: string) => {
    setBusySourceId(sourceId)
    setErrorBanner(null)
    setStatusBanner(null)
    try {
      const res = await testContainerSource(apiClient, sourceId)
      setStatusBanner(res.message || 'Connection test completed')
      await loadAll()
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Connection test failed')
    } finally {
      setBusySourceId(null)
    }
  }

  const handleTrustCert = async (source: ContainerSourceDto) => {
    if (!source.untrustedCertificate) return
    setBusySourceId(source.id)
    setErrorBanner(null)
    setStatusBanner(null)
    try {
      await trustContainerSourceTls(
        apiClient,
        source.id,
        source.untrustedCertificate.sha256Fingerprint
      )
      setStatusBanner(`Certificate trusted for ${source.name}. You can now scan this source.`)
      await loadAll()
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to trust certificate')
    } finally {
      setBusySourceId(null)
    }
  }

  const handleScanSource = async (sourceId: string) => {
    setBusySourceId(sourceId)
    setErrorBanner(null)
    setStatusBanner(null)
    try {
      const summary = await triggerSourceScan(apiClient, sourceId)
      if (summary.error) {
        setErrorBanner(summary.error)
      } else {
        setStatusBanner(
          `Scanned ${summary.sourceName}: ${summary.workloadsScanned} workloads, ${summary.updatesFound} updates available.`
        )
      }
      await loadAll()
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Scan failed')
    } finally {
      setBusySourceId(null)
    }
  }

  const handlePolicyChange = async (workloadId: string, pinPolicy: ContainerPinPolicy) => {
    try {
      await updateWorkloadPolicy(apiClient, workloadId, { pinPolicy })
      await loadAll()
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to update policy')
    }
  }

  const openEditSource = (src: ContainerSourceDto) => {
    setEditingSource(src)
    setEditName(src.name)
    setEditUrl(src.baseUrl)
    setEditApiKey('')
    setEditCron(src.cronSchedule)
    setEditIncludeStopped(src.includeStopped)
    setEditEnabled(src.enabled)
  }

  const handleSaveEditSource = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editingSource) return
    setSavingEdit(true)
    setErrorBanner(null)
    setStatusBanner(null)
    try {
      await updateContainerSource(apiClient, editingSource.id, {
        name: editName.trim(),
        baseUrl: editUrl.trim(),
        apiKey: editApiKey.trim() || undefined,
        cronSchedule: editCron.trim(),
        includeStopped: editIncludeStopped,
        enabled: editEnabled,
      })
      setEditingSource(null)
      setEditApiKey('')
      setStatusBanner(
        editApiKey.trim()
          ? `Updated "${editName.trim()}" and rotated API token in Vault.`
          : `Updated "${editName.trim()}".`
      )
      await loadAll()
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to update source')
    } finally {
      setSavingEdit(false)
    }
  }

  const handleSaveRegistry = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorBanner(null)
    try {
      await upsertRegistryCredential(apiClient, {
        registryHost: regHost,
        username: regUser || undefined,
        passwordOrToken: regSecret,
      })
      setRegHost('')
      setRegUser('')
      setRegSecret('')
      setStatusBanner('Registry / VCS credential saved securely in Vault.')
      await loadAll()
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to save credential')
    }
  }

  const totalUpdates = workloads.filter((w) => w.availableUpdate != null).length
  const blockedSources = sources.filter((s) => s.tlsStatus === 'UNTRUSTED_CERT').length

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-text-primary flex items-center gap-2.5">
            <Box className="w-6 h-6 text-accent-primary" />
            Container Image Updates
          </h1>
          <p className="text-sm text-text-secondary mt-1">
            Track Portainer (and future Kubernetes) image updates with upstream release notes and
            fail-closed TLS verification.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <>
              <button
                onClick={() => void runAutoDetect()}
                disabled={discovering}
                className="px-3.5 py-2 rounded-lg bg-bg-surface border border-border-subtle text-xs font-semibold text-text-primary hover:bg-bg-surface-raised inline-flex items-center gap-2 cursor-pointer"
              >
                <Radar className={`w-4 h-4 text-accent-primary ${discovering ? 'animate-spin' : ''}`} />
                {discovering ? 'Detecting...' : 'Auto-Detect Portainer'}
              </button>
              <button
                onClick={() => {
                  setWizardCandidate(null)
                  setWizardOpen(true)
                }}
                className="px-3.5 py-2 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 inline-flex items-center gap-2 cursor-pointer"
              >
                <Sparkles className="w-4 h-4" />
                Setup Wizard
              </button>
            </>
          )}
          <button
            onClick={() => void loadAll()}
            className="px-3.5 py-2 rounded-lg bg-bg-surface border border-border-subtle text-xs font-semibold text-text-primary hover:bg-bg-surface-raised inline-flex items-center gap-2 cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Auto-Detected Portainer Nodes Banner */}
      {isAdmin && discoveredNodes.some((n) => !n.alreadyConfigured) && (
        <div className="p-4 rounded-xl bg-accent-primary/10 border border-accent-primary/30 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs font-semibold text-accent-primary flex items-center gap-2">
              <Radar className="w-4 h-4" />
              Auto-Detected Portainer Node(s) on Your Network
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {discoveredNodes
              .filter((n) => !n.alreadyConfigured)
              .map((node) => (
                <div
                  key={`${node.ipAddress}:${node.port}`}
                  className="p-3 rounded-lg bg-bg-surface border border-border-subtle flex items-center justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-text-primary truncate">
                      {node.deviceName}
                      {node.portainerVersion && (
                        <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 font-mono">
                          v{node.portainerVersion}
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-text-secondary truncate">
                      {node.suggestedUrl}
                      {node.tlsStatus === 'UNTRUSTED_CERT' && (
                        <span className="ml-2 text-amber-400">(self-signed cert)</span>
                      )}
                    </div>
                  </div>
                  <button
                    onClick={() => {
                      setWizardCandidate(node)
                      setWizardOpen(true)
                    }}
                    className="px-3 py-1.5 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 shrink-0 cursor-pointer"
                  >
                    Configure
                  </button>
                </div>
              ))}
          </div>
        </div>
      )}

      {/* Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="p-4 rounded-xl bg-bg-surface border border-border-subtle">
          <div className="text-xs text-text-secondary">Tracked Containers</div>
          <div className="text-2xl font-bold text-text-primary mt-1">{workloads.length}</div>
        </div>
        <div className="p-4 rounded-xl bg-bg-surface border border-border-subtle">
          <div className="text-xs text-text-secondary">Updates Available</div>
          <div className="text-2xl font-bold text-amber-400 mt-1">{totalUpdates}</div>
        </div>
        <div className="p-4 rounded-xl bg-bg-surface border border-border-subtle">
          <div className="text-xs text-text-secondary">Blocked (Untrusted TLS)</div>
          <div
            className={`text-2xl font-bold mt-1 ${
              blockedSources > 0 ? 'text-red-400' : 'text-emerald-400'
            }`}
          >
            {blockedSources}
          </div>
        </div>
      </div>

      {statusBanner && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          {statusBanner}
        </div>
      )}
      {errorBanner && (
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-400 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          {errorBanner}
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex items-center gap-2 border-b border-border-subtle">
        <button
          onClick={() => setActiveTab('updates')}
          className={`px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
            activeTab === 'updates'
              ? 'border-accent-primary text-accent-primary'
              : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          Workloads & Updates ({totalUpdates})
        </button>
        <button
          onClick={() => setActiveTab('sources')}
          className={`px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
            activeTab === 'sources'
              ? 'border-accent-primary text-accent-primary'
              : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          Sources ({sources.length})
        </button>
        {isAdmin && (
          <button
            onClick={() => setActiveTab('security')}
            className={`px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
              activeTab === 'security'
                ? 'border-accent-primary text-accent-primary'
                : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            Registries & Trusted Certs ({trustedCerts.length})
          </button>
        )}
      </div>

      {/* TAB 1: WORKLOADS & UPDATES */}
      {activeTab === 'updates' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <select
              value={selectedSourceId}
              onChange={(e) => setSelectedSourceId(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-bg-surface border border-border-subtle text-xs text-text-primary"
            >
              <option value="">All Sources</option>
              {sources.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>

            <select
              value={updateTypeFilter}
              onChange={(e) => setUpdateTypeFilter(e.target.value as ContainerUpdateType | '')}
              className="px-3 py-1.5 rounded-lg bg-bg-surface border border-border-subtle text-xs text-text-primary"
            >
              <option value="">All Update Types</option>
              <option value="MAJOR">MAJOR</option>
              <option value="MINOR">MINOR</option>
              <option value="PATCH">PATCH</option>
              <option value="DIGEST">DIGEST</option>
            </select>

            <label className="inline-flex items-center gap-2 text-xs text-text-secondary cursor-pointer">
              <input
                type="checkbox"
                checked={updatesOnly}
                onChange={(e) => setUpdatesOnly(e.target.checked)}
              />
              <span>Updates available only</span>
            </label>
          </div>

          <div className="rounded-xl bg-bg-surface border border-border-subtle overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-bg-base/60 text-text-secondary border-b border-border-subtle">
                <tr>
                  <th className="px-4 py-3 font-medium">Container</th>
                  <th className="px-4 py-3 font-medium">Source / Host</th>
                  <th className="px-4 py-3 font-medium">Image</th>
                  <th className="px-4 py-3 font-medium">Available Update</th>
                  <th className="px-4 py-3 font-medium">Policy</th>
                  <th className="px-4 py-3 font-medium text-right">Release Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {workloads.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-text-secondary">
                      No containers found. Add a Portainer source in the Sources tab and run a scan.
                    </td>
                  </tr>
                ) : (
                  workloads.map((w) => (
                    <tr key={w.id} className="hover:bg-bg-surface-raised/50">
                      <td className="px-4 py-3">
                        <div className="font-semibold text-text-primary">{w.name}</div>
                        {w.namespace && (
                          <div className="text-[11px] text-text-secondary">{w.namespace}</div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-text-secondary">
                        <div>{w.sourceName || '—'}</div>
                        <div className="text-[11px]">
                          {w.environmentName}
                          {w.physicalDeviceName ? ` · ${w.physicalDeviceName}` : ''}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-text-secondary">
                        {w.imageRepository}:{w.imageTag}
                      </td>
                      <td className="px-4 py-3">
                        {w.availableUpdate ? (
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-text-primary font-semibold">
                              {w.availableUpdate.targetTag}
                            </span>
                            <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-400 text-[10px] font-semibold">
                              {w.availableUpdate.updateType}
                            </span>
                          </div>
                        ) : (
                          <span className="text-emerald-400">Up to date</span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {isOperator ? (
                          <select
                            value={w.pinPolicy}
                            onChange={(e) =>
                              void handlePolicyChange(w.id, e.target.value as ContainerPinPolicy)
                            }
                            className="px-2 py-1 rounded bg-bg-base border border-border-subtle text-xs text-text-primary"
                          >
                            <option value="ALL_STABLE">All Stable</option>
                            <option value="MINOR_AND_PATCH">Minor &amp; Patch</option>
                            <option value="PATCH_ONLY">Patch Only</option>
                            <option value="IGNORED">Ignored</option>
                          </select>
                        ) : (
                          <span className="text-text-secondary">{w.pinPolicy}</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {w.availableUpdate && (
                          <button
                            onClick={() => setSelectedWorkload(w)}
                            className="px-2.5 py-1.5 rounded-lg bg-accent-primary/15 text-accent-primary hover:bg-accent-primary/25 inline-flex items-center gap-1.5 font-medium cursor-pointer"
                          >
                            <FileText className="w-3.5 h-3.5" />
                            What Changed
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: SOURCES (PORTAINER / K8S) */}
      {activeTab === 'sources' && (
        <div className="space-y-6">
          {isAdmin && (
            <form
              onSubmit={handleCreateSource}
              className="p-5 rounded-xl bg-bg-surface border border-border-subtle space-y-4"
            >
              <h2 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                <Plus className="w-4 h-4 text-accent-primary" />
                Add Portainer Source
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                <input
                  required
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="Name (e.g. Homelab Portainer)"
                  className="px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                />
                <input
                  required
                  type="url"
                  value={newUrl}
                  onChange={(e) => setNewUrl(e.target.value)}
                  placeholder="https://portainer.local:9443"
                  className="px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                />
                <input
                  type="password"
                  value={newApiKey}
                  onChange={(e) => setNewApiKey(e.target.value)}
                  placeholder="Portainer API Token (stored in Vault)"
                  className="px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                />
                <input
                  value={newCron}
                  onChange={(e) => setNewCron(e.target.value)}
                  placeholder="Cron (0 */6 * * *)"
                  className="px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary font-mono"
                />
              </div>
              <div className="flex items-center justify-between">
                <label className="inline-flex items-center gap-2 text-xs text-text-secondary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={newIncludeStopped}
                    onChange={(e) => setNewIncludeStopped(e.target.checked)}
                  />
                  <span>Include stopped containers</span>
                </label>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 cursor-pointer"
                >
                  Add Source
                </button>
              </div>
            </form>
          )}

          <div className="space-y-4">
            {sources.map((src) => (
              <div
                key={src.id}
                className="p-5 rounded-xl bg-bg-surface border border-border-subtle space-y-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <h3 className="text-base font-semibold text-text-primary">{src.name}</h3>
                      <span className="px-2 py-0.5 rounded bg-bg-base text-[11px] font-mono text-text-secondary">
                        {src.sourceType}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                          src.tlsStatus === 'TRUSTED'
                            ? 'bg-emerald-500/15 text-emerald-400'
                            : src.tlsStatus === 'UNTRUSTED_CERT'
                              ? 'bg-red-500/15 text-red-400'
                              : 'bg-bg-base text-text-secondary'
                        }`}
                      >
                        TLS: {src.tlsStatus}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-text-secondary mt-1">{src.baseUrl}</div>
                  </div>

                  <div className="flex items-center gap-2">
                    {isAdmin && (
                      <>
                        <button
                          onClick={() => openEditSource(src)}
                          className="px-3 py-1.5 rounded-lg bg-bg-base border border-border-subtle text-xs font-medium text-text-primary hover:bg-bg-surface-raised inline-flex items-center gap-1.5 cursor-pointer"
                          title="Edit source or rotate API token"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                          Edit
                        </button>
                        <button
                          disabled={busySourceId === src.id}
                          onClick={() => void handleTestSource(src.id)}
                          className="px-3 py-1.5 rounded-lg bg-bg-base border border-border-subtle text-xs font-medium text-text-primary hover:bg-bg-surface-raised cursor-pointer"
                        >
                          Test Connection
                        </button>
                      </>
                    )}
                    {isOperator && (
                      <button
                        disabled={busySourceId === src.id || src.tlsStatus === 'UNTRUSTED_CERT'}
                        onClick={() => void handleScanSource(src.id)}
                        className="px-3 py-1.5 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 disabled:opacity-40 cursor-pointer"
                      >
                        {busySourceId === src.id ? 'Scanning...' : 'Check Now'}
                      </button>
                    )}
                    {isAdmin && (
                      <button
                        onClick={() =>
                          void deleteContainerSource(apiClient, src.id).then(() => loadAll())
                        }
                        className="p-1.5 rounded-lg text-text-secondary hover:text-red-400 hover:bg-red-500/10 cursor-pointer"
                        title="Delete source"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                </div>

                {/* Fail-Closed Self-Signed Certificate Banner */}
                {src.tlsStatus === 'UNTRUSTED_CERT' && src.untrustedCertificate && (
                  <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 space-y-3">
                    <div className="flex items-start justify-between gap-4">
                      <div className="space-y-1">
                        <div className="text-xs font-semibold text-red-400 flex items-center gap-1.5">
                          <ShieldAlert className="w-4 h-4" />
                          Connection Blocked — Untrusted / Self-Signed TLS Certificate
                        </div>
                        <p className="text-xs text-text-secondary">
                          No credentials were sent. Review the certificate fingerprint below before
                          trusting.
                        </p>
                      </div>
                      {isAdmin ? (
                        <button
                          disabled={busySourceId === src.id}
                          onClick={() => void handleTrustCert(src)}
                          className="px-3.5 py-2 rounded-lg bg-red-500 text-white text-xs font-semibold hover:bg-red-600 inline-flex items-center gap-1.5 shrink-0 cursor-pointer"
                        >
                          <ShieldCheck className="w-4 h-4" />
                          Trust Certificate
                        </button>
                      ) : (
                        <span className="text-xs text-red-300 font-medium shrink-0">
                          Administrator approval required
                        </span>
                      )}
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono bg-bg-base/80 p-3 rounded-lg border border-border-subtle">
                      <div>
                        <span className="text-text-secondary">SHA-256: </span>
                        <span className="text-text-primary break-all">
                          {src.untrustedCertificate.sha256Fingerprint}
                        </span>
                      </div>
                      <div>
                        <span className="text-text-secondary">Subject: </span>
                        <span className="text-text-primary">
                          {src.untrustedCertificate.subjectDn}
                        </span>
                      </div>
                      <div>
                        <span className="text-text-secondary">Issuer: </span>
                        <span className="text-text-primary">
                          {src.untrustedCertificate.issuerDn}
                        </span>
                      </div>
                      {src.untrustedCertificate.sans && (
                        <div>
                          <span className="text-text-secondary">SANs: </span>
                          <span className="text-text-primary">{src.untrustedCertificate.sans}</span>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Discovered Environments & Device Linking */}
                {src.environments.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-text-secondary">
                      Discovered Environments
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      {src.environments.map((env) => (
                        <div
                          key={env.id}
                          className="p-3 rounded-lg bg-bg-base border border-border-subtle flex items-center justify-between gap-3 text-xs"
                        >
                          <div>
                            <div className="font-medium text-text-primary">
                              {env.name}{' '}
                              <span className="text-[10px] font-mono text-text-secondary">
                                ({env.environmentType})
                              </span>
                            </div>
                          </div>
                          {isAdmin ? (
                            <select
                              value={env.physicalDeviceId || ''}
                              onChange={(e) =>
                                void linkEnvironmentDevice(
                                  apiClient,
                                  src.id,
                                  env.id,
                                  e.target.value || null
                                ).then(() => loadAll())
                              }
                              className="px-2 py-1 rounded bg-bg-surface border border-border-subtle text-xs text-text-primary max-w-[200px]"
                            >
                              <option value="">Unlinked host device</option>
                              {devices.map((d) => (
                                <option key={d.id} value={d.id}>
                                  {d.displayName}
                                </option>
                              ))}
                            </select>
                          ) : (
                            <span className="text-text-secondary">
                              {env.physicalDeviceName || 'Unlinked'}
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 3: REGISTRIES & TRUSTED TLS CERTS (ADMIN ONLY) */}
      {activeTab === 'security' && isAdmin && (
        <div className="space-y-6">
          {/* Registry & GitHub/GitLab PAT Credentials */}
          <div className="p-5 rounded-xl bg-bg-surface border border-border-subtle space-y-4">
            <h2 className="text-sm font-semibold text-text-primary flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-accent-primary" />
              Registry &amp; Release Notes Credentials (Vault-Encrypted)
            </h2>
            <p className="text-xs text-text-secondary">
              Add credentials for private registries (e.g. <span className="font-mono">docker.io</span>
              , <span className="font-mono">ghcr.io</span>,{' '}
              <span className="font-mono">registry.local:5000</span>) or enter{' '}
              <span className="font-mono">github.com</span> /{' '}
              <span className="font-mono">gitlab.com</span> with a Personal Access Token to raise
              changelog API rate limits.
            </p>
            <form
              onSubmit={handleSaveRegistry}
              className="grid grid-cols-1 md:grid-cols-4 gap-3"
            >
              <input
                required
                value={regHost}
                onChange={(e) => setRegHost(e.target.value)}
                placeholder="Host (docker.io, github.com)"
                className="px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary font-mono"
              />
              <input
                value={regUser}
                onChange={(e) => setRegUser(e.target.value)}
                placeholder="Username (optional for PAT)"
                className="px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
              />
              <input
                required
                type="password"
                value={regSecret}
                onChange={(e) => setRegSecret(e.target.value)}
                placeholder="Password / Token"
                className="px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
              />
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 cursor-pointer"
              >
                Save Credential
              </button>
            </form>

            {registries.length > 0 && (
              <div className="divide-y divide-border-subtle border border-border-subtle rounded-lg">
                {registries.map((r) => (
                  <div
                    key={r.id}
                    className="px-4 py-2.5 flex items-center justify-between text-xs"
                  >
                    <div>
                      <span className="font-mono font-semibold text-text-primary">
                        {r.registryHost}
                      </span>
                      {r.username && (
                        <span className="ml-2 text-text-secondary">({r.username})</span>
                      )}
                    </div>
                    <button
                      onClick={() =>
                        void deleteRegistryCredential(apiClient, r.id).then(() => loadAll())
                      }
                      className="text-text-secondary hover:text-red-400 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Trusted Self-Signed TLS Certificates */}
          <div className="p-5 rounded-xl bg-bg-surface border border-border-subtle space-y-4">
            <h2 className="text-sm font-semibold text-text-primary flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Admin-Trusted TLS Certificates
            </h2>
            {trustedCerts.length === 0 ? (
              <p className="text-xs text-text-secondary">
                No self-signed TLS certificates have been pinned yet.
              </p>
            ) : (
              <div className="divide-y divide-border-subtle border border-border-subtle rounded-lg">
                {trustedCerts.map((c) => (
                  <div
                    key={c.id}
                    className="p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="font-mono font-semibold text-text-primary">
                        {c.host}:{c.port}
                      </div>
                      <div className="font-mono text-[11px] text-text-secondary break-all">
                        SHA-256: {c.sha256Fingerprint}
                      </div>
                      <div className="text-[11px] text-text-secondary">
                        Trusted by {c.trustedBy} on {new Date(c.trustedAt).toLocaleString()}
                      </div>
                    </div>
                    <button
                      onClick={() =>
                        void revokeTrustedTlsCert(apiClient, c.id).then(() => loadAll())
                      }
                      className="px-3 py-1.5 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 hover:bg-red-500/20 text-xs font-medium cursor-pointer"
                    >
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      <ChangelogDrawer
        workload={selectedWorkload}
        onClose={() => setSelectedWorkload(null)}
        isAdmin={isAdmin}
        apiClient={apiClient}
        onRepoOverrideSaved={() => void loadAll()}
      />

      {wizardOpen && (
        <PortainerSetupWizard
          key={wizardCandidate ? `${wizardCandidate.ipAddress}:${wizardCandidate.port}` : 'manual'}
          open={wizardOpen}
          initialCandidate={wizardCandidate}
          devices={devices}
          apiClient={apiClient}
          onClose={() => setWizardOpen(false)}
          onCompleted={() => {
            setActiveTab('updates')
            void loadAll()
            void runAutoDetect()
          }}
        />
      )}

      {editingSource && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-xs p-4">
          <div className="w-full max-w-lg rounded-2xl bg-bg-surface border border-border-subtle shadow-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-border-subtle flex items-center justify-between">
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-accent-primary" />
                <h2 className="text-sm font-semibold text-text-primary">
                  Edit Source / Rotate Token
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setEditingSource(null)}
                className="p-1 rounded-lg text-text-secondary hover:text-text-primary cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveEditSource} className="p-5 space-y-4">
              <div className="space-y-1">
                <label htmlFor="edit-src-name" className="text-xs font-medium text-text-secondary">
                  Source Name
                </label>
                <input
                  id="edit-src-name"
                  required
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="edit-src-url" className="text-xs font-medium text-text-secondary">
                  Portainer URL
                </label>
                <input
                  id="edit-src-url"
                  required
                  type="url"
                  value={editUrl}
                  onChange={(e) => setEditUrl(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary font-mono"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="edit-src-token" className="text-xs font-medium text-text-secondary">
                  New Portainer API Token (leave blank to keep current)
                </label>
                <input
                  id="edit-src-token"
                  type="password"
                  value={editApiKey}
                  onChange={(e) => setEditApiKey(e.target.value)}
                  placeholder="ptr_... (leave empty to keep existing token)"
                  className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary font-mono"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="edit-src-cron" className="text-xs font-medium text-text-secondary">
                  Scan Schedule (Cron)
                </label>
                <input
                  id="edit-src-cron"
                  value={editCron}
                  onChange={(e) => setEditCron(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary font-mono"
                />
              </div>

              <div className="flex flex-wrap gap-4">
                <label className="inline-flex items-center gap-2 text-xs text-text-secondary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editEnabled}
                    onChange={(e) => setEditEnabled(e.target.checked)}
                  />
                  <span>Scheduled scans enabled</span>
                </label>
                <label className="inline-flex items-center gap-2 text-xs text-text-secondary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editIncludeStopped}
                    onChange={(e) => setEditIncludeStopped(e.target.checked)}
                  />
                  <span>Include stopped containers</span>
                </label>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setEditingSource(null)}
                  className="px-4 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-secondary hover:text-text-primary cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingEdit}
                  className="px-4 py-2 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 disabled:opacity-50 cursor-pointer"
                >
                  {savingEdit ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
