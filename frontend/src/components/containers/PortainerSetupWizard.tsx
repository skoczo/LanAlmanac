import React, { useState } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  KeyRound,
  Loader2,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react'
import {
  ApiFetch,
  DiscoveredPortainerCandidateDto,
  PeerCertificateInfoDto,
  ScanSummaryDto,
  createContainerSource,
  inspectTlsCertificate,
  linkEnvironmentDevice,
  listContainerSources,
  testContainerSource,
  triggerSourceScan,
  trustTlsCertificate,
} from '../../lib/api/containers'

interface DeviceOption {
  id: string
  displayName: string
}

interface PortainerSetupWizardProps {
  open: boolean
  initialCandidate?: DiscoveredPortainerCandidateDto | null
  devices: DeviceOption[]
  apiClient: ApiFetch
  onClose: () => void
  onCompleted: () => void
}

const CRON_PRESETS = [
  { label: 'Every 6 hours (Recommended)', value: '0 */6 * * *' },
  { label: 'Every hour', value: '0 * * * *' },
  { label: 'Daily at 03:00 UTC', value: '0 3 * * *' },
]

export const PortainerSetupWizard: React.FC<PortainerSetupWizardProps> = ({
  open,
  initialCandidate,
  devices,
  apiClient,
  onClose,
  onCompleted,
}) => {
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1)

  // Step 1: Endpoint & TLS
  const [name, setName] = useState(
    initialCandidate ? `Portainer (${initialCandidate.deviceName})` : ''
  )
  const [baseUrl, setBaseUrl] = useState(initialCandidate?.suggestedUrl ?? '')
  const [peerCert, setPeerCert] = useState<PeerCertificateInfoDto | null>(
    initialCandidate?.untrustedCertificate ?? null
  )
  const [tlsVerified, setTlsVerified] = useState(
    initialCandidate
      ? initialCandidate.tlsStatus === 'TRUSTED' ||
          initialCandidate.suggestedUrl.startsWith('http://')
      : false
  )

  // Step 2: Credentials & Schedule
  const [apiKey, setApiKey] = useState('')
  const [cronSchedule, setCronSchedule] = useState('0 */6 * * *')
  const [includeStopped, setIncludeStopped] = useState(false)
  const [linkedDeviceId, setLinkedDeviceId] = useState(initialCandidate?.physicalDeviceId ?? '')

  // Step 3/4: Execution & Result
  const [busy, setBusy] = useState(false)
  const [statusMessage, setStatusMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [scanSummary, setScanSummary] = useState<ScanSummaryDto | null>(null)

  if (!open) return null

  const isHttps = baseUrl.trim().toLowerCase().startsWith('https://')

  const handleInspectTls = async () => {
    setError(null)
    setStatusMessage(null)
    const trimmed = baseUrl.trim()
    if (!trimmed) {
      setError('Please enter a Portainer URL first.')
      return
    }
    if (!isHttps) {
      setTlsVerified(true)
      setPeerCert(null)
      setStep(2)
      return
    }
    setBusy(true)
    try {
      const info = await inspectTlsCertificate(apiClient, trimmed)
      setPeerCert(info)
      if (info.trustedBySystemCa || info.trustedByPin) {
        setTlsVerified(true)
        setStatusMessage('TLS certificate is trusted.')
        setStep(2)
      } else {
        setTlsVerified(false)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to inspect TLS certificate')
    } finally {
      setBusy(false)
    }
  }

  const handleTrustCertificate = async () => {
    if (!peerCert) return
    setBusy(true)
    setError(null)
    try {
      await trustTlsCertificate(apiClient, baseUrl.trim(), peerCert.sha256Fingerprint)
      setPeerCert({ ...peerCert, trustedByPin: true })
      setTlsVerified(true)
      setStatusMessage('Self-signed certificate added to admin-trusted certificates.')
      setStep(2)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to trust certificate')
    } finally {
      setBusy(false)
    }
  }

  const handleCreateAndScan = async () => {
    setBusy(true)
    setError(null)
    setStep(3)
    try {
      setStatusMessage('Saving Portainer source and encrypting API token in Vault...')
      const created = await createContainerSource(apiClient, {
        name: name.trim() || 'Portainer',
        sourceType: 'PORTAINER',
        baseUrl: baseUrl.trim(),
        apiKey: apiKey.trim() || undefined,
        cronSchedule: cronSchedule.trim() || '0 */6 * * *',
        includeStopped,
      })

      setStatusMessage('Testing authenticated connection to Portainer...')
      const testRes = await testContainerSource(apiClient, created.id)
      if (!testRes.ok) {
        throw new Error(testRes.message || 'Portainer connection test failed')
      }

      setStatusMessage('Scanning environments, container images, and upstream changelogs...')
      const summary = await triggerSourceScan(apiClient, created.id)
      setScanSummary(summary)

      if (linkedDeviceId) {
        setStatusMessage('Linking discovered Portainer environment to host device...')
        const allSources = await listContainerSources(apiClient)
        const saved = allSources.find((s) => s.id === created.id)
        if (saved && saved.environments.length === 1) {
          await linkEnvironmentDevice(apiClient, created.id, saved.environments[0].id, linkedDeviceId)
        }
      }

      setStatusMessage(null)
      setStep(4)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Setup failed')
      setStep(2)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-xs p-4">
      <div className="w-full max-w-2xl rounded-2xl bg-bg-surface border border-border-subtle shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-border-subtle flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Sparkles className="w-5 h-5 text-accent-primary" />
            <div>
              <h2 className="text-base font-semibold text-text-primary">
                Portainer Setup Wizard
              </h2>
              <p className="text-xs text-text-secondary">
                Step {step} of 4 &middot;{' '}
                {step === 1
                  ? 'Endpoint & TLS Security'
                  : step === 2
                    ? 'Credentials & Schedule'
                    : step === 3
                      ? 'Verifying & Scanning'
                      : 'Ready'}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Step Progress Bar */}
        <div className="grid grid-cols-4 gap-1 px-6 pt-4">
          {[1, 2, 3, 4].map((s) => (
            <div
              key={s}
              className={`h-1.5 rounded-full transition-colors ${
                s <= step ? 'bg-accent-primary' : 'bg-bg-base'
              }`}
            />
          ))}
        </div>

        {/* Body */}
        <div className="p-6 space-y-5">
          {error && (
            <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-400 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              {error}
            </div>
          )}

          {/* STEP 1: ENDPOINT & TLS */}
          {step === 1 && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="wizard-source-name" className="text-xs font-medium text-text-secondary">
                    Source Name
                  </label>
                  <input
                    id="wizard-source-name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Homelab Portainer"
                    className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="wizard-portainer-url" className="text-xs font-medium text-text-secondary">
                    Portainer URL
                  </label>
                  <input
                    id="wizard-portainer-url"
                    type="url"
                    value={baseUrl}
                    onChange={(e) => {
                      setBaseUrl(e.target.value)
                      setTlsVerified(false)
                      setPeerCert(null)
                    }}
                    placeholder="https://192.168.1.50:9443"
                    className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary font-mono"
                  />
                </div>
              </div>

              {peerCert && !peerCert.trustedBySystemCa && !peerCert.trustedByPin && (
                <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="text-xs font-semibold text-red-400 flex items-center gap-1.5">
                        <ShieldAlert className="w-4 h-4" />
                        Self-Signed / Untrusted Certificate Blocked
                      </div>
                      <p className="text-xs text-text-secondary">
                        Connection is blocked by default. Verify the SHA-256 fingerprint below and
                        click <strong>Trust Certificate &amp; Continue</strong> to pin it.
                      </p>
                    </div>
                  </div>
                  <div className="space-y-1.5 text-[11px] font-mono bg-bg-base p-3 rounded-lg border border-border-subtle">
                    <div>
                      <span className="text-text-secondary">SHA-256: </span>
                      <span className="text-text-primary break-all">
                        {peerCert.sha256Fingerprint}
                      </span>
                    </div>
                    <div>
                      <span className="text-text-secondary">Subject: </span>
                      <span className="text-text-primary">{peerCert.subjectDn}</span>
                    </div>
                    <div>
                      <span className="text-text-secondary">Issuer: </span>
                      <span className="text-text-primary">{peerCert.issuerDn}</span>
                    </div>
                    {peerCert.sans && (
                      <div>
                        <span className="text-text-secondary">SANs: </span>
                        <span className="text-text-primary">{peerCert.sans}</span>
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleTrustCertificate()}
                    className="w-full py-2 rounded-lg bg-red-500 hover:bg-red-600 text-white text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <ShieldCheck className="w-4 h-4" />
                    {busy ? 'Trusting...' : 'Trust Certificate & Continue'}
                  </button>
                </div>
              )}

              {tlsVerified && isHttps && (
                <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4" />
                  TLS certificate verified and trusted for this endpoint.
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-secondary hover:text-text-primary cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={busy || !baseUrl.trim()}
                  onClick={() => void handleInspectTls()}
                  className="px-4 py-2 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  {busy ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <>
                      {isHttps && !tlsVerified ? 'Verify TLS & Continue' : 'Next'}
                      <ArrowRight className="w-3.5 h-3.5" />
                    </>
                  )}
                </button>
              </div>
            </div>
          )}

          {/* STEP 2: CREDENTIALS & SCHEDULE */}
          {step === 2 && (
            <div className="space-y-4">
              <div className="space-y-1">
                <label
                  htmlFor="wizard-api-token"
                  className="text-xs font-medium text-text-secondary flex items-center gap-1.5"
                >
                  <KeyRound className="w-3.5 h-3.5 text-accent-primary" />
                  Portainer API Access Token
                </label>
                <input
                  id="wizard-api-token"
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="ptr_..."
                  className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary font-mono"
                />
                <p className="text-[11px] text-text-secondary">
                  In Portainer, go to <strong>My Account &rarr; Access Tokens &rarr; Add access token</strong>.
                  Stored encrypted with AES-256-GCM in Credential Vault.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="wizard-scan-schedule" className="text-xs font-medium text-text-secondary">
                    Scan Schedule
                  </label>
                  <select
                    id="wizard-scan-schedule"
                    value={
                      CRON_PRESETS.some((p) => p.value === cronSchedule)
                        ? cronSchedule
                        : 'custom'
                    }
                    onChange={(e) => {
                      if (e.target.value !== 'custom') setCronSchedule(e.target.value)
                    }}
                    className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                  >
                    {CRON_PRESETS.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                    <option value="custom">Custom Cron</option>
                  </select>
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="wizard-host-device"
                    className="text-xs font-medium text-text-secondary flex items-center gap-1.5"
                  >
                    <Server className="w-3.5 h-3.5" />
                    Link to Host Device (Optional)
                  </label>
                  <select
                    id="wizard-host-device"
                    value={linkedDeviceId}
                    onChange={(e) => setLinkedDeviceId(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-primary"
                  >
                    <option value="">Do not link yet</option>
                    {devices.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.displayName}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-xs text-text-secondary cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeStopped}
                  onChange={(e) => setIncludeStopped(e.target.checked)}
                />
                <span>Include stopped / exited containers in update checks</span>
              </label>

              <div className="flex justify-between pt-2">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="px-4 py-2 rounded-lg bg-bg-base border border-border-subtle text-xs text-text-secondary hover:text-text-primary inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  Back
                </button>
                <button
                  type="button"
                  disabled={busy || !apiKey.trim()}
                  onClick={() => void handleCreateAndScan()}
                  className="px-4 py-2 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  Connect &amp; Scan Now
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* STEP 3: VERIFYING & SCANNING */}
          {step === 3 && (
            <div className="py-10 flex flex-col items-center justify-center text-center space-y-3">
              <Loader2 className="w-8 h-8 text-accent-primary animate-spin" />
              <div className="text-sm font-semibold text-text-primary">
                Connecting &amp; Discovering Containers...
              </div>
              <p className="text-xs text-text-secondary">{statusMessage}</p>
            </div>
          )}

          {/* STEP 4: COMPLETE */}
          {step === 4 && (
            <div className="space-y-5">
              <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-start gap-3">
                <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <div className="text-sm font-semibold text-emerald-300">
                    Portainer Source Configured Successfully
                  </div>
                  <p className="text-xs text-text-secondary mt-1">
                    {scanSummary
                      ? `Discovered ${scanSummary.environmentsDiscovered} environment(s), scanned ${scanSummary.workloadsScanned} container(s), and found ${scanSummary.updatesFound} available image update(s).`
                      : 'Portainer source added and ready.'}
                  </p>
                </div>
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => {
                    onCompleted()
                    onClose()
                  }}
                  className="px-5 py-2 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 cursor-pointer"
                >
                  View Container Updates
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
