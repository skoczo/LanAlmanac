import React, { useEffect, useState } from 'react'
import { useAuth } from '../lib/auth/auth-context'
import { useVault } from '../lib/vault/vault-context'
import { Lock, Unlock, Eye, EyeOff, ShieldCheck, ShieldAlert } from 'lucide-react'

interface Device {
  id: string
  displayName: string
  credentials: Array<{
    id: string
    label: string
    credentialType: string
    username: string
    port: number
  }>
}

export const Vault: React.FC = () => {
  const { apiClient } = useAuth()
  const { initialized, sealed, setShowUnsealModal, refreshStatus } = useVault()

  const [devices, setDevices] = useState<Device[]>([])
  const [revealedCreds, setRevealedCreds] = useState<Record<string, string>>({})

  const [initError, setInitError] = useState<string | null>(null)
  const [password, setPassword] = useState('')

  useEffect(() => {
    void refreshStatus()
    apiClient<Device[]>('/api/devices')
      .then(setDevices)
      .catch(console.error)
  }, [apiClient, refreshStatus])

  const handleInit = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await apiClient('/api/vault/init', {
        method: 'POST',
        body: JSON.stringify({ password })
      })
      await refreshStatus()
      setInitError(null)
      setPassword('')
    } catch (err: unknown) {
      setInitError(err instanceof Error ? err.message : 'Initialization failed')
    }
  }

  const handleLock = async () => {
    try {
      await apiClient('/api/vault/lock', { method: 'POST' })
      await refreshStatus()
      setRevealedCreds({})
    } catch (err) {
      console.error(err)
    }
  }

  const toggleRevealCred = async (id: string) => {
    if (revealedCreds[id] !== undefined) {
      const newCreds = { ...revealedCreds }
      delete newCreds[id]
      setRevealedCreds(newCreds)
      return
    }

    if (sealed) {
      setShowUnsealModal(true)
      return
    }

    try {
      const res = await apiClient<{ secret: string }>(`/api/credentials/${id}/reveal`)
      setRevealedCreds(prev => ({ ...prev, [id]: res.secret }))
    } catch (e: unknown) {
      console.error('Reveal failed', e)
      const msg = e instanceof Error ? e.message : String(e)
      if (msg.includes('sealed') || msg.includes('Unauthorized') || msg.includes('FORBIDDEN')) {
        setShowUnsealModal(true)
      }
    }
  }

  const credentials = devices.flatMap((d) =>
    (d.credentials || []).map((c) => ({
      ...c,
      deviceName: d.displayName,
      deviceId: d.id
    }))
  )

  if (!initialized) {
    return (
      <div className="min-h-[380px] flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-bg-surface border border-border-subtle rounded-lg p-6">
          <div className="space-y-1 mb-5">
            <h2 className="text-base font-semibold text-text-primary">Initialize Vault</h2>
            <p className="text-xs text-text-secondary">Enter a master password to initialize envelope encryption.</p>
          </div>
          {initError && (
            <div className="mb-4 p-2.5 rounded-md bg-red-500/10 border border-red-500/20 text-xs text-red-400 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              {initError}
            </div>
          )}
          <form onSubmit={handleInit} className="space-y-4">
            <div>
              <label htmlFor="vault-init-password" className="block text-xs font-medium text-text-secondary mb-1.5">
                Master Password
              </label>
              <input
                id="vault-init-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3 py-2 bg-bg-base border border-border-subtle rounded-md text-xs text-text-primary focus:outline-none focus:border-accent-primary"
                placeholder="Enter new vault password"
                autoFocus
              />
            </div>
            <button
              type="submit"
              disabled={!password}
              className="w-full bg-accent-primary hover:bg-blue-600 text-white font-medium py-2 rounded-md transition-colors text-xs cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Initialize Vault
            </button>
          </form>
        </div>
      </div>
    )
  }

  if (sealed) {
    return (
      <div className="min-h-[380px] flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-bg-surface border border-border-subtle rounded-lg p-6 text-center">
          <div className="inline-flex p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 mb-3">
            <Lock className="w-5 h-5" />
          </div>
          <h2 className="text-base font-semibold text-text-primary mb-1">Vault Sealed</h2>
          <p className="text-xs text-text-secondary mb-5">Your credentials are cryptographically sealed.</p>
          <button
            onClick={() => setShowUnsealModal(true)}
            className="w-full bg-accent-primary hover:bg-blue-600 text-white font-medium py-2 rounded-md transition-colors text-xs flex justify-center items-center gap-2 cursor-pointer"
          >
            <Unlock className="w-3.5 h-3.5" />
            Unseal Vault
          </button>
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-3 w-full max-w-[1680px]">
      {/* Compact Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-base font-semibold text-text-primary tracking-tight">Credential Vault</h1>
          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-medium">
            <ShieldCheck className="w-3.5 h-3.5" /> Unsealed · {credentials.length} keys
          </span>
        </div>
        <button
          onClick={() => void handleLock()}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-red-500/10 border border-red-500/20 text-red-400 hover:bg-red-500/20 transition-colors text-xs font-medium cursor-pointer"
        >
          <Lock className="w-3.5 h-3.5" />
          Seal Vault
        </button>
      </div>

      {credentials.length === 0 ? (
        <div className="p-10 text-center border border-dashed border-border-subtle rounded-lg bg-bg-surface">
          <p className="text-text-secondary text-xs">No credentials stored in vault.</p>
        </div>
      ) : (
        <div className="bg-bg-surface border border-border-subtle rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-border-subtle bg-[#0c0c0e] text-[11px] uppercase tracking-wider font-medium text-text-muted">
                  <th className="py-2 px-4">Label</th>
                  <th className="py-2 px-4">Device</th>
                  <th className="py-2 px-4">Type</th>
                  <th className="py-2 px-4">Username</th>
                  <th className="py-2 px-4">Secret Payload</th>
                  <th className="py-2 px-4 text-right">Reveal</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle/70">
                {credentials.map((cred) => (
                  <tr key={cred.id} className="hover:bg-bg-surface-raised/60 transition-colors">
                    <td className="py-2 px-4 font-medium text-text-primary whitespace-nowrap">{cred.label}</td>
                    <td className="py-2 px-4 text-text-secondary whitespace-nowrap">{cred.deviceName}</td>
                    <td className="py-2 px-4 whitespace-nowrap">
                      <span className="px-1.5 py-0.5 rounded bg-bg-surface-raised border border-border-subtle text-text-secondary text-[11px] font-mono">
                        {cred.credentialType}
                      </span>
                    </td>
                    <td className="py-2 px-4 font-mono text-text-primary whitespace-nowrap">{cred.username || '—'}</td>
                    <td className="py-2 px-4 font-mono text-text-secondary whitespace-nowrap">
                      {revealedCreds[cred.id] !== undefined ? (
                        <span className="text-text-primary">{revealedCreds[cred.id]}</span>
                      ) : (
                        <span className="text-text-muted">••••••••••••••••</span>
                      )}
                    </td>
                    <td className="py-2 px-4 text-right whitespace-nowrap">
                      <button
                        onClick={() => void toggleRevealCred(cred.id)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-bg-surface-raised border border-border-subtle hover:border-zinc-600 text-text-secondary hover:text-text-primary cursor-pointer transition-colors"
                      >
                        {revealedCreds[cred.id] !== undefined ? (
                          <>
                            <EyeOff className="w-3.5 h-3.5" /> Hide
                          </>
                        ) : (
                          <>
                            <Eye className="w-3.5 h-3.5" /> Reveal
                          </>
                        )}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
