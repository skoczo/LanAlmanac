import React, { useState } from 'react'
import { ExternalLink, FileText, X, Link2 } from 'lucide-react'
import {
  ContainerWorkloadDto,
  upsertRepoOverride,
  ApiFetch,
} from '../../lib/api/containers'

interface ChangelogDrawerProps {
  workload: ContainerWorkloadDto | null
  onClose: () => void
  isAdmin: boolean
  apiClient: ApiFetch
  onRepoOverrideSaved?: () => void
}

export const ChangelogDrawer: React.FC<ChangelogDrawerProps> = ({
  workload,
  onClose,
  isAdmin,
  apiClient,
  onRepoOverrideSaved,
}) => {
  const [repoUrlInput, setRepoUrlInput] = useState('')
  const [savingRepo, setSavingRepo] = useState(false)
  const [repoMessage, setRepoMessage] = useState<string | null>(null)

  if (!workload || !workload.availableUpdate) return null
  const update = workload.availableUpdate

  const badgeClass =
    update.updateType === 'MAJOR'
      ? 'bg-red-500/15 text-red-400 border-red-500/30'
      : update.updateType === 'MINOR'
        ? 'bg-amber-500/15 text-amber-400 border-amber-500/30'
        : update.updateType === 'PATCH'
          ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
          : 'bg-sky-500/15 text-sky-400 border-sky-500/30'

  const handleSaveRepoOverride = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!repoUrlInput.trim()) return
    setSavingRepo(true)
    setRepoMessage(null)
    try {
      await upsertRepoOverride(apiClient, workload.imageRepository, repoUrlInput.trim())
      setRepoMessage('Repository override saved. Re-scan the source to fetch release notes.')
      setRepoUrlInput('')
      onRepoOverrideSaved?.()
    } catch (err) {
      setRepoMessage(err instanceof Error ? err.message : 'Failed to save override')
    } finally {
      setSavingRepo(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="w-full max-w-2xl bg-bg-surface border-l border-border-subtle h-full flex flex-col shadow-2xl">
        <div className="p-5 border-b border-border-subtle flex items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <FileText className="w-5 h-5 text-accent-primary shrink-0" />
              <h2 className="text-lg font-semibold text-text-primary truncate">{workload.name}</h2>
              <span
                className={`px-2 py-0.5 text-xs font-semibold rounded border ${badgeClass}`}
              >
                {update.updateType}
              </span>
            </div>
            <p className="text-xs text-text-secondary font-mono mt-1 truncate">
              {workload.imageRepository}: {update.currentTag} &rarr; {update.targetTag}
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-bg-surface-raised text-text-secondary hover:text-text-primary cursor-pointer"
            aria-label="Close changelog"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-bg-base border border-border-subtle">
              <div className="text-text-secondary mb-1">Current Version</div>
              <div className="font-mono text-text-primary">
                {update.currentVersion || update.currentTag}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-bg-base border border-border-subtle">
              <div className="text-text-secondary mb-1">Available Version</div>
              <div className="font-mono text-accent-primary font-semibold">
                {update.targetVersion || update.targetTag}
              </div>
            </div>
          </div>

          {update.changelogUrl && (
            <a
              href={update.changelogUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-2 text-xs font-medium text-accent-primary hover:underline"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Open upstream release / compare page
            </a>
          )}

          {update.releaseNotesMarkdown ? (
            <div className="p-4 rounded-xl bg-bg-base border border-border-subtle">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary mb-3">
                What Was Fixed / Added
              </h3>
              <pre className="whitespace-pre-wrap break-words font-sans text-sm text-text-primary leading-relaxed">
                {update.releaseNotesMarkdown}
              </pre>
            </div>
          ) : (
            <div className="p-4 rounded-xl bg-bg-base border border-border-subtle text-sm text-text-secondary">
              No structured release notes were found automatically for this image.
              {update.repoUrl
                ? ' Check the upstream compare link above for commit history.'
                : ' This image does not expose an OCI source repository label.'}
            </div>
          )}

          {isAdmin && (
            <form
              onSubmit={handleSaveRepoOverride}
              className="p-4 rounded-xl bg-bg-base border border-border-subtle space-y-2"
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-text-primary">
                <Link2 className="w-3.5 h-3.5 text-accent-primary" />
                Manual GitHub / GitLab Repository Override
              </div>
              <p className="text-xs text-text-secondary">
                Map <span className="font-mono">{workload.imageRepository}</span> to its upstream
                repository to fetch release notes on future scans.
              </p>
              <div className="flex gap-2">
                <input
                  type="url"
                  value={repoUrlInput}
                  onChange={(e) => setRepoUrlInput(e.target.value)}
                  placeholder="https://github.com/owner/repo"
                  className="flex-1 px-3 py-1.5 rounded-lg bg-bg-surface border border-border-subtle text-xs text-text-primary"
                />
                <button
                  type="submit"
                  disabled={savingRepo}
                  className="px-3 py-1.5 rounded-lg bg-accent-primary text-white text-xs font-semibold hover:opacity-90 disabled:opacity-50 cursor-pointer"
                >
                  {savingRepo ? 'Saving...' : 'Save'}
                </button>
              </div>
              {repoMessage && <p className="text-xs text-accent-primary">{repoMessage}</p>}
            </form>
          )}
        </div>
      </div>
    </div>
  )
}
