import React, { useState, useEffect } from 'react'
import { useAuth } from '../lib/auth/auth-context'
import { KeyRound, Network, User } from 'lucide-react'
import { useNavigate } from '@tanstack/react-router'

export const Login: React.FC = () => {
  const { login, isOidcEnabled, oidcLogin, isAuthenticated } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const navigate = useNavigate()

  useEffect(() => {
    if (isAuthenticated) {
      void navigate({ to: '/', replace: true })
    }
  }, [isAuthenticated, navigate])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setIsSubmitting(true)

    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ username, password }),
      })

      if (!response.ok) {
        const errorData = await response.json().catch(() => null)
        throw new Error(
          errorData?.error ||
          (response.status === 401
            ? 'Invalid username or password'
            : 'Server error. Please try again later.')
        )
      }

      const data = await response.json()
      login(data.token, data.username, data.roles, data.mustChangePassword)
      void navigate({ to: '/', replace: true })
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Something went wrong')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <div className="min-h-dvh bg-bg-base flex items-center justify-center p-4 sm:p-6 pt-[max(1rem,env(safe-area-inset-top))] pb-[max(1rem,env(safe-area-inset-bottom))]">
      <div className="w-full max-w-sm bg-bg-surface border border-border-subtle rounded-lg p-6">
        <div className="flex items-center gap-2.5 mb-5">
          <div className="w-8 h-8 rounded-md bg-accent-primary flex items-center justify-center text-white">
            <Network className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-text-primary leading-tight">LanAlmanac</h1>
            <p className="text-xs text-text-secondary">Sign in to manage your network</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 px-3 py-2 rounded-md bg-red-500/10 border border-red-500/25 text-xs text-red-400">
            {error}
          </div>
        )}

        {isOidcEnabled && (
          <div className="mb-4">
            <button
              type="button"
              onClick={() => oidcLogin()}
              className="w-full bg-bg-surface-raised border border-border-subtle hover:border-zinc-500 text-text-primary font-medium py-2 rounded-md transition-colors text-xs flex justify-center items-center gap-2 cursor-pointer"
            >
              Sign In with SSO
            </button>
            <div className="relative my-4">
              <div className="absolute inset-0 flex items-center">
                <div className="w-full border-t border-border-subtle" />
              </div>
              <div className="relative flex justify-center text-[11px]">
                <span className="bg-bg-surface px-2 text-text-muted">Or continue with local account</span>
              </div>
            </div>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div className="space-y-1">
            <label htmlFor="login-username" className="text-xs font-medium text-text-secondary block">
              Username
            </label>
            <div className="relative">
              <User className="w-3.5 h-3.5 text-text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="login-username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoFocus
                className="w-full bg-bg-base border border-border-subtle rounded-md py-2 pl-9 pr-3 text-text-primary text-xs placeholder:text-text-muted focus:outline-none focus:border-accent-primary transition-colors"
                placeholder="Enter username"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="login-password" className="text-xs font-medium text-text-secondary block">
              Password
            </label>
            <div className="relative">
              <KeyRound className="w-3.5 h-3.5 text-text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="login-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full bg-bg-base border border-border-subtle rounded-md py-2 pl-9 pr-3 text-text-primary text-xs placeholder:text-text-muted focus:outline-none focus:border-accent-primary transition-colors"
                placeholder="Enter password"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={isSubmitting}
            className="w-full bg-accent-primary hover:bg-blue-600 text-white font-medium py-2 rounded-md transition-colors disabled:opacity-50 disabled:pointer-events-none text-xs flex justify-center items-center gap-2 mt-2 cursor-pointer"
          >
            {isSubmitting ? (
              <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
            ) : (
              'Sign In'
            )}
          </button>
        </form>

        <div className="text-center mt-5 pt-4 border-t border-border-subtle text-[11px] text-text-muted">
          Argon2id &amp; AES-256-GCM Envelope Encryption
        </div>
      </div>
    </div>
  )
}
