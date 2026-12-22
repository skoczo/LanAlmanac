import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { AuthProvider, useAuth } from '../lib/auth/auth-context'
import { useEffect, useState } from 'react'

const TestConsumer = ({
  url,
  onResult,
}: {
  url: string
  onResult: (err: string | null) => void
}) => {
  const { apiClient } = useAuth()
  const [done, setDone] = useState(false)

  useEffect(() => {
    apiClient(url, { method: 'POST', body: JSON.stringify({ password: 'bad' }) })
      .then(() => {
        onResult(null)
        setDone(true)
      })
      .catch((e: unknown) => {
        onResult(e instanceof Error ? e.message : String(e))
        setDone(true)
      })
  }, [apiClient, url, onResult])

  return <div>{done ? 'done' : 'pending'}</div>
}

describe('AuthProvider apiClient 401 handling', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    sessionStorage.clear()
    sessionStorage.setItem('gnm_token', 'fake-jwt-token')
    sessionStorage.setItem('gnm_username', 'admin')
    sessionStorage.setItem('gnm_roles', JSON.stringify(['gnm-admin']))
  })

  it('does not log out on 401 from /api/vault/unseal', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const target = typeof input === 'string' ? input : input.toString()
      if (target.includes('/api/settings/public/oidc')) {
        return new Response(JSON.stringify({ enabled: 'false' }), { status: 200 })
      }
      return new Response(JSON.stringify({ error: 'Invalid server passcode' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
    })

    const onResult = vi.fn()
    render(
      <AuthProvider>
        <TestConsumer url="/api/vault/unseal" onResult={onResult} />
      </AuthProvider>
    )

    await waitFor(() => {
      expect(screen.getByText('done')).toBeInTheDocument()
    })

    expect(onResult).toHaveBeenCalledWith('Invalid server passcode')
    expect(sessionStorage.getItem('gnm_token')).toBe('fake-jwt-token')
  })

  it('logs out on 401 from non-vault endpoints', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const target = typeof input === 'string' ? input : input.toString()
      if (target.includes('/api/settings/public/oidc')) {
        return new Response(JSON.stringify({ enabled: 'false' }), { status: 200 })
      }
      return new Response('Unauthorized', { status: 401 })
    })

    const onResult = vi.fn()
    render(
      <AuthProvider>
        <TestConsumer url="/api/devices" onResult={onResult} />
      </AuthProvider>
    )

    await waitFor(() => {
      expect(screen.getByText('done')).toBeInTheDocument()
    })

    expect(onResult).toHaveBeenCalledWith('Unauthorized. Redirecting to login.')
    expect(sessionStorage.getItem('gnm_token')).toBeNull()
  })
})
