import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, act, fireEvent } from '@testing-library/react'
import { AuthProvider, useAuth } from '../lib/auth/auth-context'
import { ErrorBoundary } from '../components/ErrorBoundary'
import { stripOsc52Sequences } from '../components/Terminal'

const AuthProbe = () => {
  const { isAuthenticated, token, user, login, logout } = useAuth()
  return (
    <div>
      <span data-testid="auth-state">{isAuthenticated ? 'yes' : 'no'}</span>
      <span data-testid="auth-token">{token ?? ''}</span>
      <span data-testid="auth-user">{user?.username ?? ''}</span>
      <button onClick={() => login('jwt-secret-token', 'alice', ['gnm-operator'])}>
        Do Login
      </button>
      <button onClick={() => void logout()}>Do Logout</button>
    </div>
  )
}

const CrashingChild = () => {
  throw new Error('Boom component crash')
}

describe('Frontend Security & Resilience Guards', () => {
  beforeEach(() => {
    localStorage.clear()
    sessionStorage.clear()
    document.cookie = 'jwt=; Max-Age=0; path=/'
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ enabled: 'false', authority: '', clientId: '' }),
        text: async () => '{}',
      })
    )
  })

  it('stores auth token in sessionStorage only and never sets jwt cookie or localStorage', async () => {
    await act(async () => {
      render(
        <AuthProvider>
          <AuthProbe />
        </AuthProvider>
      )
    })

    fireEvent.click(screen.getByText('Do Login'))

    expect(screen.getByTestId('auth-state').textContent).toBe('yes')
    expect(document.cookie).not.toContain('jwt=')
    expect(localStorage.getItem('gnm_token')).toBeNull()
    expect(sessionStorage.getItem('gnm_token')).toBe('jwt-secret-token')

    await act(async () => {
      fireEvent.click(screen.getByText('Do Logout'))
    })

    expect(sessionStorage.getItem('gnm_token')).toBeNull()
    expect(screen.getByTestId('auth-state').textContent).toBe('no')
  })

  it('renders a safe fallback UI when a route component throws inside ErrorBoundary', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    render(
      <ErrorBoundary>
        <CrashingChild />
      </ErrorBoundary>
    )
    expect(screen.getByText(/Something went wrong/i)).toBeInTheDocument()
    spy.mockRestore()
  })

  it('strips OSC 52 clipboard escape sequences from terminal stream while keeping normal ANSI', () => {
    const oscBell = 'hello \x1b]52;c;c2VjcmV0\x07world'
    const oscSt = 'start \x1b]52;p;Zm9v\x1b\\ end'
    const safeAnsi = '\x1b[32mOK\x1b[0m\r\n'

    expect(stripOsc52Sequences(oscBell)).toBe('hello world')
    expect(stripOsc52Sequences(oscSt)).toBe('start  end')
    expect(stripOsc52Sequences(safeAnsi)).toBe(safeAnsi)
  })
})

