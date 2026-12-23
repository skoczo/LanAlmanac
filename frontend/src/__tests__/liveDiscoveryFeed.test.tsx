import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, act } from '@testing-library/react'
import { LiveDiscoveryFeed } from '../components/discovery/LiveDiscoveryFeed'

const mockApiClient = vi.fn().mockResolvedValue({ ticket: 'ticket-123' })

vi.mock('../lib/auth/auth-context', () => ({
  useAuth: () => ({
    apiClient: mockApiClient,
  }),
}))

class MockWebSocket {
  static instances: MockWebSocket[] = []
  onmessage: ((event: { data: string }) => void) | null = null
  close = vi.fn()

  constructor(public url: string) {
    MockWebSocket.instances.push(this)
  }
}

describe('LiveDiscoveryFeed', () => {
  beforeEach(() => {
    MockWebSocket.instances = []
    vi.stubGlobal('WebSocket', MockWebSocket)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('renders throttled PASSIVE_HEARTBEAT and DeviceEvent updates without filtering them out', async () => {
    render(<LiveDiscoveryFeed />)

    await act(async () => {
      await Promise.resolve()
    })

    const ws = MockWebSocket.instances[0]
    expect(ws).toBeDefined()

    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'ACTIVITY',
          action: 'PASSIVE_HEARTBEAT',
          ipAddress: '192.168.1.60',
          details: 'Passive network traffic observed',
          timestamp: '2026-06-01T12:00:00Z',
        }),
      })
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'STATUS_CHANGE',
          deviceId: 'dev-1',
          displayName: 'nas-01',
          status: 'ONLINE',
          ipAddress: '192.168.1.20',
        }),
      })
    })

    expect(screen.getByText('192.168.1.60')).toBeInTheDocument()
    expect(screen.getByText('Passive network traffic observed')).toBeInTheDocument()
    expect(screen.getByText('nas-01 (192.168.1.20)')).toBeInTheDocument()
    expect(screen.getByText('Device is now ONLINE')).toBeInTheDocument()
  })
})
