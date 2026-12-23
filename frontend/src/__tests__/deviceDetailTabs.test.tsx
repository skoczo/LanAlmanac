import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { DeviceIdentitiesTab } from '../components/device/DeviceIdentitiesTab'
import { DeviceFingerprintTab } from '../components/device/DeviceFingerprintTab'
import { DeviceCorrelationTab } from '../components/device/DeviceCorrelationTab'
import { DeviceStatusHistoryTab } from '../components/device/DeviceStatusHistoryTab'

describe('DeviceDetail Extracted Tabs', () => {
  it('renders DeviceIdentitiesTab rows with active and historical states', () => {
    render(
      <DeviceIdentitiesTab
        identities={[
          {
            id: 'id-1',
            ipAddress: '192.168.1.10',
            macAddress: 'AA:BB:CC:11:22:33',
            hostname: 'nas.local',
            firstSeen: '2026-06-01T10:00:00Z',
            lastSeen: '2026-06-02T10:00:00Z',
            current: true,
          },
          {
            id: 'id-2',
            ipAddress: '192.168.1.99',
            macAddress: 'AA:BB:CC:11:22:44',
            hostname: '',
            firstSeen: '2026-05-01T10:00:00Z',
            lastSeen: '2026-05-02T10:00:00Z',
            current: false,
          },
        ]}
      />
    )

    expect(screen.getByText('192.168.1.10')).toBeInTheDocument()
    expect(screen.getByText('AA:BB:CC:11:22:33')).toBeInTheDocument()
    expect(screen.getByText('nas.local')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
    expect(screen.getByText('Historical')).toBeInTheDocument()
    expect(screen.getByText('-')).toBeInTheDocument()
  })

  it('renders DeviceFingerprintTab probes, keys, headers, and ports', () => {
    render(
      <DeviceFingerprintTab
        fingerprint={{
          id: 'fp-1',
          version: 2,
          dhcpOption55: '1,3,6,15',
          dhcpOption60: 'dhcpcd-9.4',
          tcpFingerprint: 'Linux 5.x',
          mdnsServices: ['_ssh._tcp'],
          ssdpUsn: 'uuid:device-123',
          httpServerHeader: 'nginx/1.26',
          sshHostKeys: ['SHA256:abcdef123456'],
          tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
          tlsCertSubject: 'CN=nas.local',
          openPorts: [22, 443],
          macOui: 'AA:BB:CC',
          capturedAt: '2026-06-01T10:00:00Z',
        }}
      />
    )

    expect(screen.getByText('1,3,6,15')).toBeInTheDocument()
    expect(screen.getByText('Linux 5.x')).toBeInTheDocument()
    expect(screen.getByText('dhcpcd-9.4')).toBeInTheDocument()
    expect(screen.getByText('uuid:device-123')).toBeInTheDocument()
    expect(screen.getByText('SHA256:abcdef123456')).toBeInTheDocument()
    expect(screen.getByText('nginx/1.26')).toBeInTheDocument()
    expect(screen.getByText('CN=nas.local')).toBeInTheDocument()
    expect(screen.getByText('22')).toBeInTheDocument()
    expect(screen.getByText('443')).toBeInTheDocument()
  })

  it('renders DeviceCorrelationTab empty state and correlation timeline events', () => {
    const { rerender } = render(<DeviceCorrelationTab correlationHistory={[]} />)
    expect(screen.getByText('No correlation events recorded yet.')).toBeInTheDocument()

    rerender(
      <DeviceCorrelationTab
        correlationHistory={[
          {
            id: 'c-1',
            ipAddress: '10.0.0.5',
            macAddress: 'DE:AD:BE:EF:00:01',
            hostname: 'web-01',
            decisionType: 'SIMILARITY_MATCH',
            confidenceScore: 0.92,
            details: 'Matched TLS JA4 + ports',
            timestamp: '2026-06-01T10:00:00Z',
          },
          {
            id: 'c-2',
            ipAddress: '10.0.0.5',
            macAddress: 'DE:AD:BE:EF:00:01',
            hostname: 'web-01',
            decisionType: 'NEW_DEVICE',
            confidenceScore: 1,
            details: 'Initial discovery',
            timestamp: '2026-05-01T10:00:00Z',
          },
        ]}
      />
    )

    expect(screen.getByText('Fingerprint Similarity Engine')).toBeInTheDocument()
    expect(screen.getByText('New Device Discovered')).toBeInTheDocument()
    expect(screen.getByText('92%')).toBeInTheDocument()
    expect(screen.getByText('"Matched TLS JA4 + ports"')).toBeInTheDocument()
  })

  it('renders DeviceStatusHistoryTab empty state and online/offline timeline events', () => {
    const { rerender } = render(<DeviceStatusHistoryTab statusHistory={[]} />)
    expect(screen.getByText('No status history recorded yet.')).toBeInTheDocument()

    rerender(
      <DeviceStatusHistoryTab
        statusHistory={[
          {
            id: 's-1',
            status: 'ONLINE',
            ipAddress: '10.0.0.5',
            timestamp: '2026-06-01T10:00:00Z',
          },
          {
            id: 's-2',
            status: 'OFFLINE',
            ipAddress: '',
            timestamp: '2026-06-01T09:00:00Z',
          },
        ]}
      />
    )

    expect(screen.getByText('ONLINE')).toBeInTheDocument()
    expect(screen.getByText('OFFLINE')).toBeInTheDocument()
    expect(screen.getByText('10.0.0.5')).toBeInTheDocument()
  })
})
