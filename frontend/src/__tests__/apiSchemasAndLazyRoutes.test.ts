import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  PublicOidcConfigSchema,
  SetupStatusSchema,
  LoginResponseSchema,
  PagedDevicesResponseSchema,
  NetworkHealthSummarySchema,
  parseApiResponse,
} from '../lib/api/schemas'

describe('Runtime Zod API Validation & Route Code Splitting', () => {
  it('validates known API payloads and rejects malformed responses', () => {
    const oidc = parseApiResponse(
      PublicOidcConfigSchema,
      { enabled: 'false', authority: '', clientId: '' },
      'public-oidc'
    )
    expect(oidc.enabled).toBe('false')
    expect(oidc.roleClaimPath).toBe('groups')

    const setup = parseApiResponse(
      SetupStatusSchema,
      { setupCompleted: true, subnetConfigured: false },
      'setup-status'
    )
    expect(setup.setupCompleted).toBe(true)

    const login = parseApiResponse(
      LoginResponseSchema,
      { token: 'jwt-1', username: 'alice', roles: ['gnm-admin'], mustChangePassword: false },
      'login'
    )
    expect(login.roles).toEqual(['gnm-admin'])

    const paged = parseApiResponse(
      PagedDevicesResponseSchema,
      { items: [{ id: 'd1', displayName: 'nas' }], page: 0, size: 50, total: 1 },
      'devices-page'
    )
    expect(paged.items).toHaveLength(1)

    expect(() =>
      parseApiResponse(SetupStatusSchema, { setupCompleted: 'yes' }, 'bad-setup')
    ).toThrow(/Invalid API response/)
  })

  it('uses React.lazy and Suspense for route-level code splitting in App.tsx', () => {
    const appSource = readFileSync(resolve(process.cwd(), 'src/App.tsx'), 'utf-8')
    expect(appSource).toContain('lazy(')
    expect(appSource).toContain('Suspense')
  })

  it('validates NetworkHealthSummarySchema payloads', () => {
    const health = parseApiResponse(
      NetworkHealthSummarySchema,
      {
        visibleDeviceCount: 5,
        onlineCount: 4,
        offlineCount: 1,
        fleetUptimePercent: 98.5,
        flappingDevices: [
          {
            deviceId: 'd1',
            displayName: 'flappy-ap',
            transitions24h: 8,
            currentStatus: 'ONLINE',
          },
        ],
        subsystems: {
          database: 'UP',
          vault: 'UNSEALED',
          discoveryEnabled: true,
        },
      },
      'analytics-health'
    )
    expect(health.fleetUptimePercent).toBe(98.5)
    expect(health.flappingDevices).toHaveLength(1)
  })
})
