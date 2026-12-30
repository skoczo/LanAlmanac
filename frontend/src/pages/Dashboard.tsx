import React, { useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useAuth } from '../lib/auth/auth-context'
import { ShieldAlert, LockOpen, PieChart as PieChartIcon, Activity } from 'lucide-react'
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid } from 'recharts'
import { DiscoveryDashboardWidget } from '../components/discovery/DiscoveryDashboardWidget'
import { NetworkHealthSummarySchema, NetworkHealthSummaryDto, parseApiResponse } from '../lib/api/schemas'

interface Device {
  id: string
  displayName: string
  deviceType: string
  status: string
  confidenceScore: number
  services: { port: number; protocol: string; serviceType: string }[]
}

interface ThreatEvent {
  id: string
  description: string
  ipAddress: string
  macAddress: string
  resolved: boolean
}

export const Dashboard: React.FC = () => {
  const { apiClient } = useAuth()
  const [devices, setDevices] = useState<Device[]>([])
  const [loading, setLoading] = useState(true)

  const [appMode, setAppMode] = useState<string>('DISCOVERY')
  const [threats, setThreats] = useState<ThreatEvent[]>([])
  const [healthSummary, setHealthSummary] = useState<NetworkHealthSummaryDto | null>(null)

  useEffect(() => {
    Promise.all([
      apiClient<Device[]>('/api/devices'),
      apiClient<{ key: string; value: string }[]>('/api/settings').catch(() => []),
      apiClient<ThreatEvent[]>('/api/threats?resolved=false').catch(() => []),
      apiClient<unknown>('/api/analytics/health')
        .then((res) => parseApiResponse(NetworkHealthSummarySchema, res, 'analytics/health'))
        .catch(() => null),
    ])
      .then(([devRes, setRes, threatRes, analyticsRes]) => {
        setDevices(devRes)
        const modeSetting = setRes.find((s) => s.key === 'APP_MODE')
        if (modeSetting) setAppMode(modeSetting.value)
        setThreats(threatRes)
        setHealthSummary(analyticsRes)
        setLoading(false)
      })
      .catch((err) => {
        console.error(err)
        setLoading(false)
      })
  }, [apiClient])

  const toggleAppMode = async () => {
    const newMode = appMode === 'DISCOVERY' ? 'DETECTION' : 'DISCOVERY'
    try {
      await apiClient(`/api/settings/APP_MODE`, {
        method: 'PUT',
        body: JSON.stringify({ key: 'APP_MODE', value: newMode })
      })
      setAppMode(newMode)
    } catch (err) {
      console.error('Failed to change mode', err)
    }
  }

  const resolveThreat = async (id: string) => {
    try {
      await apiClient(`/api/threats/${id}/resolve`, { method: 'PUT' })
      setThreats(threats.map(t => t.id === id ? { ...t, resolved: true } : t))
    } catch (err) {
      console.error('Failed to resolve threat', err)
    }
  }

  const totalCount = devices.length
  const onlineCount = devices.filter((d) => d.status === 'ONLINE').length
  const offlineCount = devices.filter((d) => d.status === 'OFFLINE').length
  const alertCount = devices.filter((d) => d.confidenceScore < 0.8).length
  const onlinePct = totalCount > 0 ? ((onlineCount / totalCount) * 100).toFixed(1) : '0.0'

  const typeCounts = devices.reduce((acc: Record<string, number>, d) => {
    acc[d.deviceType] = (acc[d.deviceType] || 0) + 1
    return acc
  }, {})

  const COLORS = ['#3b82f6', '#22c55e', '#38bdf8', '#f59e0b', '#a855f7', '#ec4899']
  const deviceTypeData = Object.entries(typeCounts).map(([type, count]) => ({
    name: type,
    value: count
  })).sort((a, b) => b.value - a.value)

  const portCounts: Record<number, number> = {}
  devices.forEach(d => {
    d.services?.forEach(s => {
      if (s.port) {
        portCounts[s.port] = (portCounts[s.port] || 0) + 1
      }
    })
  })
  const topPortsData = Object.entries(portCounts)
    .map(([port, count]) => ({ name: `Port ${port}`, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5)

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="w-6 h-6 border-2 border-accent-primary border-t-transparent rounded-full animate-spin" />
      </div>
    )
  }

  return (
    <div className="space-y-4 w-full">
      {/* Compact Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle">
        <div>
          <h1 className="text-base font-semibold text-text-primary tracking-tight">Dashboard</h1>
          <p className="text-xs text-text-secondary">Real-time status of your home lab and network devices</p>
        </div>
        <div className="flex items-center gap-2.5 px-2.5 py-1.5 rounded-md bg-bg-surface border border-border-subtle text-xs">
          <span className="text-text-secondary">Engine Mode</span>
          <button
            onClick={toggleAppMode}
            aria-label="Toggle Engine Mode"
            className={`relative inline-flex h-4 w-8 items-center rounded-full transition-colors cursor-pointer ${
              appMode === 'DETECTION' ? 'bg-accent-danger' : 'bg-accent-primary'
            }`}
          >
            <span
              className={`inline-block h-3 w-3 transform rounded-full bg-white transition-transform ${
                appMode === 'DETECTION' ? 'translate-x-4.5' : 'translate-x-0.5'
              }`}
            />
          </button>
          <span className={`font-medium ${appMode === 'DETECTION' ? 'text-red-400' : 'text-blue-400'}`}>
            {appMode === 'DISCOVERY' ? 'Learning Baseline' : 'Locked Baseline (IDS)'}
          </span>
        </div>
      </div>

      {/* Compact 4-Column KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-border-subtle rounded-lg bg-bg-surface divide-y lg:divide-y-0 lg:divide-x divide-border-subtle">
        <div className="px-4 py-3">
          <div className="text-xs text-text-secondary flex items-center justify-between">
            <span>Total Devices</span>
            <span className="text-[11px] text-text-muted">Subnet hosts</span>
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono text-text-primary">{totalCount}</span>
            <Link to="/devices" className="text-xs text-accent-primary hover:underline">Manage &rarr;</Link>
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-xs text-text-secondary flex items-center justify-between">
            <span>Online Hosts</span>
            <span className="w-2 h-2 rounded-full bg-emerald-400" />
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono text-text-primary">{onlineCount}</span>
            <span className="text-xs font-mono text-emerald-400">{onlinePct}%</span>
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-xs text-text-secondary flex items-center justify-between">
            <span>Offline Hosts</span>
            <span className="w-2 h-2 rounded-full bg-zinc-500" />
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold font-mono text-text-primary">{offlineCount}</span>
            <span className="text-xs text-text-muted">Ping timeouts</span>
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-xs text-text-secondary flex items-center justify-between">
            <span>Security Alerts</span>
            <span className={`w-2 h-2 rounded-full ${alertCount > 0 ? 'bg-amber-400' : 'bg-emerald-400'}`} />
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className={`text-2xl font-semibold font-mono ${alertCount > 0 ? 'text-amber-400' : 'text-text-primary'}`}>{alertCount}</span>
            <span className="text-xs text-text-muted">Weak fingerprints</span>
          </div>
        </div>
      </div>

      {/* Discovery Modules + Live Stream (2-Column Dense Panel) */}
      <DiscoveryDashboardWidget />

      {/* Charts & Threat Log Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Device Classification Chart */}
        <div className="lg:col-span-4 bg-bg-surface border border-border-subtle rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-1.5">
                <PieChartIcon className="w-3.5 h-3.5 text-accent-primary" />
                Network Composition
              </h3>
            </div>
            <span className="text-[11px] font-mono text-text-muted">{deviceTypeData.length} types</span>
          </div>
          <div className="h-[220px] 2xl:h-[270px] w-full">
            {deviceTypeData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={deviceTypeData}
                    cx="50%"
                    cy="50%"
                    innerRadius={48}
                    outerRadius={74}
                    paddingAngle={3}
                    dataKey="value"
                    stroke="none"
                  >
                    {deviceTypeData.map((_, index) => (
                      <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#111113', borderColor: '#27272a', borderRadius: '6px', fontSize: '12px' }}
                    itemStyle={{ color: '#f4f4f5', fontSize: '12px' }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex items-center justify-center h-full text-text-muted text-xs">No device data</div>
            )}
          </div>
        </div>

        {/* Exposed Services Chart */}
        <div className="lg:col-span-4 bg-bg-surface border border-border-subtle rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-1.5">
              <LockOpen className="w-3.5 h-3.5 text-accent-warning" />
              Top Exposed Ports
            </h3>
            <span className="text-[11px] text-text-muted">Top 5</span>
          </div>
          <div className="h-[220px] 2xl:h-[270px] w-full">
            {topPortsData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={topPortsData} layout="vertical" margin={{ top: 0, right: 16, left: 4, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="#27272a" />
                  <XAxis type="number" stroke="#a1a1aa" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis dataKey="name" type="category" width={68} stroke="#a1a1aa" fontSize={11} tickLine={false} axisLine={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#111113', borderColor: '#27272a', borderRadius: '6px', fontSize: '12px' }}
                    itemStyle={{ color: '#38bdf8', fontSize: '12px' }}
                    cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                  />
                  <Bar dataKey="count" fill="#3b82f6" radius={[0, 3, 3, 0]} barSize={18} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex items-center justify-center h-full text-text-muted text-xs">No services discovered</div>
            )}
          </div>
        </div>

        {/* Threat Log */}
        <div className="lg:col-span-4 bg-bg-surface border border-border-subtle rounded-lg flex flex-col overflow-hidden">
          <div className="px-4 py-2.5 border-b border-border-subtle flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
              Threat Log (IDS)
            </h3>
            <Link to="/alerts" className="text-xs text-accent-primary hover:underline">
              View all &rarr;
            </Link>
          </div>
          <div className="flex-1 overflow-y-auto max-h-[240px] 2xl:max-h-[290px] divide-y divide-border-subtle/70">
            {threats.length === 0 ? (
              <div className="text-xs text-text-muted text-center py-10">No threats detected.</div>
            ) : (
              threats.map((threat, index) => (
                <div
                  key={index}
                  className={`px-4 py-2.5 flex items-start gap-2.5 ${threat.resolved ? 'opacity-50' : ''}`}
                >
                  <span className={`w-1.5 h-1.5 rounded-full mt-1.5 shrink-0 ${threat.resolved ? 'bg-zinc-500' : 'bg-red-400'}`} />
                  <div className="flex-1 min-w-0">
                    <p className="text-xs font-medium text-text-primary leading-snug">{threat.description}</p>
                    <div className="flex items-center justify-between mt-1">
                      <span className="text-[11px] text-text-muted font-mono">{threat.ipAddress} · {threat.macAddress}</span>
                      {!threat.resolved && (
                        <button
                          onClick={() => void resolveThreat(threat.id)}
                          className="text-[11px] font-medium text-accent-primary hover:underline cursor-pointer"
                        >
                          Resolve
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Bottom Compact Operational Strip */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-bg-surface border border-border-subtle rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary">Active Scan Configuration</h3>
            <span className="text-[11px] text-emerald-400 font-mono">DHCP &amp; mDNS active</span>
          </div>
          <div className="grid grid-cols-3 gap-2.5 text-xs">
            <div className="px-3 py-2 rounded-md bg-bg-surface-raised border border-border-subtle">
              <div className="text-[11px] text-text-muted">Subnet</div>
              <div className="font-mono font-medium text-text-primary mt-0.5">192.168.1.0/24</div>
            </div>
            <div className="px-3 py-2 rounded-md bg-bg-surface-raised border border-border-subtle">
              <div className="text-[11px] text-text-muted">Interface</div>
              <div className="font-mono font-medium text-text-primary mt-0.5">eth0</div>
            </div>
            <div className="px-3 py-2 rounded-md bg-bg-surface-raised border border-border-subtle">
              <div className="text-[11px] text-text-muted">ARP Interval</div>
              <div className="font-mono font-medium text-text-primary mt-0.5">30s</div>
            </div>
          </div>
        </div>

        {healthSummary && (
          <div className="bg-bg-surface border border-border-subtle rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-accent-primary" /> Fleet Health &amp; Flap Detection
              </h3>
              <span className="text-xs font-mono text-emerald-400">
                Uptime {healthSummary.fleetUptimePercent.toFixed(1)}%
              </span>
            </div>
            <div className="grid grid-cols-3 gap-2.5 text-xs">
              <div className="px-3 py-2 rounded-md bg-bg-surface-raised border border-border-subtle">
                <div className="text-[11px] text-text-muted">Database</div>
                <div className="font-mono font-medium text-emerald-400 mt-0.5">{healthSummary.subsystems.database}</div>
              </div>
              <div className="px-3 py-2 rounded-md bg-bg-surface-raised border border-border-subtle">
                <div className="text-[11px] text-text-muted">Credential Vault</div>
                <div className="font-mono font-medium text-text-primary mt-0.5">{healthSummary.subsystems.vault}</div>
              </div>
              <div className="px-3 py-2 rounded-md bg-bg-surface-raised border border-border-subtle">
                <div className="text-[11px] text-text-muted">Flapping (24h)</div>
                <div className="font-mono font-medium text-amber-400 mt-0.5">{healthSummary.flappingDevices.length}</div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
