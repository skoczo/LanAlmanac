import React, { useEffect, useState, useCallback, useMemo } from 'react'
import { useAuth } from '../lib/auth/auth-context'
import {
  ShieldAlert,
  CheckCircle,
  ShieldCheck,
  MessageSquare,
  Key,
  Network,
  AlertOctagon,
  RotateCcw,
  ChevronDown,
  ChevronRight,
  Layers,
  CheckCheck,
  Radio,
  Cpu,
  Shuffle,
  History,
  Fingerprint
} from 'lucide-react'

export interface ThreatEvidence {
  sources?: string[]
  seenIps?: string[]
  hostnames?: string[]
  dhcpOption60?: string
  dhcpOption55?: string
  tcpFingerprint?: string
  mdnsServices?: string[]
  ssdpUsn?: string
  httpServerHeader?: string
  tlsJa4?: string
  tlsCertSubject?: string
  openPorts?: number[]
  closestDeviceId?: string
  closestDeviceName?: string
  closestMatchScore?: number
}

export interface ThreatEvent {
  id: string
  severity: string
  description: string
  physicalDeviceId: string
  ipAddress: string
  macAddress: string
  detectedAt: string
  resolved: boolean
  notes?: string
  macVendor?: string
  macRandomized?: boolean
  firstSeenAt?: string
  sightingCount?: number
  evidence?: string
}

interface ThreatCounts {
  unresolved: number
  resolved: number
  total: number
}

interface ProbeResult {
  reachable: boolean
  queued: boolean
  ipAddress: string | null
  probedAt: string
  message: string
}

function parseEvidence(raw?: string): ThreatEvidence | null {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as ThreatEvidence
    return parsed && typeof parsed === 'object' ? parsed : null
  } catch {
    return null
  }
}

interface DeviceIdentity {
  ipAddress?: string
  macAddress?: string
}

interface Device {
  id: string
  displayName: string
  identities?: DeviceIdentity[]
}

export const Alerts: React.FC = () => {
  const { apiClient } = useAuth()
  const [activeThreats, setActiveThreats] = useState<ThreatEvent[]>([])
  const [resolvedThreats, setResolvedThreats] = useState<ThreatEvent[]>([])
  const [counts, setCounts] = useState<ThreatCounts>({ unresolved: 0, resolved: 0, total: 0 })
  const [showResolved, setShowResolved] = useState(false)
  const [resolvedPage, setResolvedPage] = useState(0)
  const [loadingResolved, setLoadingResolved] = useState(false)
  const [devices, setDevices] = useState<{ [key: string]: string }>({})
  const [macToDevId, setMacToDevId] = useState<{ [key: string]: string }>({})
  const [loading, setLoading] = useState(true)
  
  const [hostnameEdits, setHostnameEdits] = useState<{ [key: string]: string }>({})
  const [noteEdits, setNoteEdits] = useState<{ [key: string]: string }>({})
  const [expandedNotes, setExpandedNotes] = useState<{ [key: string]: boolean }>({})
  const [probingId, setProbingId] = useState<string | null>(null)
  const [probeResults, setProbeResults] = useState<{ [key: string]: ProbeResult }>({})

  const [groupByDevice, setGroupByDevice] = useState(true)
  const [collapsedDevices, setCollapsedDevices] = useState<{ [key: string]: boolean }>({})
  const [deviceDisplayLimit, setDeviceDisplayLimit] = useState<{ [key: string]: number }>({})
  const [resolvingDevice, setResolvingDevice] = useState<string | null>(null)
  const [resolvingAll, setResolvingAll] = useState(false)

  const RESOLVED_PAGE_SIZE = 50

  const fetchResolvedPage = useCallback(async (page: number, append: boolean) => {
    try {
      setLoadingResolved(true)
      const data = await apiClient<ThreatEvent[]>(
        `/api/threats?resolved=true&page=${page}&size=${RESOLVED_PAGE_SIZE}`
      )
      setResolvedThreats(prev => (append ? [...prev, ...data] : data))
      setResolvedPage(page)
    } catch (err) {
      console.error('Failed to fetch resolved alerts', err)
    } finally {
      setLoadingResolved(false)
    }
  }, [apiClient])

  const fetchData = useCallback(async () => {
    try {
      const [activeData, countsData, devicesData] = await Promise.all([
        apiClient<ThreatEvent[]>('/api/threats?resolved=false&page=0&size=200'),
        apiClient<ThreatCounts>('/api/threats/counts'),
        apiClient<Device[]>('/api/devices')
      ])
      setActiveThreats(activeData)
      setCounts(countsData)
      
      const devMap: { [key: string]: string } = {}
      const macMap: { [key: string]: string } = {}

      devicesData.forEach(d => {
        devMap[d.id] = d.displayName
        if (d.identities) {
          d.identities.forEach(id => {
            if (id.macAddress) macMap[id.macAddress.toLowerCase()] = d.id
          })
        }
      })

      setDevices(devMap)
      setMacToDevId(macMap)
      if (showResolved) {
        await fetchResolvedPage(0, false)
      }
    } catch (err) {
      console.error('Failed to fetch data', err)
    } finally {
      setLoading(false)
    }
  }, [apiClient, showResolved, fetchResolvedPage])

  useEffect(() => {
    void fetchData()
  }, [fetchData])

  const handleToggleResolved = async () => {
    const next = !showResolved
    setShowResolved(next)
    if (next && resolvedThreats.length === 0) {
      await fetchResolvedPage(0, false)
    }
  }

  const handleProbeThreat = async (id: string) => {
    try {
      setProbingId(id)
      const result = await apiClient<ProbeResult>(`/api/threats/${id}/probe`, {
        method: 'POST'
      })
      setProbeResults(prev => ({ ...prev, [id]: result }))
      if (result.reachable) {
        window.setTimeout(() => {
          void fetchData()
        }, 2500)
      }
    } catch (err) {
      console.error('Failed to probe threat device', err)
    } finally {
      setProbingId(null)
    }
  }

  const handleResolve = async (id: string) => {
    try {
      await apiClient(`/api/threats/${id}/resolve`, { method: 'PUT' })
      await fetchData()
    } catch (err) {
      console.error('Failed to resolve threat', err)
    }
  }

  const handleResolveDevice = async (deviceId: string) => {
    try {
      setResolvingDevice(deviceId)
      await apiClient(`/api/threats/devices/${deviceId}/resolve`, { method: 'PUT' })
      await fetchData()
    } catch (err) {
      console.error('Failed to resolve threats for device', err)
    } finally {
      setResolvingDevice(null)
    }
  }

  const handleResolveAll = async () => {
    if (!window.confirm(`Are you sure you want to mark all ${activeThreats.length} unresolved alerts as resolved?`)) {
      return
    }
    try {
      setResolvingAll(true)
      await apiClient('/api/threats/resolve-all', { method: 'PUT' })
      await fetchData()
    } catch (err) {
      console.error('Failed to resolve all threats', err)
    } finally {
      setResolvingAll(false)
    }
  }

  const handleUnresolve = async (id: string) => {
    try {
      await apiClient(`/api/threats/${id}/unresolve`, { method: 'PUT' })
      await fetchData()
    } catch (err) {
      console.error('Failed to unresolve threat', err)
    }
  }

  const handleApproveDevice = async (id: string, displayName?: string) => {
    try {
      await apiClient(`/api/threats/${id}/approve-device`, {
        method: 'POST',
        body: displayName ? JSON.stringify({ displayName }) : undefined
      })
      setHostnameEdits(prev => {
        const next = { ...prev }
        delete next[id]
        return next
      })
      await fetchData()
    } catch (err) {
      console.error('Failed to approve device', err)
    }
  }

  const handleAcceptSshKey = async (id: string) => {
    try {
      await apiClient(`/api/threats/${id}/accept-ssh-key`, { method: 'PUT' })
      await fetchData()
    } catch (err) {
      console.error('Failed to accept SSH key', err)
    }
  }

  const handleSaveNote = async (id: string) => {
    const text = noteEdits[id]
    if (text === undefined) return
    
    try {
      await apiClient(`/api/threats/${id}/note`, { 
        method: 'PUT',
        body: JSON.stringify({ notes: text })
      })
      await fetchData()
      setExpandedNotes(prev => ({ ...prev, [id]: false }))
    } catch (err) {
      console.error('Failed to save note', err)
    }
  }

  const handleSetHostnameAndResolve = async (threat: ThreatEvent) => {
    const newName = hostnameEdits[threat.id]
    if (!newName || newName.trim() === '') return

    try {
      if (threat.physicalDeviceId) {
        await apiClient(`/api/devices/${threat.physicalDeviceId}`, {
          method: 'PUT',
          body: JSON.stringify({ displayName: newName })
        })
      }
      await apiClient(`/api/threats/${threat.id}/resolve`, { method: 'PUT' })
      
      setHostnameEdits(prev => {
        const next = { ...prev }
        delete next[threat.id]
        return next
      })
      await fetchData()
    } catch (err) {
      console.error('Failed to update hostname and resolve threat', err)
    }
  }

  const deviceGroups = useMemo(() => {
    const groups: { [key: string]: { deviceId: string; name: string; threats: ThreatEvent[]; highestSeverity: string } } = {}
    for (const t of activeThreats) {
      const devId = t.physicalDeviceId || (t.macAddress ? macToDevId[t.macAddress.toLowerCase()] : undefined) || 'unassociated'
      if (!groups[devId]) {
        groups[devId] = {
          deviceId: devId,
          name: devId === 'unassociated' ? 'Unassociated Alerts' : devices[devId] || 'Unknown Device',
          threats: [],
          highestSeverity: 'LOW'
        }
      }
      groups[devId].threats.push(t)
      if (t.severity === 'CRITICAL') {
        groups[devId].highestSeverity = 'CRITICAL'
      } else if (t.severity === 'HIGH' && groups[devId].highestSeverity !== 'CRITICAL') {
        groups[devId].highestSeverity = 'HIGH'
      } else if (t.severity === 'MEDIUM' && groups[devId].highestSeverity === 'LOW') {
        groups[devId].highestSeverity = 'MEDIUM'
      }
    }
    return Object.values(groups).sort((a, b) => b.threats.length - a.threats.length)
  }, [activeThreats, devices, macToDevId])

  if (loading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="w-8 h-8 border-4 border-accent-danger border-t-transparent rounded-full animate-spin" />
      </div>
    )
  }

  const renderThreatCard = (threat: ThreatEvent) => {
    const isUnknownHostname = threat.description.includes('Hostname: Unknown') || threat.description.includes('from Unknown')
    const isSshMutation = threat.description.includes('SSH Host Key mutation detected')
    const isRogueDevice = threat.description.startsWith('Rogue Device Detected')
    const hasSshKey = isSshMutation && threat.description.includes('Key: ')
    const isCritical = threat.severity === 'CRITICAL'

    const matchedDeviceId = threat.physicalDeviceId ||
      (threat.macAddress ? macToDevId[threat.macAddress.toLowerCase()] : undefined)

    const isDeviceInBaseline = Boolean(matchedDeviceId)
    const deviceName = matchedDeviceId ? devices[matchedDeviceId] || 'Unknown Device' : 'Unassociated'

    return (
      <div 
        key={threat.id} 
        className={`flex flex-col gap-3 p-4 rounded-xl border transition-colors ${
          threat.resolved 
            ? 'bg-bg-surface border-border-subtle opacity-60' 
            : isCritical
              ? 'bg-red-950/20 border-red-500/60 shadow-md shadow-red-900/10'
              : 'bg-accent-danger/5 border-accent-danger/30 shadow-sm shadow-accent-danger/5'
        }`}
      >
        <div className="flex items-start gap-4">
          <div className={`mt-1 flex-shrink-0 ${threat.resolved ? 'text-text-muted' : isCritical ? 'text-red-500 animate-pulse' : 'text-accent-danger animate-pulse-slow'}`}>
            {threat.resolved ? <CheckCircle className="w-5 h-5" /> : isCritical ? <AlertOctagon className="w-6 h-6" /> : <ShieldAlert className="w-5 h-5" />}
          </div>
          
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-3">
                <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full ${
                  threat.resolved 
                    ? 'bg-bg-surface-raised text-text-secondary' 
                    : isCritical
                      ? 'bg-red-500/20 text-red-500 border border-red-500/50'
                      : threat.severity === 'HIGH' ? 'bg-accent-danger/20 text-accent-danger' : 'bg-accent-warning/20 text-accent-warning'
                }`}>
                  {threat.severity} SEVERITY
                </span>
                
                <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-bg-surface-raised border border-border-subtle text-[10px] text-text-secondary font-semibold max-w-[200px] truncate" title={deviceName}>
                  <Network className="w-3 h-3" />
                  {deviceName}
                </div>
              </div>
              
              <span className="text-[10px] text-text-muted font-mono">
                {new Date(threat.detectedAt).toLocaleString()}
              </span>
            </div>

            <p className={`text-sm font-bold leading-relaxed mb-3 ${threat.resolved ? 'text-text-secondary' : isCritical ? 'text-red-400 text-base' : 'text-text-primary'}`}>
              {threat.description}
            </p>
            
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex flex-wrap items-center gap-3 text-[11px] text-text-muted font-mono bg-bg-surface-raised/50 px-2.5 py-1.5 rounded-lg">
                <span>IP: {threat.ipAddress}</span>
                <span>MAC: {threat.macAddress}</span>
                {threat.sightingCount && threat.sightingCount > 1 && (
                  <span
                    className="text-text-secondary"
                    title={
                      threat.firstSeenAt
                        ? `First seen: ${new Date(threat.firstSeenAt).toLocaleString()}`
                        : undefined
                    }
                  >
                    Seen {threat.sightingCount}x
                  </span>
                )}
              </div>

              {threat.macVendor && (
                <div
                  className="inline-flex items-center gap-1.5 text-[11px] font-medium text-sky-300 bg-sky-500/10 border border-sky-500/25 px-2.5 py-1 rounded-lg"
                  title="MAC OUI Vendor"
                >
                  <Cpu className="w-3 h-3" />
                  {threat.macVendor}
                </div>
              )}

              {threat.macRandomized && (
                <div
                  className="inline-flex items-center gap-1.5 text-[11px] font-medium text-amber-300 bg-amber-500/10 border border-amber-500/25 px-2.5 py-1 rounded-lg"
                  title="Locally administered MAC address (often iOS/Android/Windows private MAC or virtual NIC)"
                >
                  <Shuffle className="w-3 h-3" />
                  Randomized / Local MAC
                </div>
              )}
              
              {threat.notes && !expandedNotes[threat.id] && (
                <div className="text-[11px] text-text-secondary bg-accent-info/5 border border-accent-info/20 px-3 py-1.5 rounded-lg flex items-center gap-2 max-w-md truncate">
                  <MessageSquare className="w-3 h-3 text-accent-info" />
                  {threat.notes}
                </div>
              )}
            </div>

            {(() => {
              const ev = parseEvidence(threat.evidence)
              if (!ev) return null
              const clues: { label: string; value: string }[] = []
              if (ev.sources && ev.sources.length > 0) {
                clues.push({ label: 'Source', value: ev.sources.join(', ') })
              }
              if (ev.dhcpOption60) {
                clues.push({ label: 'DHCP Vendor', value: ev.dhcpOption60 })
              }
              if (ev.httpServerHeader) {
                clues.push({ label: 'HTTP', value: ev.httpServerHeader })
              }
              if (ev.ssdpUsn) {
                clues.push({ label: 'SSDP', value: ev.ssdpUsn })
              }
              if (ev.tlsCertSubject) {
                clues.push({ label: 'TLS Cert', value: ev.tlsCertSubject })
              }
              if (ev.tcpFingerprint) {
                clues.push({ label: 'TCP OS', value: ev.tcpFingerprint })
              }
              if (ev.openPorts && ev.openPorts.length > 0) {
                clues.push({ label: 'Open Ports', value: ev.openPorts.join(', ') })
              }
              if (ev.mdnsServices && ev.mdnsServices.length > 0) {
                clues.push({ label: 'mDNS', value: ev.mdnsServices.slice(0, 4).join(', ') })
              }
              if (ev.seenIps && ev.seenIps.length > 1) {
                clues.push({ label: 'Seen IPs', value: ev.seenIps.join(', ') })
              }
              if (ev.closestDeviceName && ev.closestMatchScore) {
                clues.push({
                  label: 'Closest Match',
                  value: `${ev.closestDeviceName} (${Math.round(ev.closestMatchScore * 100)}%)`
                })
              }
              if (clues.length === 0) return null
              return (
                <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
                  <span className="inline-flex items-center gap-1 text-text-muted mr-1">
                    <Fingerprint className="w-3 h-3" />
                    Clues:
                  </span>
                  {clues.map((c) => (
                    <span
                      key={c.label}
                      className="px-2 py-0.5 rounded bg-bg-surface-raised border border-border-subtle text-text-secondary font-mono max-w-xs truncate"
                      title={`${c.label}: ${c.value}`}
                    >
                      <span className="text-text-muted">{c.label}:</span> {c.value}
                    </span>
                  ))}
                </div>
              )
            })()}

            {probeResults[threat.id] && (
              <div
                className={`mt-2 text-[11px] px-2.5 py-1.5 rounded-lg border inline-flex items-center gap-2 ${
                  probeResults[threat.id].reachable
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                    : 'bg-bg-surface-raised border-border-subtle text-text-secondary'
                }`}
              >
                <Radio className="w-3.5 h-3.5" />
                {probeResults[threat.id].message}
              </div>
            )}
          </div>
        </div>
        
        {expandedNotes[threat.id] && (
          <div className="mt-2 pl-9">
            <textarea 
              className="w-full bg-bg-surface-raised border border-border-subtle rounded-lg p-3 text-xs text-text-primary focus:outline-none focus:border-accent-primary min-h-[80px]"
              placeholder="Add an investigation note, remediation steps, etc..."
              value={noteEdits[threat.id] !== undefined ? noteEdits[threat.id] : (threat.notes || '')}
              onChange={(e) => setNoteEdits({ ...noteEdits, [threat.id]: e.target.value })}
            />
            <div className="flex justify-end gap-2 mt-2">
              <button 
                onClick={() => setExpandedNotes({ ...expandedNotes, [threat.id]: false })}
                className="px-3 py-1.5 text-[10px] font-bold uppercase tracking-wider text-text-muted hover:text-text-primary"
              >
                Cancel
              </button>
              <button 
                onClick={() => void handleSaveNote(threat.id)}
                className="px-3 py-1.5 bg-accent-primary hover:bg-accent-primary/90 text-text-primary text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors"
              >
                Save Note
              </button>
            </div>
          </div>
        )}

        {!threat.resolved && !expandedNotes[threat.id] && (
          <div className="mt-3 pt-3 border-t border-border-subtle flex items-center justify-between pl-9 flex-wrap gap-3">
            
            <div className="flex items-center gap-3">
              {isUnknownHostname && matchedDeviceId && (
                <div className="flex items-center gap-3 mr-4">
                  <input
                    type="text"
                    placeholder="Assign a hostname..."
                    className="bg-bg-surface-raised border border-border-subtle rounded-lg py-1.5 px-3 text-xs text-text-primary focus:outline-none focus:border-accent-primary w-40"
                    value={hostnameEdits[threat.id] || ''}
                    onChange={(e) => setHostnameEdits({...hostnameEdits, [threat.id]: e.target.value})}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleSetHostnameAndResolve({ ...threat, physicalDeviceId: matchedDeviceId })
                    }}
                  />
                  <button 
                    onClick={() => void handleSetHostnameAndResolve({ ...threat, physicalDeviceId: matchedDeviceId })}
                    disabled={!hostnameEdits[threat.id]}
                    className="px-3 py-1.5 bg-accent-primary hover:bg-accent-primary/90 disabled:opacity-50 disabled:cursor-not-allowed text-text-primary text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors"
                  >
                    Save & Resolve
                  </button>
                </div>
              )}

              {isSshMutation && hasSshKey && (
                <button 
                  onClick={() => void handleAcceptSshKey(threat.id)}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-accent-info hover:bg-accent-info/90 text-text-primary text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors mr-4"
                >
                  <Key className="w-3.5 h-3.5" />
                  Accept New Key
                </button>
              )}

              {!isDeviceInBaseline && (
                <div className="flex items-center gap-2 mr-4">
                  <input
                    type="text"
                    placeholder={`Name this device...`}
                    className="bg-bg-surface-raised border border-border-subtle rounded-lg py-1.5 px-3 text-xs text-text-primary focus:outline-none focus:border-accent-success w-40 transition-colors"
                    value={hostnameEdits[threat.id] || ''}
                    onChange={(e) => setHostnameEdits({...hostnameEdits, [threat.id]: e.target.value})}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleApproveDevice(threat.id, hostnameEdits[threat.id])
                    }}
                  />
                  <button 
                    onClick={() => void handleApproveDevice(threat.id, hostnameEdits[threat.id])}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-accent-success hover:bg-accent-success/90 text-bg-base text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors whitespace-nowrap"
                  >
                    <Network className="w-3.5 h-3.5" />
                    Add Device
                  </button>
                </div>
              )}
              
              {threat.ipAddress && (
                <button
                  onClick={() => void handleProbeThreat(threat.id)}
                  disabled={probingId === threat.id}
                  className="flex items-center gap-1.5 px-3 py-1.5 border border-border-subtle hover:border-sky-400 hover:text-sky-300 text-text-secondary text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors disabled:opacity-50"
                  title="Check if this IP is currently online and run active fingerprint probes"
                >
                  <Radio className={`w-3.5 h-3.5 ${probingId === threat.id ? 'animate-pulse' : ''}`} />
                  {probingId === threat.id ? 'Probing...' : 'Probe Now'}
                </button>
              )}

              <button 
                onClick={() => {
                  setExpandedNotes({ ...expandedNotes, [threat.id]: true })
                  setNoteEdits({ ...noteEdits, [threat.id]: threat.notes || '' })
                }}
                className="flex items-center gap-1.5 px-3 py-1.5 border border-border-subtle hover:border-accent-info hover:text-accent-info text-text-secondary text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors"
              >
                <MessageSquare className="w-3.5 h-3.5" />
                {threat.notes ? 'Edit Note' : 'Add Note'}
              </button>
            </div>

            <button 
              onClick={() => void handleResolve(threat.id)} 
              className="px-3 py-1.5 border border-border-subtle hover:border-text-secondary text-text-secondary hover:text-text-primary text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors ml-auto"
            >
              Mark as Resolved
            </button>
          </div>
        )}
        
        {threat.resolved && !expandedNotes[threat.id] && (
          <div className="mt-2 pt-2 border-t border-border-subtle flex justify-end pl-9 gap-3 items-center">
            {isRogueDevice && !isDeviceInBaseline && (
              <button 
                onClick={() => void handleApproveDevice(threat.id, hostnameEdits[threat.id])}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-accent-success/20 border border-accent-success/50 hover:bg-accent-success/30 text-accent-success text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors mr-auto"
              >
                <Network className="w-3.5 h-3.5" />
                Add to Baseline
              </button>
            )}
            <button 
                onClick={() => {
                  setExpandedNotes({ ...expandedNotes, [threat.id]: true })
                  setNoteEdits({ ...noteEdits, [threat.id]: threat.notes || '' })
                }}
                className="flex items-center gap-1.5 px-3 py-1.5 text-text-muted hover:text-text-primary text-[10px] font-bold uppercase tracking-wider transition-colors"
              >
                <MessageSquare className="w-3.5 h-3.5" />
                {threat.notes ? 'Edit Note' : 'Add Note'}
            </button>
            <button
              onClick={() => void handleUnresolve(threat.id)}
              className="flex items-center gap-1.5 px-3 py-1.5 border border-border-subtle hover:border-accent-warning hover:text-accent-warning text-text-muted text-[10px] font-bold uppercase tracking-wider rounded-lg transition-colors"
              title="Reopen this alert"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Unresolve
            </button>
          </div>
        )}
      </div>
    )
  }

  return (
    <div className="space-y-4 w-full">
      {/* Compact Header with Inline Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border-subtle">
        <div className="flex items-center gap-3">
          <h1 className="text-base font-semibold text-text-primary tracking-tight">Security Alerts</h1>
          <span
            className={`px-2 py-0.5 rounded font-mono text-xs font-medium border ${
              counts.unresolved > 0
                ? 'bg-red-500/10 text-red-400 border-red-500/20'
                : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
            }`}
          >
            {counts.unresolved} unresolved
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setGroupByDevice(!groupByDevice)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border text-xs font-medium transition-colors cursor-pointer ${
              groupByDevice
                ? 'bg-bg-surface-raised border-border-subtle text-text-primary'
                : 'bg-bg-surface border-border-subtle text-text-secondary hover:text-text-primary'
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            {groupByDevice ? 'Grouped by Device' : 'Flat List'}
          </button>

          {activeThreats.length > 0 && (
            <button
              type="button"
              onClick={() => void handleResolveAll()}
              disabled={resolvingAll}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-red-500/10 border border-red-500/25 hover:bg-red-500/20 text-red-400 text-xs font-medium transition-colors disabled:opacity-50 cursor-pointer"
            >
              <CheckCheck className="w-3.5 h-3.5" />
              {resolvingAll ? 'Resolving...' : 'Resolve All'}
            </button>
          )}
        </div>
      </div>

      <div className="space-y-4">
        {/* Active Alerts Section */}
        <div className="space-y-3">
          {activeThreats.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-10 bg-bg-surface border border-border-subtle rounded-lg text-text-muted">
              <ShieldCheck className="w-7 h-7 mb-2 text-emerald-400" />
              <p className="text-xs font-medium text-text-primary">No active alerts</p>
              <p className="text-xs text-text-secondary mt-0.5">All network threats are resolved.</p>
            </div>
          ) : groupByDevice ? (
            <div className="space-y-3">
              {deviceGroups.map((group) => {
                const isCollapsed = collapsedDevices[group.deviceId] ?? false
                const limit = deviceDisplayLimit[group.deviceId] || 10
                const visibleThreats = group.threats.slice(0, limit)
                const hasMore = group.threats.length > limit

                return (
                  <div
                    key={group.deviceId}
                    className="border border-border-subtle rounded-lg bg-bg-surface overflow-hidden"
                  >
                    <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 bg-[#0c0c0e] border-b border-border-subtle">
                      <button
                        type="button"
                        onClick={() =>
                          setCollapsedDevices((prev) => ({
                            ...prev,
                            [group.deviceId]: !isCollapsed
                          }))
                        }
                        className="flex items-center gap-2.5 text-left focus:outline-none cursor-pointer"
                      >
                        {isCollapsed ? (
                          <ChevronRight className="w-4 h-4 text-text-muted" />
                        ) : (
                          <ChevronDown className="w-4 h-4 text-text-muted" />
                        )}
                        <Network className="w-3.5 h-3.5 text-text-secondary" />
                        <span className="font-medium text-xs text-text-primary">{group.name}</span>
                        <span className="text-[11px] font-mono px-1.5 py-0.2 rounded bg-red-500/10 text-red-400 border border-red-500/20">
                          {group.threats.length}
                        </span>
                        <span
                          className={`text-[10px] font-semibold uppercase px-1.5 py-0.2 rounded ${
                            group.highestSeverity === 'CRITICAL'
                              ? 'bg-red-500/15 text-red-400'
                              : group.highestSeverity === 'HIGH'
                              ? 'bg-orange-500/15 text-orange-400'
                              : 'bg-amber-500/15 text-amber-400'
                          }`}
                        >
                          {group.highestSeverity}
                        </span>
                      </button>

                      {group.deviceId !== 'unassociated' && (
                        <button
                          type="button"
                          onClick={() => void handleResolveDevice(group.deviceId)}
                          disabled={resolvingDevice === group.deviceId}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-bg-surface-raised hover:bg-zinc-800 border border-border-subtle text-text-primary text-xs font-medium rounded transition-colors disabled:opacity-50 cursor-pointer"
                        >
                          <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
                          {resolvingDevice === group.deviceId ? 'Resolving...' : 'Resolve Group'}
                        </button>
                      )}
                    </div>

                    {!isCollapsed && (
                      <div className="p-3 space-y-2.5">
                        {visibleThreats.map(renderThreatCard)}

                        {hasMore && (
                          <div className="pt-1 text-center">
                            <button
                              type="button"
                              onClick={() =>
                                setDeviceDisplayLimit((prev) => ({
                                  ...prev,
                                  [group.deviceId]: limit + 50
                                }))
                              }
                              className="px-3 py-1.5 rounded-md bg-bg-surface-raised border border-border-subtle text-xs text-text-secondary hover:text-text-primary font-medium transition-colors cursor-pointer"
                            >
                              Showing {limit} of {group.threats.length} alerts — show more
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          ) : (
            <div className="space-y-2.5">{activeThreats.map(renderThreatCard)}</div>
          )}
        </div>

        {/* Resolved Alerts Section (lazy-loaded & paginated) */}
        {counts.resolved > 0 && (
          <div className="space-y-2.5 pt-2">
            <div className="flex items-center justify-between border-b border-border-subtle pb-2">
              <button
                type="button"
                onClick={() => void handleToggleResolved()}
                className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-text-secondary hover:text-text-primary transition-colors cursor-pointer"
              >
                {showResolved ? (
                  <ChevronDown className="w-4 h-4 text-text-muted" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-text-muted" />
                )}
                <History className="w-3.5 h-3.5 text-text-muted" />
                <span>Resolved History</span>
                <span className="font-mono text-xs font-normal text-text-muted normal-case">
                  ({counts.resolved.toLocaleString()} resolved)
                </span>
              </button>
              <button
                type="button"
                onClick={() => void handleToggleResolved()}
                className="px-2.5 py-1 rounded-md bg-bg-surface-raised border border-border-subtle text-xs text-text-secondary hover:text-text-primary font-medium transition-colors cursor-pointer"
              >
                {showResolved ? 'Hide History' : 'Show Resolved History'}
              </button>
            </div>

            {showResolved && (
              <div className="space-y-2.5">
                {resolvedThreats.map(renderThreatCard)}
                {resolvedThreats.length < counts.resolved && (
                  <div className="pt-2 text-center">
                    <button
                      type="button"
                      disabled={loadingResolved}
                      onClick={() => void fetchResolvedPage(resolvedPage + 1, true)}
                      className="px-4 py-2 rounded-md bg-bg-surface-raised border border-border-subtle text-xs text-text-secondary hover:text-text-primary font-medium transition-colors disabled:opacity-50 cursor-pointer"
                    >
                      {loadingResolved
                        ? 'Loading...'
                        : `Showing ${resolvedThreats.length.toLocaleString()} of ${counts.resolved.toLocaleString()} resolved — Load ${RESOLVED_PAGE_SIZE} more`}
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
