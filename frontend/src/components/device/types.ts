export interface Identity {
  id: string
  ipAddress: string
  macAddress: string
  hostname: string
  firstSeen: string
  lastSeen: string
  current: boolean
}

export interface Fingerprint {
  id: string
  version: number
  dhcpOption55: string
  dhcpOption60: string
  tcpFingerprint: string
  mdnsServices: string[]
  ssdpUsn: string
  httpServerHeader: string
  sshHostKeys: string[]
  tlsJa4: string
  tlsCertSubject: string
  openPorts: number[]
  macOui: string
  capturedAt: string
}

export interface CorrelationEvent {
  id: string
  ipAddress: string
  macAddress: string
  hostname: string
  decisionType:
    'NEW_DEVICE' | 'DIRECT_MATCH' | 'HOSTNAME_MATCH' | 'SIMILARITY_MATCH' | 'MAC_RESOLVED'
  confidenceScore: number
  details: string
  timestamp: string
}

export interface StatusHistoryEvent {
  id: string
  status: 'ONLINE' | 'OFFLINE'
  ipAddress: string
  timestamp: string
}

export interface Credential {
  id: string
  label: string
  credentialType: string
  username: string
  port: number
  categories?: string[]
}

export const CREDENTIAL_CATEGORIES = [
  {
    id: 'PKG_MANAGEMENT',
    label: 'Pkg Management (Primary)',
    badgeClass: 'bg-accent-primary/15 text-accent-primary border-accent-primary/30',
  },
  {
    id: 'PKG_MANAGEMENT_FALLBACK',
    label: 'Pkg Management (Fallback)',
    badgeClass: 'bg-accent-warning/15 text-accent-warning border-accent-warning/30',
  },
  {
    id: 'SSH_TERMINAL',
    label: 'SSH Terminal',
    badgeClass: 'bg-accent-success/15 text-accent-success border-accent-success/30',
  },
  {
    id: 'WEB_ADMIN',
    label: 'Web Admin',
    badgeClass: 'bg-border-subtle/60 text-text-secondary border-border-subtle',
  },
  {
    id: 'MONITORING',
    label: 'Monitoring',
    badgeClass: 'bg-border-subtle/60 text-text-secondary border-border-subtle',
  },
  {
    id: 'API',
    label: 'API',
    badgeClass: 'bg-border-subtle/60 text-text-secondary border-border-subtle',
  },
  {
    id: 'GENERAL',
    label: 'General',
    badgeClass: 'bg-border-subtle/60 text-text-secondary border-border-subtle',
  },
] as const

export interface NetworkService {
  id: string
  label: string
  serviceType: string
  protocol: string
  port: number
  manageable: boolean
  discovered: boolean
  firstSeen: string
  lastSeen: string
  sshHostKey: string | null
  sshHostKeyTrusted: boolean
  credential?: Credential
}

export interface NetworkLink {
  id: string
  sourceDevice: { id: string; displayName: string }
  targetDevice: { id: string; displayName: string }
  sourceInterface: string
  targetInterface: string
  discoveryProtocol: string
  lastVerified: string
}

export interface Device {
  id: string
  displayName: string
  deviceType: string
  osFamily: string
  osVersion: string
  manufacturer: string
  model: string
  locationNote: string
  confidenceScore: number
  status: string
  managementState: string
  labels: string[]
  firstSeen: string
  lastSeen: string
  identities: Identity[]
  fingerprints: Fingerprint[]
  credentials: Credential[]
  services: NetworkService[]
  portScanState: string
  osProfile?: {
    id: string
    slug: string
    displayName: string
  }
  rebootRequired?: boolean
  updatesLastCheckedAt?: string
}
