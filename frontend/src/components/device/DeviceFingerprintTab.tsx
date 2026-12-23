import React from 'react'
import { Fingerprint } from './types'

interface DeviceFingerprintTabProps {
  fingerprint: Fingerprint
}

export const DeviceFingerprintTab: React.FC<DeviceFingerprintTabProps> = ({ fingerprint }) => {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
      <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-4 shadow-lg">
        <h3 className="font-bold text-sm tracking-tight">Active Networking Probes</h3>
        <div className="space-y-3.5 text-xs">
          <div className="border-b border-border-subtle/50 pb-2.5">
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              DHCP Option 55 Sequence
            </p>
            <p className="font-mono text-xs text-text-primary mt-1 select-all">
              {fingerprint.dhcpOption55 || 'No DHCP option sniffing logged'}
            </p>
          </div>
          <div className="border-b border-border-subtle/50 pb-2.5">
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              TCP p0f Stack Signature
            </p>
            <p className="font-mono text-xs text-text-primary mt-1">
              {fingerprint.tcpFingerprint || '-'}
            </p>
          </div>
          <div className="border-b border-border-subtle/50 pb-2.5">
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              DHCP Vendor Code (Option 60)
            </p>
            <p className="font-mono text-xs text-text-primary mt-1">
              {fingerprint.dhcpOption60 || '-'}
            </p>
          </div>
          <div className="border-b border-border-subtle/50 pb-2.5">
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              UPnP SSDP USN
            </p>
            <p className="font-mono text-xs text-text-primary mt-1 break-all">
              {fingerprint.ssdpUsn || '-'}
            </p>
          </div>
          <div>
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              TLS Client JA4 Hash
            </p>
            <p className="font-mono text-xs text-text-primary mt-1">{fingerprint.tlsJa4 || '-'}</p>
          </div>
          <div>
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              SSH Host Keys (SHA256)
            </p>
            <div className="flex flex-col gap-1.5 mt-1">
              {fingerprint.sshHostKeys?.map((key) => (
                <p
                  key={key}
                  className="font-mono text-[9px] text-text-primary break-all bg-bg-base p-1.5 rounded border border-border-subtle"
                >
                  {key}
                </p>
              )) || <p className="font-mono text-xs text-text-primary">-</p>}
            </div>
          </div>
        </div>
      </div>

      <div className="bg-bg-surface border border-border-subtle rounded-2xl p-6 space-y-4 shadow-lg">
        <h3 className="font-bold text-sm tracking-tight">Service Banners & Ports</h3>
        <div className="space-y-3.5 text-xs">
          <div className="border-b border-border-subtle/50 pb-2.5">
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              HTTP Server Header
            </p>
            <p className="font-mono text-xs text-text-primary mt-1">
              {fingerprint.httpServerHeader || '-'}
            </p>
          </div>
          <div className="border-b border-border-subtle/50 pb-2.5">
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              SSL Subject Name (CN)
            </p>
            <p className="font-mono text-xs text-text-primary mt-1">
              {fingerprint.tlsCertSubject || '-'}
            </p>
          </div>
          <div>
            <p className="text-[10px] text-text-muted uppercase font-bold tracking-wider">
              Open Ports Scan
            </p>
            <div className="flex flex-wrap gap-1.5 mt-1.5">
              {fingerprint.openPorts?.map((port) => (
                <span
                  key={port}
                  className="px-2 py-0.5 rounded font-mono bg-bg-surface-raised border border-border-subtle text-accent-info text-[10px] font-bold"
                >
                  {port}
                </span>
              )) || '-'}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
