import React from 'react'
import { Identity } from './types'

interface DeviceIdentitiesTabProps {
  identities?: Identity[]
}

export const DeviceIdentitiesTab: React.FC<DeviceIdentitiesTabProps> = ({ identities }) => {
  return (
    <div
      className="bg-bg-surface border border-border-subtle rounded-2xl overflow-x-auto shadow-lg"
      role="region"
      aria-label="Device network identities"
      tabIndex={0}
    >
      <table className="w-full text-left border-collapse">
        <thead>
          <tr className="border-b border-border-subtle bg-bg-surface-raised/40 text-[10px] uppercase tracking-wider font-semibold text-text-secondary">
            <th className="py-4 px-6">IP Address</th>
            <th className="py-4 px-6">MAC Address</th>
            <th className="py-4 px-6">Hostname</th>
            <th className="py-4 px-6">First Seen</th>
            <th className="py-4 px-6">Last Seen</th>
            <th className="py-4 px-6 text-right">State</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border-subtle text-xs">
          {identities?.map((id) => (
            <tr key={id.id} className="hover:bg-bg-surface-raised/30 transition-colors">
              <td className="py-4 px-6 font-mono text-text-primary">{id.ipAddress}</td>
              <td className="py-4 px-6 font-mono text-text-secondary">{id.macAddress}</td>
              <td className="py-4 px-6 text-text-primary">{id.hostname || '-'}</td>
              <td className="py-4 px-6 text-text-muted">
                {new Date(id.firstSeen).toLocaleString()}
              </td>
              <td className="py-4 px-6 text-text-muted">
                {new Date(id.lastSeen).toLocaleString()}
              </td>
              <td className="py-4 px-6 text-right">
                {id.current ? (
                  <span className="px-2 py-0.5 rounded bg-accent-success/15 text-accent-success text-[10px] font-bold uppercase tracking-wider border border-accent-success/20">
                    Active
                  </span>
                ) : (
                  <span className="px-2 py-0.5 rounded bg-bg-surface-raised border border-border-subtle text-text-secondary text-[10px] font-bold uppercase tracking-wider">
                    Historical
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
