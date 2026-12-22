import React from 'react'
import { useParams, Link } from '@tanstack/react-router'
import { Terminal } from '../components/Terminal'
import { ArrowLeft } from 'lucide-react'

export const TerminalPage: React.FC = () => {
  const params = useParams({ strict: false }) as { deviceId?: string; credId?: string }
  const deviceId = params.deviceId || ''
  const credId = params.credId || ''

  const searchParams = new URLSearchParams(window.location.search)
  const sessionId = searchParams.get('sessionId')

  if (!deviceId || !credId) {
    return (
      <div className="flex flex-col items-center justify-center h-full p-8 text-text-secondary">
        <p className="text-sm">Invalid device or credential parameter.</p>
        <Link to="/devices" className="mt-4 text-xs text-accent-primary hover:underline">
          Return to Devices
        </Link>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-[calc(100vh-2rem)] w-full gap-2 p-2">
      <div className="flex items-center justify-between px-2 select-none">
        <Link
          to="/devices/$id"
          params={{ id: deviceId }}
          className="flex items-center gap-1.5 text-xs text-text-secondary hover:text-text-primary transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Device</span>
        </Link>
        <span className="text-[11px] font-mono text-text-muted">
          Standalone Console &bull; Device {deviceId.slice(0, 8)}
        </span>
      </div>
      <div className="flex-1 w-full h-full overflow-hidden">
        <Terminal
          deviceId={deviceId}
          credentialId={credId}
          sessionId={sessionId}
          isStandalone={true}
        />
      </div>
    </div>
  )
}

