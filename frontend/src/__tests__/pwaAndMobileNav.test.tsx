import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import fs from 'node:fs'
import path from 'node:path'
import { LayoutDashboard, Server } from 'lucide-react'
import { MobileNavDrawer } from '../components/MobileNavDrawer'

vi.mock('@tanstack/react-router', () => ({
  Link: ({
    to,
    children,
    onClick,
    className
  }: {
    to: string
    children: React.ReactNode
    onClick?: () => void
    className?: string
  }) => (
    <a href={to} onClick={onClick} className={className}>
      {children}
    </a>
  )
}))

describe('PWA assets', () => {
  const publicDir = path.resolve(import.meta.dirname, '../../public')

  it('provides a valid standalone web app manifest with required Android icons', () => {
    const manifestPath = path.join(publicDir, 'manifest.webmanifest')
    expect(fs.existsSync(manifestPath)).toBe(true)

    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8')) as {
      name: string
      short_name: string
      display: string
      start_url: string
      icons: Array<{ src: string; sizes: string; purpose?: string }>
    }

    expect(manifest.short_name).toBe('LanAlmanac')
    expect(manifest.display).toBe('standalone')
    expect(manifest.start_url).toBe('/')

    const sizes = manifest.icons.map((i) => i.sizes)
    expect(sizes).toContain('192x192')
    expect(sizes).toContain('512x512')
    expect(manifest.icons.some((i) => i.purpose === 'maskable')).toBe(true)

    for (const icon of manifest.icons) {
      const iconFile = path.join(publicDir, icon.src.replace(/^\//, ''))
      expect(fs.existsSync(iconFile)).toBe(true)
    }
  })

  it('ships a service worker that never caches API, WebSocket, or operational endpoints', () => {
    const swPath = path.join(publicDir, 'sw.js')
    expect(fs.existsSync(swPath)).toBe(true)
    const swSource = fs.readFileSync(swPath, 'utf-8')
    expect(swSource).toContain("'/api/'")
    expect(swSource).toContain("'/ws/'")
    expect(swSource).toContain("'/q/'")
  })
})

describe('MobileNavDrawer', () => {
  const navGroups = [
    {
      label: 'Monitor',
      items: [
        { name: 'Dashboard', icon: LayoutDashboard, path: '/' },
        { name: 'Devices', icon: Server, path: '/devices' }
      ]
    }
  ]

  it('renders navigation items, install button when available, and closes on close button click', () => {
    const onClose = vi.fn()
    const onInstall = vi.fn()
    const onLogout = vi.fn()

    render(
      <MobileNavDrawer
        id="mobile-nav-drawer"
        isOpen={true}
        onClose={onClose}
        navGroups={navGroups}
        user={{ username: 'admin' }}
        isAdmin={true}
        canInstall={true}
        onInstall={onInstall}
        onLogout={onLogout}
      />
    )

    expect(screen.getByRole('dialog', { name: 'Navigation menu', hidden: true })).toBeInTheDocument()
    expect(screen.getByText('Dashboard')).toBeInTheDocument()
    expect(screen.getByText('Devices')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Install App/i, hidden: true }))
    expect(onInstall).toHaveBeenCalledTimes(1)

    fireEvent.click(screen.getByRole('button', { name: 'Close navigation menu', hidden: true }))
    expect(onClose).toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Sign Out', hidden: true }))
    expect(onLogout).toHaveBeenCalledTimes(1)
  })
})
