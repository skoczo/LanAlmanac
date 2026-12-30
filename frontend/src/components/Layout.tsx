import React, { useState, useEffect } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { useAuth } from '../lib/auth/auth-context'
import {
  LayoutDashboard,
  Server,
  Network,
  KeyRound,
  LogOut,
  Bell,
  ChevronLeft,
  ChevronRight,
  X,
  ShieldAlert,
  Box,
  Settings,
  FileClock,
  Menu,
  Download
} from 'lucide-react'
import { VaultUnsealModal } from './VaultUnsealModal'
import { FirstRunSetupBanner } from './FirstRunSetupBanner'
import { ErrorBoundary } from './ErrorBoundary'
import { MobileNavDrawer, type NavGroup } from './MobileNavDrawer'
import { usePwaInstall } from '../lib/pwa'

interface ToastMessage {
  id: string
  type: string
  title: string
  text: string
}

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, logout, apiClient } = useAuth()
  const [isCollapsed, setIsCollapsed] = useState(false)
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false)
  const [toasts, setToasts] = useState<ToastMessage[]>([])
  const [notificationHistory, setNotificationHistory] = useState<ToastMessage[]>([])
  const [showNotifications, setShowNotifications] = useState(false)
  const { canInstall, promptInstall } = usePwaInstall()
  const navigate = useNavigate()

  useEffect(() => {
    let ws: WebSocket | undefined
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined
    let cancelled = false

    const connect = async () => {
      try {
        const { ticket } = await apiClient<{ ticket: string }>('/api/auth/ticket', {
          method: 'POST',
          body: JSON.stringify({ purpose: 'ws-events', resourceId: null })
        })
        if (cancelled) return

        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
        const host = window.location.host
        const wsUrl = `${protocol}//${host}/ws/events?ticket=${encodeURIComponent(ticket)}`
        LOG_ws_connect(wsUrl)
        ws = new WebSocket(wsUrl)

        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data)
            const isAlarm = data.type === 'ALARM'
            const isActivity = data.type === 'ACTIVITY'

            if (isActivity) {
              return
            }

            let title = 'Status Update'
            const ipSuffix = data.ipAddress ? ` (${data.ipAddress})` : ''
            let text = `${data.displayName}${ipSuffix} is now ${data.status}`

            if (isAlarm) {
              title = 'Security Alert'
              text = data.message
            } else if (data.type === 'NEW_DEVICE') {
              title = 'New Host Discovered'
            }

            const newToast: ToastMessage = {
              id: Math.random().toString(),
              type: data.type,
              title: title,
              text: text
            }

            setToasts((prev) => {
              if (prev.some(t => t.text === newToast.text && t.type === newToast.type)) {
                return prev
              }
              return [...prev, newToast]
            })
            setNotificationHistory((prev) => {
              if (prev.some(t => t.text === newToast.text && t.type === newToast.type)) {
                return prev
              }
              return [newToast, ...prev].slice(0, 50)
            })

            const timeoutDuration = isAlarm ? 15000 : 4500
            setTimeout(() => {
              setToasts((prev) => prev.filter((t) => t.id !== newToast.id))
            }, timeoutDuration)
          } catch (err) {
            console.error('Failed to parse WebSocket message', err)
          }
        }

        ws.onclose = () => {
          if (!cancelled) {
            reconnectTimer = setTimeout(() => { void connect() }, 3000)
          }
        }

        ws.onerror = (err) => {
          console.error('WebSocket error occurred', err)
        }
      } catch (err) {
        if (!cancelled) {
          console.error('Failed to obtain events WebSocket ticket', err)
          reconnectTimer = setTimeout(() => { void connect() }, 5000)
        }
      }
    }

    void connect()

    return () => {
      cancelled = true
      if (ws) ws.close()
      clearTimeout(reconnectTimer)
    }
  }, [apiClient])

  const LOG_ws_connect = (url: string) => {
    console.log(`Connecting to events WebSocket stream: ${url}`)
  }

  const dismissToast = (id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id))
  }

  const handleLogout = async () => {
    await logout()
    void navigate({ to: '/login' })
  }

  const isAdmin = Boolean(user?.roles?.includes('gnm-admin'))

  const navGroups: NavGroup[] = [
    {
      label: 'Monitor',
      items: [
        { name: 'Dashboard', icon: LayoutDashboard, path: '/' },
        { name: 'Devices', icon: Server, path: '/devices' },
        { name: 'Network Map', icon: Network, path: '/topology' },
      ]
    },
    {
      label: 'Operations',
      items: [
        { name: 'Containers', icon: Box, path: '/containers' },
        { name: 'Vulnerabilities', icon: ShieldAlert, path: '/vulnerabilities' },
        { name: 'Vault', icon: KeyRound, path: '/vault' },
      ]
    },
    {
      label: 'System',
      items: [
        { name: 'Alerts', icon: Bell, path: '/alerts' },
        ...(isAdmin ? [{ name: 'Audit Log', icon: FileClock, path: '/audit' }] : []),
        { name: 'Settings', icon: Settings, path: '/settings' },
      ]
    }
  ]

  return (
    <div className="h-dvh bg-bg-base text-text-primary flex flex-col md:flex-row overflow-hidden">
      {/* Mobile Top Header */}
      <header className="md:hidden shrink-0 bg-[#0c0c0e] border-b border-border-subtle pt-[env(safe-area-inset-top)] z-30 relative">
        <div className="h-13 px-2.5 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0">
            <button
              type="button"
              onClick={() => setIsMobileNavOpen(true)}
              aria-label="Open navigation menu"
              aria-expanded={isMobileNavOpen}
              aria-controls="mobile-nav-drawer"
              className="w-11 h-11 rounded-md flex items-center justify-center text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised transition-colors cursor-pointer shrink-0"
            >
              <Menu className="w-5 h-5" aria-hidden="true" />
            </button>
            <Link to="/" className="flex items-center gap-2 min-w-0">
              <div className="flex-shrink-0 w-6 h-6 rounded bg-accent-primary flex items-center justify-center">
                <Network className="w-3.5 h-3.5 text-white" aria-hidden="true" />
              </div>
              <span className="font-semibold text-sm tracking-tight text-text-primary truncate">
                LanAlmanac
              </span>
            </Link>
          </div>

          <div className="flex items-center gap-1 shrink-0">
            {canInstall && (
              <button
                type="button"
                onClick={() => void promptInstall()}
                title="Install App"
                aria-label="Install App"
                className="w-11 h-11 rounded-md flex items-center justify-center text-accent-primary hover:bg-accent-primary/15 transition-colors cursor-pointer"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
              </button>
            )}
            <button
              type="button"
              onClick={() => setShowNotifications(!showNotifications)}
              title="Notifications"
              aria-label="Notifications"
              aria-expanded={showNotifications}
              className="w-11 h-11 rounded-md flex items-center justify-center text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised transition-colors relative cursor-pointer"
            >
              <Bell className="w-4 h-4" aria-hidden="true" />
              {notificationHistory.length > 0 && (
                <span className="absolute top-2.5 right-2.5 w-2 h-2 rounded-full bg-accent-warning" />
              )}
            </button>
          </div>
        </div>

        {/* Mobile Notifications Popover */}
        {showNotifications && (
          <div className="md:hidden absolute top-full right-2.5 mt-1.5 w-[min(20rem,calc(100vw-1.25rem))] bg-bg-surface border border-border-subtle rounded-lg shadow-2xl z-50 overflow-hidden flex flex-col max-h-[380px]">
            <div className="px-3 py-2 border-b border-border-subtle flex justify-between items-center bg-bg-surface-raised">
              <h3 className="text-xs font-semibold text-text-primary">Notifications</h3>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setNotificationHistory([])}
                  className="text-[11px] text-text-secondary hover:text-accent-danger transition-colors cursor-pointer"
                >
                  Clear all
                </button>
                <button
                  type="button"
                  onClick={() => setShowNotifications(false)}
                  aria-label="Close notifications"
                  className="text-text-secondary hover:text-text-primary cursor-pointer p-1"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
            <div className="overflow-y-auto flex-1 divide-y divide-border-subtle">
              {notificationHistory.length === 0 ? (
                <p className="text-xs text-text-muted text-center py-6">No notifications</p>
              ) : (
                notificationHistory.map((notif) => (
                  <div key={notif.id} className="px-3 py-2.5 hover:bg-bg-surface-raised/50 transition-colors">
                    <div className="flex gap-2.5 items-start">
                      <div
                        className={`w-1.5 h-1.5 rounded-full mt-1.5 flex-shrink-0 ${
                          notif.type === 'ALARM'
                            ? 'bg-accent-danger'
                            : notif.type === 'NEW_DEVICE'
                            ? 'bg-accent-primary'
                            : 'bg-accent-info'
                        }`}
                      />
                      <div className="min-w-0">
                        <h4 className="text-xs font-medium text-text-primary">{notif.title}</h4>
                        <p className="text-xs text-text-secondary mt-0.5 break-words">{notif.text}</p>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </header>

      {/* Mobile Swipeable Navigation Drawer */}
      <MobileNavDrawer
        id="mobile-nav-drawer"
        isOpen={isMobileNavOpen}
        onClose={() => setIsMobileNavOpen(false)}
        navGroups={navGroups}
        user={user}
        isAdmin={isAdmin}
        canInstall={canInstall}
        onInstall={() => void promptInstall()}
        onLogout={handleLogout}
      />

      {/* Desktop Compact Sidebar */}
      <aside
        className={`hidden md:flex bg-[#0c0c0e] border-r border-border-subtle flex-col shrink-0 transition-all duration-200 z-20 ${
          isCollapsed ? 'w-14' : 'w-56'
        }`}
      >
        {/* Brand + Collapse */}
        <div className="h-12 border-b border-border-subtle flex items-center justify-between px-3 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <div className="flex-shrink-0 w-6 h-6 rounded bg-accent-primary flex items-center justify-center">
              <Network className="w-3.5 h-3.5 text-white" />
            </div>
            {!isCollapsed && (
              <span className="font-semibold text-sm tracking-tight text-text-primary truncate">
                LanAlmanac
              </span>
            )}
          </div>
          <button
            onClick={() => setIsCollapsed(!isCollapsed)}
            title={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="p-1 rounded hover:bg-bg-surface-raised text-text-secondary hover:text-text-primary cursor-pointer hidden md:block"
          >
            {isCollapsed ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronLeft className="w-3.5 h-3.5" />}
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 py-2 px-2 space-y-3 overflow-y-auto">
          {navGroups.map((group) => (
            <div key={group.label} className="space-y-0.5">
              {!isCollapsed && (
                <div className="px-2 pt-1 pb-1 text-[11px] font-medium uppercase tracking-wider text-text-muted">
                  {group.label}
                </div>
              )}
              {group.items.map((item) => (
                <Link
                  key={item.path}
                  to={item.path}
                  title={isCollapsed ? item.name : undefined}
                  activeProps={{
                    className: 'bg-bg-surface-raised border-border-subtle text-text-primary font-medium'
                  }}
                  inactiveProps={{
                    className: 'hover:bg-bg-surface-raised/60 border-transparent text-text-secondary hover:text-text-primary'
                  }}
                  className={`flex items-center gap-2.5 px-2.5 py-1.5 rounded-md border text-[13px] transition-colors cursor-pointer ${
                    isCollapsed ? 'justify-center px-0' : ''
                  }`}
                >
                  <item.icon className="w-4 h-4 flex-shrink-0 opacity-85" />
                  {!isCollapsed && <span className="truncate">{item.name}</span>}
                </Link>
              ))}
            </div>
          ))}
        </nav>

        {/* System Status + Notifications + User Row (never clipped) */}
        <div className="border-t border-border-subtle p-2 space-y-1.5 shrink-0 relative">
          {/* Status & Notifications Row */}
          <div className={`flex items-center ${isCollapsed ? 'flex-col gap-1.5' : 'justify-between px-1.5 py-1'}`}>
            <div
              title="Core Engine Online"
              className="inline-flex items-center gap-1.5 text-[11px] font-medium text-emerald-400 select-none"
            >
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              {!isCollapsed && <span>Core Online</span>}
            </div>

            <button
              onClick={() => setShowNotifications(!showNotifications)}
              title="Notifications"
              aria-label="Notifications"
              className="p-1 rounded hover:bg-bg-surface-raised text-text-secondary hover:text-text-primary transition-colors relative cursor-pointer"
            >
              <Bell className="w-3.5 h-3.5" aria-hidden="true" />
              {notificationHistory.length > 0 && (
                <span className="absolute top-0.5 right-0.5 w-1.5 h-1.5 rounded-full bg-accent-warning" />
              )}
            </button>
          </div>

          {canInstall && (
            <button
              type="button"
              onClick={() => void promptInstall()}
              title="Install LanAlmanac App"
              className={`w-full flex items-center gap-2 rounded-md bg-accent-primary/15 border border-accent-primary/30 text-accent-primary hover:bg-accent-primary/25 transition-colors cursor-pointer text-xs font-medium ${
                isCollapsed ? 'justify-center p-1.5' : 'px-2 py-1.5'
              }`}
            >
              <Download className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              {!isCollapsed && <span className="truncate">Install App</span>}
            </button>
          )}

          {/* Notifications Popover */}
          {showNotifications && (
            <div className="absolute bottom-full left-2 mb-2 w-80 bg-bg-surface border border-border-subtle rounded-lg shadow-2xl z-50 overflow-hidden flex flex-col max-h-[380px]">
              <div className="px-3 py-2 border-b border-border-subtle flex justify-between items-center bg-bg-surface-raised">
                <h3 className="text-xs font-semibold text-text-primary">Notifications</h3>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setNotificationHistory([])}
                    className="text-[11px] text-text-secondary hover:text-accent-danger transition-colors cursor-pointer"
                  >
                    Clear all
                  </button>
                  <button
                    onClick={() => setShowNotifications(false)}
                    className="text-text-secondary hover:text-text-primary cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
              <div className="overflow-y-auto flex-1 divide-y divide-border-subtle">
                {notificationHistory.length === 0 ? (
                  <p className="text-xs text-text-muted text-center py-6">No notifications</p>
                ) : (
                  notificationHistory.map(notif => (
                    <div key={notif.id} className="px-3 py-2.5 hover:bg-bg-surface-raised/50 transition-colors">
                      <div className="flex gap-2.5 items-start">
                        <div className={`w-1.5 h-1.5 rounded-full mt-1.5 flex-shrink-0 ${
                          notif.type === 'ALARM' ? 'bg-accent-danger' :
                          notif.type === 'NEW_DEVICE' ? 'bg-accent-primary' : 'bg-accent-info'
                        }`} />
                        <div className="min-w-0">
                          <h4 className="text-xs font-medium text-text-primary">{notif.title}</h4>
                          <p className="text-xs text-text-secondary mt-0.5 break-words">{notif.text}</p>
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* Compact User + Sign Out Row */}
          <div className={`flex items-center ${isCollapsed ? 'justify-center' : 'justify-between gap-2 px-1.5 py-1'} rounded-md bg-bg-surface border border-border-subtle`}>
            {!isCollapsed && user && (
              <div className="flex items-center gap-2 min-w-0">
                <div className="w-6 h-6 rounded-full bg-bg-surface-raised border border-border-subtle flex items-center justify-center text-text-primary font-semibold text-xs shrink-0">
                  {user.username.charAt(0).toUpperCase()}
                </div>
                <div className="min-w-0">
                  <p className="text-xs font-medium text-text-primary truncate leading-tight">{user.username}</p>
                  <p className="text-[10px] text-text-muted truncate leading-tight">
                    {isAdmin ? 'Admin' : 'User'}
                  </p>
                </div>
              </div>
            )}
            <button
              onClick={handleLogout}
              title="Sign Out"
              aria-label="Sign Out"
              className="p-1.5 rounded text-text-secondary hover:text-accent-danger hover:bg-accent-danger/10 transition-colors cursor-pointer shrink-0"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area — Full-width fluid workspace */}
      <div className="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden">
        <FirstRunSetupBanner />
        <main className="flex-1 overflow-y-auto px-3 py-3 sm:px-5 sm:py-4 pb-[max(1rem,env(safe-area-inset-bottom))] relative">
          <ErrorBoundary>
            {children}
          </ErrorBoundary>
        </main>
      </div>

      {/* Floating Toast Notification Container */}
      <div className="fixed bottom-[max(1rem,env(safe-area-inset-bottom))] right-3 left-3 sm:left-auto sm:right-4 z-50 flex flex-col gap-2 sm:max-w-sm sm:w-full pointer-events-none">
        {toasts.map((toast) => (
          <div
            key={toast.id}
            className={`pointer-events-auto px-3.5 py-2.5 rounded-lg border bg-bg-surface shadow-xl flex gap-2.5 items-start transition-all ${
              toast.type === 'ALARM'
                ? 'border-accent-danger/40'
                : toast.type === 'NEW_DEVICE'
                ? 'border-accent-primary/30'
                : 'border-border-subtle'
            }`}
          >
            <div
              className={`w-1.5 h-1.5 rounded-full mt-1.5 flex-shrink-0 ${
                toast.type === 'ALARM' ? 'bg-accent-danger'
                : toast.type === 'NEW_DEVICE' ? 'bg-accent-primary' : 'bg-accent-info'
              }`}
            />
            <div className="flex-1 min-w-0">
              <h4 className="text-xs font-semibold text-text-primary">
                {toast.title}
              </h4>
              <p className="text-xs text-text-secondary mt-0.5 leading-snug line-clamp-2 break-all">
                {toast.text}
              </p>
              {toast.type === 'ALARM' && (
                <Link to="/alerts" className="text-accent-danger text-xs font-medium mt-1 inline-block hover:underline cursor-pointer">
                  View Alert Details &rarr;
                </Link>
              )}
            </div>
            <button
              onClick={() => dismissToast(toast.id)}
              className="p-0.5 rounded hover:bg-bg-surface-raised text-text-muted hover:text-text-primary cursor-pointer transition-colors"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        ))}
      </div>

      <VaultUnsealModal />
    </div>
  )
}
