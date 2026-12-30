import React, { useEffect, useRef, useCallback } from 'react'
import { Link } from '@tanstack/react-router'
import { Network, X, LogOut, Download } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'

export interface NavItem {
  name: string
  icon: LucideIcon
  path: string
}

export interface NavGroup {
  label: string
  items: NavItem[]
}

interface MobileNavDrawerProps {
  id: string
  isOpen: boolean
  onClose: () => void
  navGroups: NavGroup[]
  user: { username: string } | null
  isAdmin: boolean
  canInstall: boolean
  onInstall: () => void
  onLogout: () => void
}

export const MobileNavDrawer: React.FC<MobileNavDrawerProps> = ({
  id,
  isOpen,
  onClose,
  navGroups,
  user,
  isAdmin,
  canInstall,
  onInstall,
  onLogout
}) => {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const scrollerRef = useRef<HTMLDivElement>(null)
  const sheetRef = useRef<HTMLElement>(null)
  const onCloseRef = useRef(onClose)

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  const slideOutAndClose = useCallback(() => {
    const dialog = dialogRef.current
    const scroller = scrollerRef.current
    if (!dialog) {
      onCloseRef.current()
      return
    }

    if (
      scroller &&
      typeof scroller.scrollTo === 'function' &&
      scroller.offsetWidth > 0 &&
      typeof IntersectionObserver !== 'undefined'
    ) {
      scroller.scrollTo({ left: scroller.offsetWidth, behavior: 'auto' })
    } else {
      if (typeof dialog.close === 'function' && dialog.open) {
        dialog.close()
      }
      onCloseRef.current()
    }
  }, [])

  // Observe sheet visibility to finalize closing after swipe or programmatic slide-out.
  useEffect(() => {
    const dialog = dialogRef.current
    const sheet = sheetRef.current
    if (!dialog || !sheet || typeof IntersectionObserver === 'undefined') return

    const visibleThreshold = 1 / Math.max(window.innerWidth || 360, 1)

    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[entries.length - 1]
        if (!entry) return
        if (entry.intersectionRatio < visibleThreshold && dialog.open) {
          if (typeof dialog.close === 'function') {
            dialog.close()
          }
          onCloseRef.current()
        }
      },
      { root: dialog, threshold: [visibleThreshold, 1] }
    )

    observer.observe(sheet)
    return () => observer.disconnect()
  }, [])

  // Fallback backdrop opacity driver for browsers without CSS scroll-driven animations.
  useEffect(() => {
    const dialog = dialogRef.current
    const scroller = scrollerRef.current
    const sheet = sheetRef.current
    if (!dialog || !scroller || !sheet) return

    const supportsScrollTimeline =
      typeof CSS !== 'undefined' &&
      typeof CSS.supports === 'function' &&
      CSS.supports('animation-timeline: scroll()')

    if (supportsScrollTimeline) return

    const handleScroll = () => {
      const sheetWidth = sheet.offsetWidth || 1
      const ratio = Math.max(0, Math.min(1, 1 - scroller.scrollLeft / sheetWidth))
      dialog.style.setProperty('--drawer-backdrop', String(ratio))
    }

    scroller.addEventListener('scroll', handleScroll, { passive: true })
    return () => scroller.removeEventListener('scroll', handleScroll)
  }, [])

  // Open/close native <dialog> when isOpen changes.
  useEffect(() => {
    const dialog = dialogRef.current
    const scroller = scrollerRef.current
    if (!dialog) return

    let cancelled = false

    const openDialog = async () => {
      if (!dialog.open) {
        if (typeof dialog.showModal === 'function') {
          dialog.showModal()
        } else {
          dialog.setAttribute('open', '')
        }
      }

      if (!scroller || typeof scroller.scrollTo !== 'function') {
        dialog.style.setProperty('--drawer-backdrop', '1')
        return
      }

      const supportsInitialTarget =
        typeof CSS !== 'undefined' &&
        typeof CSS.supports === 'function' &&
        CSS.supports('scroll-initial-target', 'nearest')

      if (!supportsInitialTarget && scroller.offsetWidth > 0) {
        scroller.scrollTo({ left: scroller.offsetWidth, behavior: 'instant' })
        await new Promise<void>((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(() => resolve()))
        )
        if (cancelled) return
      }

      scroller.scrollTo({ left: 0, behavior: 'auto' })
      if (
        typeof CSS === 'undefined' ||
        typeof CSS.supports !== 'function' ||
        !CSS.supports('animation-timeline: scroll()')
      ) {
        dialog.style.setProperty('--drawer-backdrop', '1')
      }
    }

    if (isOpen) {
      void openDialog()
    } else if (dialog.open) {
      if (typeof dialog.close === 'function') {
        dialog.close()
      } else {
        dialog.removeAttribute('open')
      }
    }

    return () => {
      cancelled = true
    }
  }, [isOpen])

  // Close drawer cleanly when Escape is pressed.
  const handleCancel = (event: React.SyntheticEvent<HTMLDialogElement>) => {
    if (event.nativeEvent.cancelable) {
      event.preventDefault()
      slideOutAndClose()
    } else {
      onClose()
    }
  }

  // Light-dismiss when tapping outside the drawer sheet (attached natively on <dialog>).
  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const handleClick = (event: MouseEvent) => {
      if (sheetRef.current && !sheetRef.current.contains(event.target as Node)) {
        slideOutAndClose()
      }
    }
    dialog.addEventListener('click', handleClick)
    return () => dialog.removeEventListener('click', handleClick)
  }, [slideOutAndClose])

  return (
    <dialog
      ref={dialogRef}
      id={id}
      className="mobile-drawer md:hidden"
      aria-label="Navigation menu"
      onCancel={handleCancel}
    >
      <div ref={scrollerRef} className="mobile-drawer-scroller">
        <nav
          ref={sheetRef}
          aria-label="Primary navigation"
          className="mobile-drawer-sheet bg-[#0c0c0e] border-r border-border-subtle text-text-primary flex flex-col"
        >
          {/* Drawer Header */}
          <div className="min-h-14 border-b border-border-subtle flex items-center justify-between px-4 pt-[env(safe-area-inset-top)] shrink-0">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="flex-shrink-0 w-7 h-7 rounded bg-accent-primary flex items-center justify-center">
                <Network className="w-4 h-4 text-white" aria-hidden="true" />
              </div>
              <span className="font-semibold text-sm tracking-tight text-text-primary truncate">
                LanAlmanac
              </span>
            </div>
            <button
              type="button"
              autoFocus
              onClick={slideOutAndClose}
              aria-label="Close navigation menu"
              className="w-11 h-11 -mr-2 rounded-md flex items-center justify-center text-text-secondary hover:text-text-primary hover:bg-bg-surface-raised transition-colors cursor-pointer"
            >
              <X className="w-5 h-5" aria-hidden="true" />
            </button>
          </div>

          {/* Drawer Links */}
          <div className="flex-1 py-3 px-3 space-y-4 overflow-y-auto">
            {navGroups.map((group) => (
              <div key={group.label} className="space-y-1">
                <div className="px-2.5 pt-1 pb-1 text-[11px] font-medium uppercase tracking-wider text-text-muted">
                  {group.label}
                </div>
                {group.items.map((item) => (
                  <Link
                    key={item.path}
                    to={item.path}
                    onClick={slideOutAndClose}
                    activeProps={{
                      className: 'bg-bg-surface-raised border-border-subtle text-text-primary font-medium'
                    }}
                    inactiveProps={{
                      className:
                        'hover:bg-bg-surface-raised/60 border-transparent text-text-secondary hover:text-text-primary'
                    }}
                    className="flex items-center gap-3 px-3 min-h-11 rounded-md border text-sm transition-colors cursor-pointer"
                  >
                    <item.icon className="w-4 h-4 flex-shrink-0 opacity-85" aria-hidden="true" />
                    <span className="truncate">{item.name}</span>
                  </Link>
                ))}
              </div>
            ))}
          </div>

          {/* Drawer Footer */}
          <div className="border-t border-border-subtle p-3 pb-[max(0.75rem,env(safe-area-inset-bottom))] space-y-2 shrink-0">
            <div className="flex items-center justify-between px-1.5 py-1">
              <div className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 select-none">
                <span className="w-2 h-2 rounded-full bg-emerald-400" />
                <span>Core Online</span>
              </div>
              {canInstall && (
                <button
                  type="button"
                  onClick={() => {
                    slideOutAndClose()
                    onInstall()
                  }}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-accent-primary/15 border border-accent-primary/30 text-accent-primary text-xs font-medium hover:bg-accent-primary/25 transition-colors cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Install App</span>
                </button>
              )}
            </div>

            <div className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-md bg-bg-surface border border-border-subtle">
              {user && (
                <div className="flex items-center gap-2.5 min-w-0">
                  <div className="w-7 h-7 rounded-full bg-bg-surface-raised border border-border-subtle flex items-center justify-center text-text-primary font-semibold text-xs shrink-0">
                    {user.username.charAt(0).toUpperCase()}
                  </div>
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-text-primary truncate leading-tight">
                      {user.username}
                    </p>
                    <p className="text-[11px] text-text-muted truncate leading-tight">
                      {isAdmin ? 'Admin' : 'User'}
                    </p>
                  </div>
                </div>
              )}
              <button
                type="button"
                onClick={() => {
                  slideOutAndClose()
                  onLogout()
                }}
                title="Sign Out"
                aria-label="Sign Out"
                className="w-10 h-10 rounded flex items-center justify-center text-text-secondary hover:text-accent-danger hover:bg-accent-danger/10 transition-colors cursor-pointer shrink-0"
              >
                <LogOut className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </div>
        </nav>
      </div>
    </dialog>
  )
}
