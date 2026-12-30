import { useEffect, useState, useCallback } from 'react'

interface BeforeInstallPromptEvent extends Event {
  readonly platforms: string[]
  readonly userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>
  prompt(): Promise<void>
}

let deferredInstallPrompt: BeforeInstallPromptEvent | null = null
const listeners = new Set<() => void>()

function notifyListeners() {
  listeners.forEach((listener) => listener())
}

let pwaListenersInitialized = false

export function initPwaInstallListener() {
  if (pwaListenersInitialized || typeof window === 'undefined') return
  pwaListenersInitialized = true

  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault()
    deferredInstallPrompt = event as BeforeInstallPromptEvent
    notifyListeners()
  })

  window.addEventListener('appinstalled', () => {
    deferredInstallPrompt = null
    notifyListeners()
  })
}

export function registerServiceWorker() {
  if (typeof window === 'undefined' || !('serviceWorker' in navigator)) return
  if (import.meta.env.DEV) return

  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {
      // Service worker registration may fail on untrusted HTTP origins; ignore silently.
    })
  })
}

export function usePwaInstall() {
  const [canInstall, setCanInstall] = useState(() => deferredInstallPrompt !== null)

  useEffect(() => {
    initPwaInstallListener()
    const sync = () => setCanInstall(deferredInstallPrompt !== null)
    listeners.add(sync)
    sync()
    return () => {
      listeners.delete(sync)
    }
  }, [])

  const promptInstall = useCallback(async () => {
    if (!deferredInstallPrompt) return false
    const promptEvent = deferredInstallPrompt
    deferredInstallPrompt = null
    notifyListeners()
    await promptEvent.prompt()
    const { outcome } = await promptEvent.userChoice
    return outcome === 'accepted'
  }, [])

  return { canInstall, promptInstall }
}
