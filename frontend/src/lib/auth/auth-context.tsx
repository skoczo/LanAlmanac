import React, { createContext, useContext, useState, useEffect } from 'react'
import { UserManager, WebStorageStateStore } from 'oidc-client-ts'
import { PublicOidcConfigSchema, parseApiResponse } from '../api/schemas'

interface User {
  username: string
  roles: string[]
}

interface PublicOidcConfig {
  enabled: string
  authority: string
  clientId: string
  roleClaimPath: string
}

interface AuthContextType {
  token: string | null
  user: User | null
  isAuthenticated: boolean
  isLoading: boolean
  isOidcEnabled: boolean
  mustChangePassword: boolean
  login: (token: string, username: string, roles: string[], mustChangePassword?: boolean) => void
  logout: () => void
  oidcLogin: () => Promise<void>
  clearMustChangePassword: () => void
  apiClient: <T>(url: string, options?: RequestInit) => Promise<T>
}

const AuthContext = createContext<AuthContextType | undefined>(undefined)

/**
 * Extract a nested value from an object using a dot/slash-separated path.
 * E.g., extractClaim(profile, "realm_access/roles") or extractClaim(profile, "groups")
 */
function extractClaim(obj: Record<string, unknown>, path: string): string[] {
  if (!obj || !path) return []

  const parts = path.split(/[/.]/);
  let current: unknown = obj
  for (const part of parts) {
    if (current == null || typeof current !== 'object') return []
    current = (current as Record<string, unknown>)[part]
  }

  if (Array.isArray(current)) {
    return current.filter((item: unknown): item is string => typeof item === 'string')
  }
  if (typeof current === 'string') {
    return [current]
  }
  return []
}

/**
 * Map OIDC groups/roles to GNM roles.
 * Accepts exact matches (gnm-admin, gnm-operator, gnm-viewer) or falls back to gnm-viewer.
 */
function mapToGnmRoles(claims: string[]): string[] {
  const gnmRoles = ['gnm-admin', 'gnm-operator', 'gnm-viewer']
  const matched = claims.filter(c => gnmRoles.includes(c))
  return matched.length > 0 ? matched : ['gnm-viewer']
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(null)
  const [user, setUser] = useState<User | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [oidcConfig, setOidcConfig] = useState<PublicOidcConfig | null>(null)
  const [userManager, setUserManager] = useState<UserManager | null>(null)
  const [mustChangePassword, setMustChangePassword] = useState(false)

  useEffect(() => {
    const init = async () => {
      let oidcHandled = false;
      // 1. Fetch OIDC Config
      try {
        const res = await fetch('/api/settings/public/oidc')
        if (res.ok) {
          const config = parseApiResponse(PublicOidcConfigSchema, await res.json(), 'public/oidc')
          setOidcConfig(config)

          if (config.enabled === 'true' && config.authority && config.clientId) {
            const um = new UserManager({
              authority: config.authority,
              client_id: config.clientId,
              redirect_uri: window.location.origin + '/login', // redirect back to login to process callback
              post_logout_redirect_uri: window.location.origin + '/login',
              response_type: 'code',
              scope: 'openid profile email',
              userStore: new WebStorageStateStore({ store: window.sessionStorage })
            })
            setUserManager(um)

            const roleClaimPath = config.roleClaimPath || 'groups'

            // Check for OIDC callback
            if (window.location.search.includes('code=') && window.location.search.includes('state=')) {
              try {
                const cbUser = await um.signinCallback()
                window.history.replaceState({}, document.title, window.location.pathname)

                if (cbUser) {
                  const claimedRoles = extractClaim(cbUser.profile as Record<string, unknown>, roleClaimPath)
                  const gnmRoles = mapToGnmRoles(claimedRoles)

                  setToken(cbUser.access_token)
                  setUser({
                    username: cbUser.profile?.preferred_username || cbUser.profile?.name || 'OIDC User',
                    roles: gnmRoles
                  })
                }
                setIsLoading(false)
                oidcHandled = true
              } catch (e) {
                console.error('Error processing OIDC callback', e)
              }
            } else {
              // Try to load existing OIDC user
              const oidcUser = await um.getUser()
              if (oidcUser && !oidcUser.expired) {
                const claimedRoles = extractClaim(oidcUser.profile as Record<string, unknown>, roleClaimPath)
                const gnmRoles = mapToGnmRoles(claimedRoles)

                setToken(oidcUser.access_token)
                setUser({
                  username: oidcUser.profile?.preferred_username || oidcUser.profile?.name || 'OIDC User',
                  roles: gnmRoles
                })
                setIsLoading(false)
                oidcHandled = true
              }
            }
          }
        }
      } catch (e) {
        console.error('Failed to load OIDC config', e)
      }

      if (oidcHandled) return;

      // 2. Hydrate local token from sessionStorage (no persistent localStorage or JS cookies)
      const savedToken = sessionStorage.getItem('gnm_token')
      const savedUsername = sessionStorage.getItem('gnm_username')
      const savedRoles = sessionStorage.getItem('gnm_roles')
      const savedMustChange = sessionStorage.getItem('gnm_must_change_password')

      if (savedToken && savedUsername && savedRoles) {
        setToken(savedToken)
        setUser({
          username: savedUsername,
          roles: JSON.parse(savedRoles)
        })
        if (savedMustChange === 'true') {
          setMustChangePassword(true)
        }
      }
      setIsLoading(false)
    }

    void init()
  }, [])

  const login = (newToken: string, username: string, roles: string[], mustChange: boolean = false) => {
    sessionStorage.setItem('gnm_token', newToken)
    sessionStorage.setItem('gnm_username', username)
    sessionStorage.setItem('gnm_roles', JSON.stringify(roles))
    if (mustChange) {
      sessionStorage.setItem('gnm_must_change_password', 'true')
    } else {
      sessionStorage.removeItem('gnm_must_change_password')
    }
    setToken(newToken)
    setUser({ username, roles })
    setMustChangePassword(mustChange)
  }

  const oidcLogin = async () => {
    if (userManager) {
      await userManager.signinRedirect()
    }
  }

  const clearMustChangePassword = () => {
    sessionStorage.removeItem('gnm_must_change_password')
    setMustChangePassword(false)
  }

  const logout = async () => {
    if (userManager) {
      const user = await userManager.getUser()
      if (user) {
        await userManager.signoutRedirect()
        return
      }
    }

    sessionStorage.removeItem('gnm_token')
    sessionStorage.removeItem('gnm_username')
    sessionStorage.removeItem('gnm_roles')
    sessionStorage.removeItem('gnm_must_change_password')
    setToken(null)
    setUser(null)
    setMustChangePassword(false)
  }

  const apiClient = async <T,>(url: string, options: RequestInit = {}): Promise<T> => {
    const headers = new Headers(options.headers || {})

    let activeToken = token
    if (!activeToken) {
      if (userManager) {
        const u = await userManager.getUser()
        if (u && !u.expired) {
          activeToken = u.access_token
        }
      }
      if (!activeToken) {
        activeToken = sessionStorage.getItem('gnm_token')
      }
    }

    if (activeToken) {
      headers.set('Authorization', `Bearer ${activeToken}`)
    }

    headers.set('Content-Type', 'application/json')

    const response = await fetch(url, {
      ...options,
      headers
    })

    if (response.status === 401 && !url.startsWith('/api/vault/unseal')) {
      await logout()
      if (!window.location.pathname.includes('/login')) {
        window.location.href = '/login'
      }
      throw new Error('Unauthorized. Redirecting to login.')
    }

    if (!response.ok) {
      const fallback = `Request failed with status ${response.status}`
      const mediaType = response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase()
      if (mediaType === 'application/json' || mediaType?.endsWith('+json')) {
        const body: unknown = await response.json().catch(() => null)
        if (body !== null && typeof body === 'object') {
          const { message, error } = body as Record<string, unknown>
          // API error details are plain text. Never extract messages from proxy HTML pages.
          const detail = [message, error].find(value => typeof value === 'string' && value.trim())
          if (typeof detail === 'string') throw new Error(detail)
        }
      }
      throw new Error(fallback)
    }

    const text = await response.text();
    if (!text) {
      return {} as T;
    }
    return JSON.parse(text) as T;
  }

  const value: AuthContextType = {
    token,
    user,
    isAuthenticated: !!token,
    isLoading,
    isOidcEnabled: oidcConfig?.enabled === 'true',
    mustChangePassword,
    login,
    logout,
    oidcLogin,
    clearMustChangePassword,
    apiClient
  }

  return (
    <AuthContext.Provider value={value}>
      {!isLoading && children}
    </AuthContext.Provider>
  )
}

export const useAuth = () => {
  const context = useContext(AuthContext)
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}
