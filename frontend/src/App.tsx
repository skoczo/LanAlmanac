import { lazy, Suspense, useEffect } from 'react'
import {
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
  Outlet,
  useNavigate
} from '@tanstack/react-router'
import { AuthProvider, useAuth } from './lib/auth/auth-context'
import { VaultProvider } from './lib/vault/vault-context'
import { Layout } from './components/Layout'
import { ChangePasswordModal } from './components/ChangePasswordModal'
import { Login } from './pages/Login'

const Dashboard = lazy(() => import('./pages/Dashboard').then((m) => ({ default: m.Dashboard })))
const Devices = lazy(() => import('./pages/Devices').then((m) => ({ default: m.Devices })))
const DeviceDetail = lazy(() => import('./pages/DeviceDetail').then((m) => ({ default: m.DeviceDetail })))
const Topology = lazy(() => import('./pages/Topology').then((m) => ({ default: m.Topology })))
const Vault = lazy(() => import('./pages/Vault').then((m) => ({ default: m.Vault })))
const Alerts = lazy(() => import('./pages/Alerts').then((m) => ({ default: m.Alerts })))
const Settings = lazy(() => import('./pages/Settings').then((m) => ({ default: m.Settings })))
const VulnerabilitiesPage = lazy(() =>
  import('./pages/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage }))
)
const ContainersPage = lazy(() =>
  import('./pages/ContainersPage').then((m) => ({ default: m.ContainersPage }))
)
const TerminalPage = lazy(() => import('./pages/TerminalPage').then((m) => ({ default: m.TerminalPage })))
const AuditLog = lazy(() => import('./pages/AuditLog').then((m) => ({ default: m.AuditLog })))

// 1. Root Router Guard Component
const RootComponent = () => {
  const { isAuthenticated, mustChangePassword } = useAuth()

  if (!isAuthenticated) {
    return <Login />
  }

  return (
    <VaultProvider>
      {mustChangePassword && <ChangePasswordModal />}
      <Layout>
        <Suspense fallback={<div className="p-8 text-sm text-text-secondary">Loading view...</div>}>
          <Outlet />
        </Suspense>
      </Layout>
    </VaultProvider>
  )
}

// 2. Route Configuration
const rootRoute = createRootRoute({
  component: RootComponent
})

const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  component: Dashboard
})

const devicesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/devices',
  component: Devices
})

const deviceDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/devices/$id',
  component: DeviceDetail
})

const topologyRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/topology',
  component: Topology
})

const vaultRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/vault',
  component: Vault
})

const LoginRedirect = () => {
  const navigate = useNavigate()
  useEffect(() => {
    void navigate({ to: '/', replace: true })
  }, [navigate])
  return null
}

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  component: LoginRedirect
})

const alertsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/alerts',
  component: Alerts
})

const vulnerabilitiesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/vulnerabilities',
  component: VulnerabilitiesPage
})

const containersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/containers',
  component: ContainersPage
})

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/settings',
  component: Settings
})

const terminalRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/terminal/$deviceId/$credId',
  component: TerminalPage
})

const auditRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/audit',
  component: AuditLog
})

const routeTree = rootRoute.addChildren([
  dashboardRoute,
  devicesRoute,
  deviceDetailRoute,
  topologyRoute,
  vaultRoute,
  alertsRoute,
  vulnerabilitiesRoute,
  containersRoute,
  settingsRoute,
  auditRoute,
  terminalRoute,
  loginRoute
])

const router = createRouter({ routeTree })

// Register the router instance for type safety
declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}

function App() {
  return (
    <AuthProvider>
      <RouterProvider router={router} />
    </AuthProvider>
  )
}

export default App
