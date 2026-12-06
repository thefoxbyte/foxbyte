import React from 'react'
import { createRoot } from 'react-dom/client'
import { createBrowserRouter, RouterProvider, NavLink, Outlet, Link, Navigate, useLocation } from 'react-router-dom'
import './fonts'
import './styles.css'
import { AuthProvider, useAuth } from './auth-context'
import AppLayout from './components/AppLayout'
import { Mark, ThemeToggle, Wordmark } from './components/brand'
import { BRAND } from './brand'

import Docs from './pages/Docs'
import Guide from './pages/Guide'
import Ledger from './pages/Ledger'
import Integrity from './pages/Integrity'
import Realtime from './pages/Realtime'
import Requests from './pages/Requests'
import Policies from './pages/Policies'
import Import from './pages/Import'
import Pipelines from './pages/Pipelines'
import PersonalData from './pages/PersonalData'
import AccessReview from './pages/AccessReview'
import Campaigns from './pages/Campaigns'
import AadhaarExposure from './pages/AadhaarExposure'
import DpdpInventory from './pages/DpdpInventory'
import ErasureRequests from './pages/ErasureRequests'
import RightsRequests from './pages/RightsRequests'
import Retention from './pages/Retention'
import Safeguards from './pages/Safeguards'
import Sdf from './pages/Sdf'
import Applications from './pages/Applications'
import AuditLog from './pages/AuditLog'
import Hardening from './pages/Hardening'
import Masking from './pages/Masking'
import Vault from './pages/Vault'
import VaultEvidence from './pages/VaultEvidence'
import Sessions from './pages/Sessions'
import PipelineEditor from './pages/PipelineEditor'
import { ConfirmProvider } from './confirm'
import { StepUpProvider } from './components/StepUp'
import Security from './pages/Security'
import SSO from './pages/SSO'
import Privacy from './pages/Privacy'
import Breaches from './pages/Breaches'
import Dashboard from './pages/Dashboard'
import Console from './pages/Console'
import Login from './pages/Login'
import ApiKeys from './pages/ApiKeys'
import LicensePage from './pages/License'

// The page title follows the brand, so a rename does not leave the old name
// in the browser tab (index.html carries it too, for the first paint).
document.title = `${BRAND.product} — ${BRAND.tagline}`

function Loading() {
  return <div className="container muted">Loading…</div>
}

// PublicLayout: Log in, and Guide/Docs for visitors who aren't signed in. The
// app's own pages live in AppLayout's sidebar. There is no landing page: an
// install's console is for the people who run it, so its front door is Log in.
function PublicLayout() {
  const { user } = useAuth()
  return (
    <>
      <header className="nav">
        <Link to="/" className="brand"><Mark /> <Wordmark /></Link>
        <div className="links">
          <NavLink to="/guide">Guide</NavLink>
          <NavLink to="/docs">Docs</NavLink>
        </div>
        <div className="right">
          <a href={BRAND.repoUrl} target="_blank" rel="noreferrer" className="muted" style={{ fontSize: 13 }}>GitHub ↗</a>
          {user
            ? <Link to="/dashboard" className="btn ghost" style={{ padding: '6px 12px' }}>Open dashboard →</Link>
            : <NavLink to="/login" className="btn ghost" style={{ padding: '6px 12px' }}>Log in</NavLink>}
          <ThemeToggle />
        </div>
      </header>
      <main className="container"><Outlet /></main>
      <footer className="container" style={{ paddingTop: 0, paddingBottom: 0 }}>
        <div className="footer">
          <Link to="/" className="brand"><Mark size={20} /> <Wordmark /></Link>
          <span className="muted">Postgres · branches · time-travel · agent DBs</span>
          <span style={{ marginLeft: 'auto' }} className="muted">Open source — AGPL-3.0 core · Apache-2.0 clients</span>
        </div>
      </footer>
    </>
  )
}

// The console's address on its own: the dashboard when signed in, otherwise
// Log in.
function Home() {
  const { user, loading } = useAuth()
  if (loading) return <Loading />
  return <Navigate to={user ? '/dashboard' : '/login'} replace />
}

// The app's pages: signed in, inside the sidebar layout; otherwise to Log in.
function SignedInLayout() {
  const { user, loading, enrol } = useAuth()
  const where = useLocation()
  if (loading) return <Loading />
  if (!user) return <Navigate to="/login" replace />
  // The policy requires a second factor and the account has none: Security
  // only, until one is set up (point 15).
  if (enrol && where.pathname !== '/security') return <Navigate to="/security?enrol=1" replace />
  return <AppLayout />
}

// Guide and Docs help both visitors and users: inside the app when signed in.
function HelpLayout() {
  const { user, loading } = useAuth()
  if (loading) return <Loading />
  return user ? <AppLayout /> : <PublicLayout />
}

// Every address is unchanged; only which layout wraps each page differs.
const router = createBrowserRouter([
  {
    path: '/',
    element: <PublicLayout />,
    children: [
      { index: true, element: <Home /> },
      { path: 'login', element: <Login /> },
    ],
  },
  {
    element: <HelpLayout />,
    children: [
      { path: 'guide', element: <Guide /> },
      { path: 'docs', element: <Docs /> },
    ],
  },
  {
    element: <SignedInLayout />,
    children: [
      { path: 'dashboard', element: <Dashboard /> },
      { path: 'blackbox', element: <Ledger /> },
      { path: 'ledger', element: <Ledger /> }, // the page's original address
      { path: 'integrity', element: <Integrity /> },
      { path: 'realtime', element: <Realtime /> },
      { path: 'requests', element: <Requests /> },
      { path: 'policies', element: <Policies /> },
      { path: 'import', element: <Import /> },
      { path: 'pipelines', element: <Pipelines /> },
      { path: 'personal-data', element: <PersonalData /> },
      { path: 'aadhaar-exposure', element: <AadhaarExposure /> },
      { path: 'dpdp-inventory', element: <DpdpInventory /> },
      { path: 'erasure-requests', element: <ErasureRequests /> },
      { path: 'rights-requests', element: <RightsRequests /> },
      { path: 'retention', element: <Retention /> },
      { path: 'safeguards', element: <Safeguards /> },
      { path: 'sdf', element: <Sdf /> },
      { path: 'access-review', element: <AccessReview /> },
      { path: 'access-campaigns', element: <Campaigns /> },
      { path: 'applications', element: <Applications /> },
      { path: 'audit-log', element: <AuditLog /> },
      { path: 'hardening', element: <Hardening /> },
      { path: 'masking', element: <Masking /> },
      { path: 'vault', element: <Vault /> },
      { path: 'vault/evidence', element: <VaultEvidence /> },
      { path: 'sessions', element: <Sessions /> },
      { path: 'pipelines/:id', element: <PipelineEditor /> },
      { path: 'console', element: <Console /> },
      { path: 'keys', element: <ApiKeys /> },
      { path: 'security', element: <Security /> },
      { path: 'sso', element: <SSO /> },
      { path: 'privacy', element: <Privacy /> },
      { path: 'breaches', element: <Breaches /> },
      { path: 'license', element: <LicensePage /> },
    ],
  },
])

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <AuthProvider>
      <ConfirmProvider>
        <StepUpProvider>
          <RouterProvider router={router} />
        </StepUpProvider>
      </ConfirmProvider>
    </AuthProvider>
  </React.StrictMode>,
)
