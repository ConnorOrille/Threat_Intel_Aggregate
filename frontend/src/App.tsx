
import {
  BrowserRouter,
  Navigate,
  Outlet,
  Route,
  Routes,
} from 'react-router-dom'

import { useAuth } from './context/AuthContext'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'

function ProtectedRoute() {
  const { user, loading, logout } = useAuth()

  if (loading) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-[#0b1120] text-gray-300">
        Restoring your session...
      </main>
    )
  }

  if (!user) {
    return <Navigate to="/login" replace />
  }

  return (
    <div className="min-h-screen bg-[#0b1120] text-gray-100">
      <header className="flex items-center justify-between border-b border-slate-800 px-8 py-5">
        <h1 className="text-lg font-bold">
          Threat Intelligence Aggregate
        </h1>

        <button
          onClick={logout}
          className="rounded-lg border border-slate-700 px-4 py-2 text-sm transition hover:bg-slate-800"
        >
          Sign out
        </button>
      </header>

      <main className="mx-auto max-w-6xl px-8 py-12">
        <p className="mb-6 text-gray-400">
           Welcome, {user.email}
        </p>

        <Outlet />
      </main>
      </div>
    )
  }

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />

        <Route element={<ProtectedRoute />}>
          <Route path="/" element={<Dashboard />} />
          <Route path="/threats" element={<div>Threats page coming soon.</div>} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App

