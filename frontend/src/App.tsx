
import {
  BrowserRouter,
  Navigate,
  Outlet,
  Route,
  Routes,
} from 'react-router-dom'

import { useAuth } from './context/AuthContext'
import Login from './pages/Login'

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
        <h2 className="text-2xl font-bold">Dashboard</h2>

        <p className="mt-2 text-gray-400">
          Welcome, {user.email}
        </p>

        <div className="mt-8 rounded-xl border border-slate-800 bg-slate-900 p-6">
          <p className="text-sm text-gray-400">
            Your authenticated application landing page is working.
          </p>
        </div>
      </main>

      <Outlet />
    </div>
  )
}

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />

        <Route element={<ProtectedRoute />}>
          <Route path="/" element={null} />
          <Route path="/threats" element={<div>Threats page coming soon.</div>} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App

