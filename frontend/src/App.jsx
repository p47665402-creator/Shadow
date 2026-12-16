import React, { useState } from 'react'
import { HashRouter, Navigate, Route, Routes } from 'react-router-dom'
import { clearSession, getUser } from './api.js'
import Sidebar from './components/Sidebar.jsx'
import Assistant from './pages/Assistant.jsx'
import Audit from './pages/Audit.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Login from './pages/Login.jsx'
import Network from './pages/Network.jsx'
import Osint from './pages/Osint.jsx'
import PasswordLab from './pages/PasswordLab.jsx'
import Projects from './pages/Projects.jsx'
import Recon from './pages/Recon.jsx'
import Reports from './pages/Reports.jsx'
import Vulns from './pages/Vulns.jsx'
import Web from './pages/Web.jsx'

export default function App() {
  const [user, setUser] = useState(getUser())
  const logout = () => {
    clearSession()
    setUser(null)
  }
  return user ? (
    <HashRouter>
      <div className="app">
        <Sidebar user={user} onLogout={logout} />
        <main className="main fade-in">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/projects" element={<Projects />} />
            <Route path="/recon" element={<Recon />} />
            <Route path="/network" element={<Network />} />
            <Route path="/web" element={<Web />} />
            <Route path="/osint" element={<Osint />} />
            <Route path="/vulns" element={<Vulns />} />
            <Route path="/passwords" element={<PasswordLab />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/assistant" element={<Assistant />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </HashRouter>
  ) : (
    <HashRouter>
      <Routes>
        <Route path="/login" element={<Login onLogin={setUser} />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    </HashRouter>
  )
}
