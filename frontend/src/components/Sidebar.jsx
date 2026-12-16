import React from 'react'
import { NavLink } from 'react-router-dom'

const SECTIONS = [
  {
    label: 'OVERVIEW',
    items: [
      { to: '/', label: 'Dashboard', icon: '◧' },
      { to: '/projects', label: 'Projects & Targets', icon: '◈' },
    ],
  },
  {
    label: 'SCANNERS',
    items: [
      { to: '/recon', label: 'Reconnaissance', icon: '◎' },
      { to: '/network', label: 'Network Scanner', icon: '⇌' },
      { to: '/web', label: 'Web Security', icon: '◈' },
      { to: '/osint', label: 'OSINT', icon: '☉' },
    ],
  },
  {
    label: 'ANALYSIS',
    items: [
      { to: '/vulns', label: 'Vulnerabilities', icon: '⚠' },
      { to: '/passwords', label: 'Password Lab', icon: '✱' },
      { to: '/reports', label: 'Reports', icon: '▤' },
    ],
  },
  {
    label: 'PLATFORM',
    items: [
      { to: '/assistant', label: 'AI Assistant', icon: '✦' },
      { to: '/audit', label: 'Audit Trail', icon: '☰' },
    ],
  },
]

export default function Sidebar({ user, onLogout }) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <h1>SHADOW X</h1>
        <p>ADVANCED CYBERSECURITY &amp; PENTEST LAB</p>
      </div>
      <nav className="nav">
        {SECTIONS.map((section) => (
          <div key={section.label}>
            <div className="section">{section.label}</div>
            {section.items.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.to === '/'}
                className={({ isActive }) => (isActive ? 'active' : '')}>
                <span>{item.icon}</span> {item.label}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      <div style={{ marginTop: 20, padding: '0 8px', fontSize: 12 }} className="muted">
        {user?.username} · {user?.role}
        <button style={{ marginTop: 10, width: '100%' }} onClick={onLogout}>Log out</button>
      </div>
    </aside>
  )
}
