import React, { useEffect, useState } from 'react'
import { BarChart, Bar, CartesianGrid, Legend, PieChart, Pie, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api.js'

const SEVERITY_COLORS = { critical: '#ff1744', high: '#ff5722', medium: '#ffc400', low: '#448aff', info: '#9e9e9e' }

export default function Dashboard() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    api.get('/dashboard').then(setData).catch((e) => setError(e.message))
  }, [])

  if (error) return <div className="error-box">{error}</div>
  if (!data) return <p className="muted">Loading dashboard…</p>

  const severityData = Object.entries(data.severity_counts).map(([name, value]) => ({ name, value }))
  const timeline = data.timeline_14d.map((t) => ({ day: t.day.slice(5), scans: t.scans }))

  return (
    <div className="fade-in">
      <h2 className="page-title">Dashboard</h2>
      <p className="page-sub">Audit activity, risk exposure and platform state at a glance.</p>

      <div className="grid stats">
        <div className="card"><div className="stat-value">{data.totals.projects}</div><div className="stat-label">Projects ({data.totals.active_projects} active)</div></div>
        <div className="card"><div className="stat-value">{data.totals.scans}</div><div className="stat-label">Scans executed</div></div>
        <div className="card"><div className="stat-value">{data.totals.findings}</div><div className="stat-label">Findings</div></div>
        <div className="card"><div className="stat-value" style={{ color: SEVERITY_COLORS.critical }}>{data.severity_counts.critical}</div><div className="stat-label">Critical findings</div></div>
        <div className="card"><div className="stat-value" style={{ color: SEVERITY_COLORS.high }}>{data.severity_counts.high}</div><div className="stat-label">High findings</div></div>
      </div>

      <div className="grid two" style={{ marginTop: 16 }}>
        <div className="card">
          <h3>Risk distribution</h3>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie data={severityData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={3}>
                {severityData.map((entry) => <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />)}
              </Pie>
              <Tooltip />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <div className="card">
          <h3>Scans — last 14 days</h3>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={timeline}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1c2b24" />
              <XAxis dataKey="day" stroke="#7a9187" fontSize={11} />
              <YAxis allowDecimals={false} stroke="#7a9187" fontSize={11} />
              <Tooltip contentStyle={{ background: '#0e1512', border: '1px solid #1c2b24' }} />
              <Bar dataKey="scans" fill="#00e676" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="grid two" style={{ marginTop: 16 }}>
        <div className="card">
          <h3>Recent scans</h3>
          <table>
            <thead><tr><th>Module</th><th>Target</th><th>Status</th><th>When</th></tr></thead>
            <tbody>
              {data.recent_scans.map((s) => (
                <tr key={s.id}>
                  <td className="mono">{s.module}</td>
                  <td className="mono">{s.target}</td>
                  <td><span className={`badge ${s.status}`}>{s.status}</span></td>
                  <td className="muted" style={{ fontSize: 12 }}>{new Date(s.started_at).toLocaleString()}</td>
                </tr>
              ))}
              {data.recent_scans.length === 0 && <tr><td colSpan="4" className="muted">No scan yet — start from a scanner page.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="card">
          <h3>Recent activity</h3>
          {data.recent_activity.map((a, i) => (
            <div key={i} style={{ fontSize: 12.5, padding: '5px 0', borderBottom: '1px solid var(--border)' }}>
              <span className="mono" style={{ color: 'var(--neon)' }}>{a.action}</span>
              {a.target ? <span className="mono muted"> · {a.target}</span> : null}
              <div className="muted" style={{ fontSize: 11 }}>{new Date(a.created_at).toLocaleString()}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
