import React, { useEffect, useState } from 'react'
import { api } from '../api.js'

export default function Audit() {
  const [logs, setLogs] = useState([])
  const [error, setError] = useState('')

  useEffect(() => {
    api.get('/audit').then(setLogs).catch((e) => setError(e.message))
  }, [])

  return (
    <div className="fade-in">
      <h2 className="page-title">Audit Trail</h2>
      <p className="page-sub">Every security-relevant operation is journaled: who, what, on which target, and when.</p>
      {error && <div className="error-box">{error}</div>}
      <div className="card">
        <table>
          <thead><tr><th>When</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
          <tbody>
            {logs.map((log) => (
              <tr key={log.id}>
                <td className="mono" style={{ fontSize: 12 }}>{new Date(log.created_at).toLocaleString()}</td>
                <td><span className="mono" style={{ color: 'var(--neon)' }}>{log.action}</span></td>
                <td className="mono">{log.target || '—'}</td>
                <td className="muted" style={{ fontSize: 12 }}>{log.detail || '—'}</td>
              </tr>
            ))}
            {logs.length === 0 && <tr><td colSpan="4" className="muted">No activity logged yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}
