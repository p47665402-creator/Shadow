import React, { useEffect, useState } from 'react'
import { api } from '../api.js'
import FindingsTable, { SeverityBadge } from './FindingsTable.jsx'

export default function ScanRunner({ title, subtitle, module, optionsFields = [], showPorts = false }) {
  const [projects, setProjects] = useState([])
  const [projectId, setProjectId] = useState('')
  const [target, setTarget] = useState('')
  const [ports, setPorts] = useState('')
  const [useNmap, setUseNmap] = useState(false)
  const [opts, setOpts] = useState({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [scan, setScan] = useState(null)
  const [history, setHistory] = useState([])

  useEffect(() => {
    api.get('/projects').then((data) => {
      const authorized = data.filter((p) => p.authorized)
      setProjects(authorized)
      if (authorized[0]) setProjectId(String(authorized[0].id))
    }).catch((e) => setError(e.message))
    api.get(`/scans?limit=10`).then(setHistory).catch(() => {})
  }, [module])

  const submit = async (e) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    setScan(null)
    try {
      const options = { ...opts }
      if (showPorts && ports.trim()) options.ports = ports.split(',').map((p) => parseInt(p.trim(), 10)).filter((n) => n > 0 && n < 65536)
      if (showPorts && useNmap) options.use_nmap = true
      const result = await api.post(`/scans/${module}`, { project_id: Number(projectId), target: target.trim(), options })
      setScan(result)
      setHistory((h) => [result, ...h].slice(0, 10))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fade-in">
      <h2 className="page-title">{title}</h2>
      <p className="page-sub">{subtitle}</p>
      <div className="card">
        <h3>Run a scan — authorized targets only</h3>
        {projects.length === 0 && !error && (
          <div className="error-box">
            No authorized project yet. Create one in <strong>Projects &amp; Targets</strong>, mark it as authorized with
            an authorization reference, then whitelist the target you want to scan.
          </div>
        )}
        <form className="scan-form" onSubmit={submit}>
          <div>
            <label>Authorized project</label>
            <select value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
          <div>
            <label>Target (must be whitelisted)</label>
            <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="target.in-scope.example" required />
          </div>
          {showPorts && (
            <div>
              <label>Ports (comma-separated, empty = top ports)</label>
              <input value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="22,80,443,3306" />
            </div>
          )}
          {showPorts && (
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 0 }}>
              <input type="checkbox" style={{ width: 'auto' }} checked={useNmap} onChange={(e) => setUseNmap(e.target.checked)} />
              Use nmap (-sV) if installed
            </label>
          )}
          {optionsFields.map((f) => (
            <div key={f.name}>
              <label>{f.label}</label>
              {f.type === 'select' ? (
                <select value={opts[f.name] ?? ''} onChange={(e) => setOpts((o) => ({ ...o, [f.name]: e.target.value }))}>
                  {f.choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                </select>
              ) : (
                <input value={opts[f.name] ?? ''} onChange={(e) => setOpts((o) => ({ ...o, [f.name]: e.target.value }))} placeholder={f.placeholder || ''} />
              )}
            </div>
          ))}
          <div>
            <button type="submit" disabled={busy || !projectId || !target.trim()}>
              {busy ? 'Scanning…' : `Run ${module} scan`}
            </button>
          </div>
        </form>
        {error && <div className="error-box">{error}</div>}
      </div>

      {scan && (
        <div className="card fade-in" style={{ marginTop: 16 }}>
          <h3>Result — {scan.target} <span className={`badge ${scan.status}`}>{scan.status}</span></h3>
          <p>{scan.summary}</p>
          <FindingsTable findings={scan.findings} />
          <details style={{ marginTop: 14 }}>
            <summary className="mono muted" style={{ cursor: 'pointer' }}>Raw technical output (JSON)</summary>
            <div className="json-view">{JSON.stringify(scan.result, null, 2)}</div>
          </details>
        </div>
      )}

      <div className="card" style={{ marginTop: 16 }}>
        <h3>Recent {module} scans</h3>
        <table>
          <thead><tr><th>When</th><th>Target</th><th>Status</th><th>Findings</th></tr></thead>
          <tbody>
            {history.map((s) => (
              <tr key={s.id}>
                <td className="mono" style={{ fontSize: 12 }}>{new Date(s.started_at).toLocaleString()}</td>
                <td className="mono">{s.target}</td>
                <td><span className={`badge ${s.status}`}>{s.status}</span></td>
                <td>{s.findings?.length ?? 0}</td>
              </tr>
            ))}
            {history.length === 0 && <tr><td colSpan="4" className="muted">No scan yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}

export function ScanHistoryPanel({ module }) {
  const [scans, setScans] = useState([])
  useEffect(() => { api.get('/scans').then((all) => setScans(all.filter((s) => s.module === module).slice(0, 5))).catch(() => {}) }, [module])
  if (!scans.length) return null
  return (
    <div className="card" style={{ marginTop: 16 }}>
      <h3>Latest {module} findings</h3>
      {scans[0]?.findings?.slice(0, 8).map((f) => (
        <div key={f.id} style={{ display: 'flex', gap: 10, alignItems: 'center', padding: '5px 0' }}>
          <SeverityBadge severity={f.severity} />
          <span style={{ fontSize: 13 }}>{f.title}</span>
        </div>
      ))}
    </div>
  )
}
