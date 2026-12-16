import React, { useEffect, useState } from 'react'
import { api } from '../api.js'

export default function Reports() {
  const [projects, setProjects] = useState([])
  const [projectId, setProjectId] = useState('')
  const [preview, setPreview] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  useEffect(() => {
    api.get('/projects').then((data) => {
      setProjects(data)
      if (data[0]) setProjectId(String(data[0].id))
    }).catch((e) => setError(e.message))
  }, [])

  useEffect(() => {
    if (!projectId) return
    setPreview(null)
    api.get(`/reports/${projectId}/preview`).then(setPreview).catch((e) => setError(e.message))
  }, [projectId])

  const download = async (fmt) => {
    setError(''); setNotice('')
    try {
      const name = `shadowx-audit-${projectId}.${fmt}`
      await api.download(`/reports/${projectId}/${fmt}`, name)
      setNotice(`Report generated: ${name}`)
    } catch (err) { setError(err.message) }
  }

  return (
    <div className="fade-in">
      <h2 className="page-title">Report Generator</h2>
      <p className="page-sub">Executive summary, scope, methodology, findings and remediation plan — PDF, JSON or CSV.</p>
      {error && <div className="error-box">{error}</div>}
      {notice && <div className="success-box">{notice}</div>}

      <div className="card">
        <div style={{ display: 'flex', gap: 12, alignItems: 'end', flexWrap: 'wrap' }}>
          <div style={{ minWidth: 220 }}>
            <label>Project</label>
            <select value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </div>
          <button onClick={() => download('pdf')}>Download PDF</button>
          <button onClick={() => download('json')}>Download JSON</button>
          <button onClick={() => download('csv')}>Download CSV</button>
        </div>
      </div>

      {preview && (
        <div className="card" style={{ marginTop: 16 }}>
          <h3>Preview</h3>
          <p><strong>Executive summary.</strong> {preview.executive_summary}</p>
          <h3 style={{ marginTop: 16 }}>Scope</h3>
          <table>
            <thead><tr><th>Type</th><th>Target</th><th>Note</th></tr></thead>
            <tbody>
              {preview.scope.map((t, i) => <tr key={i}><td className="mono">{t.kind}</td><td className="mono">{t.value}</td><td className="muted">{t.note || '—'}</td></tr>)}
              {preview.scope.length === 0 && <tr><td colSpan="3" className="muted">No targets.</td></tr>}
            </tbody>
          </table>
          <h3 style={{ marginTop: 16 }}>Methodology</h3>
          {Object.entries(preview.methodology).map(([mod, text]) => (
            <p key={mod} style={{ fontSize: 13 }}><span className="mono" style={{ color: 'var(--neon)' }}>{mod}</span> — {text}</p>
          ))}
          <h3 style={{ marginTop: 16 }}>Findings ({preview.findings.length})</h3>
          <table>
            <thead><tr><th>Severity</th><th>CVSS</th><th>Title</th><th>Recommendation</th></tr></thead>
            <tbody>
              {preview.findings.map((f, i) => (
                <tr key={i}>
                  <td><span className={`badge ${f.severity}`}>{f.severity}</span></td>
                  <td className="mono">{f.cvss ? f.cvss.toFixed(1) : '—'}</td>
                  <td>{f.title}</td>
                  <td style={{ fontSize: 12 }}>{f.recommendation}</td>
                </tr>
              ))}
              {preview.findings.length === 0 && <tr><td colSpan="4" className="muted">No findings.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
