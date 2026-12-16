import React, { useEffect, useState } from 'react'
import { api } from '../api.js'
import FindingsTable, { SeverityBadge } from '../components/FindingsTable.jsx'

export default function Vulns() {
  const [findings, setFindings] = useState([])
  const [severity, setSeverity] = useState('')
  const [error, setError] = useState('')
  const [keyword, setKeyword] = useState('')
  const [nvd, setNvd] = useState(null)
  const [kb, setKb] = useState([])

  useEffect(() => {
    api.get(`/vulns${severity ? `?severity=${severity}` : ''}`).then(setFindings).catch((e) => setError(e.message))
    api.get('/vulns/knowledge-base').then(setKb).catch(() => {})
  }, [severity])

  const searchNvd = async (e) => {
    e.preventDefault()
    setNvd(null); setError('')
    try { setNvd(await api.get(`/vulns/nvd-search?keyword=${encodeURIComponent(keyword)}`)) } catch (err) { setError(err.message) }
  }

  return (
    <div className="fade-in">
      <h2 className="page-title">Vulnerability Analyzer</h2>
      <p className="page-sub">Aggregated findings with CVSS scores, CVE correlation (offline knowledge base) and NVD enrichment.</p>
      {error && <div className="error-box">{error}</div>}

      <div className="card">
        <div style={{ display: 'flex', gap: 12, alignItems: 'end', flexWrap: 'wrap' }}>
          <div style={{ minWidth: 180 }}>
            <label>Severity filter</label>
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">All</option>
              {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <form onSubmit={searchNvd} style={{ display: 'flex', gap: 8, flex: 1, alignItems: 'end' }}>
            <div style={{ flex: 1 }}>
              <label>NVD live search (needs network access)</label>
              <input value={keyword} onChange={(e) => setKeyword(e.target.value)} placeholder="e.g. nginx, wordpress, openssh" />
            </div>
            <button>Search NVD</button>
          </form>
        </div>
        {nvd && (
          <div className="json-view" style={{ marginTop: 12 }}>
            {nvd.error ? nvd.error : JSON.stringify(nvd.vulnerabilities, null, 2)}
          </div>
        )}
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <h3>Findings ({findings.length})</h3>
        <FindingsTable findings={findings} />
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <h3>Offline CVE knowledge base</h3>
        {kb.map((entry) => (
          <div key={entry.product} style={{ borderBottom: '1px solid var(--border)', padding: '10px 0' }}>
            <strong className="mono">{entry.product}</strong>
            {entry.cves.map((c) => (
              <div key={c.id} style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 4, fontSize: 12.5 }}>
                <SeverityBadge severity={c.severity} />
                <span className="mono">{c.id}</span>
                <span className="muted">CVSS {c.cvss}</span>
                <span className="muted">{c.description}</span>
              </div>
            ))}
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Fix: {entry.recommendation}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
