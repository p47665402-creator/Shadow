import React, { useState } from 'react'
import { api } from '../api.js'

export default function PasswordLab() {
  const [input, setInput] = useState('')
  const [evaluation, setEvaluation] = useState(null)
  const [hashes, setHashes] = useState(null)
  const [policy, setPolicy] = useState(null)
  const [error, setError] = useState('')

  const run = async (e) => {
    e.preventDefault()
    setError('')
    setEvaluation(null); setHashes(null)
    try {
      const passwords = input.split('\n').map((p) => p.trim()).filter(Boolean).slice(0, 1000)
      const result = await api.post('/passwords/evaluate', { passwords })
      setEvaluation(result)
      const first = passwords[0]
      if (first) setHashes(await api.post('/passwords/hash-comparison', { sample: first }))
    } catch (err) { setError(err.message) }
  }

  const genPolicy = async (e) => {
    e.preventDefault()
    setError('')
    try { setPolicy(await api.post('/passwords/policy', { length: 16 })) } catch (err) { setError(err.message) }
  }

  return (
    <div className="fade-in">
      <h2 className="page-title">Password Security Lab</h2>
      <p className="page-sub">
        Defensive, pedagogical analysis of password robustness. Inputs are processed in memory and masked in results —
        no storage, no cracking, no credential collection.
      </p>
      {error && <div className="error-box">{error}</div>}

      <div className="grid two">
        <div className="card">
          <h3>Evaluate test passwords (one per line)</h3>
          <form onSubmit={run}>
            <textarea rows={6} value={input} onChange={(e) => setInput(e.target.value)} placeholder={'123456\nMyS3cretPassphrase!42'} />
            <button style={{ marginTop: 12 }}>Analyze</button>
          </form>
          {evaluation && (
            <>
              <div style={{ marginTop: 14 }}>
                <strong>Distribution:</strong>{' '}
                {Object.entries(evaluation.distribution).map(([k, v]) => (
                  <span key={k} style={{ marginRight: 12 }}><span className={`badge ${k}`}>{k}</span> {v}</span>
                ))}
              </div>
              <table style={{ marginTop: 12 }}>
                <thead><tr><th>Password (masked)</th><th>Score</th><th>Label</th><th>Entropy</th><th>Issues</th></tr></thead>
                <tbody>
                  {evaluation.results.map((r, i) => (
                    <tr key={i}>
                      <td className="mono">{r.password_masked}</td>
                      <td className="mono">{r.score}/100</td>
                      <td><span className={`badge ${r.label}`}>{r.label}</span></td>
                      <td className="mono">{r.entropy_bits} bits</td>
                      <td style={{ fontSize: 12 }}>{r.issues.join(' ') || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {evaluation.results[0]?.time_to_crack_estimates && (
                <div className="json-view" style={{ marginTop: 12 }}>
                  Estimated offline cracking times ({evaluation.results[0].password_masked}):
                  {JSON.stringify(evaluation.results[0].time_to_crack_estimates, null, 2)}
                </div>
              )}
            </>
          )}
        </div>

        <div className="card">
          <h3>Hash algorithm comparison (demo on a test string)</h3>
          {hashes ? (
            <table>
              <thead><tr><th>Algorithm</th><th>Digest</th><th>Time (ms)</th></tr></thead>
              <tbody>
                {hashes.hashes.map((h) => (
                  <tr key={h.algorithm}>
                    <td className="mono">{h.algorithm}</td>
                    <td className="mono" style={{ fontSize: 11, wordBreak: 'break-all' }}>{h.digest}</td>
                    <td className="mono">{h.time_ms}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <p className="muted">Run an analysis to compare hashes of the first test string.</p>}
          {hashes && (
            <div className="muted" style={{ fontSize: 12, marginTop: 10 }}>{hashes.sample_note}</div>
          )}
        </div>
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <h3>Password policy generator (NIST SP 800-63B aligned)</h3>
        <form onSubmit={genPolicy} style={{ display: 'flex', gap: 10, alignItems: 'end' }}>
          <button>Generate policy + example</button>
        </form>
        {policy && (
          <div className="json-view" style={{ marginTop: 12 }}>{JSON.stringify(policy, null, 2)}</div>
        )}
      </div>
    </div>
  )
}
