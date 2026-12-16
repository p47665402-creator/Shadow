import React from 'react'

export function SeverityBadge({ severity }) {
  return <span className={`badge ${severity}`}>{severity}</span>
}

export default function FindingsTable({ findings }) {
  if (!findings?.length) return <p className="muted">No findings recorded for this view.</p>
  return (
    <table>
      <thead>
        <tr>
          <th>Severity</th><th>CVSS</th><th>Finding</th><th>Recommendation</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((f) => (
          <tr key={f.id ?? `${f.title}-${f.evidence}`}>
            <td><SeverityBadge severity={f.severity} /></td>
            <td className="mono">{f.cvss ? f.cvss.toFixed(1) : '—'}</td>
            <td>
              <strong>{f.title}</strong>
              {f.cve_ids ? <div className="mono muted" style={{ fontSize: 11 }}>{f.cve_ids}</div> : null}
              <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>{f.description}</div>
            </td>
            <td style={{ fontSize: 12 }}>{f.recommendation}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
