import React, { useEffect, useState } from 'react'
import { api } from '../api.js'

export default function Projects() {
  const [projects, setProjects] = useState([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [form, setForm] = useState({ name: '', client: '', description: '', authorization_ref: '', authorized: false })
  const [selected, setSelected] = useState(null)
  const [targets, setTargets] = useState([])
  const [targetForm, setTargetForm] = useState({ kind: 'domain', value: '', note: '' })

  const load = () => api.get('/projects').then(setProjects).catch((e) => setError(e.message))
  useEffect(() => { load() }, [])

  const openProject = (p) => {
    setSelected(p)
    api.get(`/projects/${p.id}/targets`).then(setTargets).catch((e) => setError(e.message))
  }

  const createProject = async (e) => {
    e.preventDefault()
    setError(''); setNotice('')
    try {
      const created = await api.post('/projects', form)
      setForm({ name: '', client: '', description: '', authorization_ref: '', authorized: false })
      setNotice(`Project "${created.name}" created.`)
      load()
    } catch (err) { setError(err.message) }
  }

  const authorize = async (p) => {
    const ref = window.prompt(`Authorization reference (contract, signed mandate) for "${p.name}":`, p.authorization_ref || '')
    if (ref === null) return
    try {
      await api.patch(`/projects/${p.id}`, { ...p, authorized: true, authorization_ref: ref })
      setNotice(`Project "${p.name}" marked as explicitly authorized (${ref}). You can now whitelist targets.`)
      load()
      if (selected?.id === p.id) openProject({ ...p, authorized: true, authorization_ref: ref })
    } catch (err) { setError(err.message) }
  }

  const addTarget = async (e) => {
    e.preventDefault()
    setError(''); setNotice('')
    try {
      await api.post(`/projects/${selected.id}/targets`, targetForm)
      setTargetForm({ kind: 'domain', value: '', note: '' })
      setNotice('Target whitelisted.')
      openProject(selected)
    } catch (err) { setError(err.message) }
  }

  const removeTarget = async (t) => {
    if (!window.confirm(`Remove ${t.value} from the whitelist?`)) return
    try { await api.del(`/projects/${selected.id}/targets/${t.id}`); openProject(selected) } catch (err) { setError(err.message) }
  }

  return (
    <div className="fade-in">
      <h2 className="page-title">Projects &amp; Targets</h2>
      <p className="page-sub">Each audit lives in a project with an explicit authorization and a strict target whitelist.</p>
      {error && <div className="error-box">{error}</div>}
      {notice && <div className="success-box">{notice}</div>}

      <div className="grid two">
        <div className="card">
          <h3>Projects</h3>
          <table>
            <thead><tr><th>Name</th><th>Client</th><th>Authorization</th><th></th></tr></thead>
            <tbody>
              {projects.map((p) => (
                <tr key={p.id}>
                  <td><strong>{p.name}</strong></td>
                  <td className="muted">{p.client || '—'}</td>
                  <td>{p.authorized ? <span className="badge completed">authorized</span> : <span className="badge failed">not authorized</span>}</td>
                  <td style={{ display: 'flex', gap: 6 }}>
                    <button onClick={() => openProject(p)}>Targets</button>
                    {!p.authorized && <button onClick={() => authorize(p)}>Authorize</button>}
                  </td>
                </tr>
              ))}
              {projects.length === 0 && <tr><td colSpan="4" className="muted">No project yet.</td></tr>}
            </tbody>
          </table>
        </div>

        <div className="card">
          <h3>New project</h3>
          <form onSubmit={createProject}>
            <label>Name *</label>
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required maxLength={128} />
            <label>Client</label>
            <input value={form.client} onChange={(e) => setForm({ ...form, client: e.target.value })} />
            <label>Description</label>
            <textarea rows={3} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
            <label>Authorization reference</label>
            <input value={form.authorization_ref} onChange={(e) => setForm({ ...form, authorization_ref: e.target.value })} placeholder="Signed mandate / contract ID" />
            <button style={{ marginTop: 16 }}>Create project</button>
          </form>
        </div>
      </div>

      {selected && (
        <div className="card fade-in" style={{ marginTop: 16 }}>
          <h3>Target whitelist — {selected.name} {selected.authorized ? '' : '(authorize the project first)'}</h3>
          <form className="scan-form" onSubmit={addTarget}>
            <div>
              <label>Type</label>
              <select value={targetForm.kind} onChange={(e) => setTargetForm({ ...targetForm, kind: e.target.value })}>
                <option value="domain">domain</option>
                <option value="ip">ip</option>
                <option value="cidr">cidr</option>
                <option value="url">url</option>
              </select>
            </div>
            <div>
              <label>Value (wildcard allowed for domains: *.example.com)</label>
              <input value={targetForm.value} onChange={(e) => setTargetForm({ ...targetForm, value: e.target.value })} required placeholder="*.example.com or 10.20.30.0/24" />
            </div>
            <div>
              <label>Note</label>
              <input value={targetForm.note} onChange={(e) => setTargetForm({ ...targetForm, note: e.target.value })} />
            </div>
            <div><button disabled={!selected.authorized}>Add to whitelist</button></div>
          </form>
          <table style={{ marginTop: 14 }}>
            <thead><tr><th>Type</th><th>Value</th><th>Note</th><th></th></tr></thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id}>
                  <td className="mono">{t.kind}</td>
                  <td className="mono">{t.value}</td>
                  <td className="muted">{t.note || '—'}</td>
                  <td><button className="danger" onClick={() => removeTarget(t)}>Remove</button></td>
                </tr>
              ))}
              {targets.length === 0 && <tr><td colSpan="4" className="muted">Whitelist empty.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
