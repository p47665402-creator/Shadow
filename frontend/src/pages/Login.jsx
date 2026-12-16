import React, { useState } from 'react'
import { api, setSession } from '../api.js'

export default function Login({ onLogin }) {
  const [mode, setMode] = useState('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (e) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      if (mode === 'register') {
        await api.post('/auth/register', { username, password })
      }
      const data = await api.post('/auth/login', { username, password })
      setSession(data.access_token, data.user)
      onLogin(data.user)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login-card fade-in" onSubmit={submit}>
        <h1>SHADOW X</h1>
        <div className="slogan">ADVANCED CYBERSECURITY &amp; PENTEST LAB</div>
        <label>Username</label>
        <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
        <label>Password</label>
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required minLength={10} />
        {error && <div className="error-box">{error}</div>}
        <button style={{ width: '100%', marginTop: 18 }} disabled={busy}>
          {busy ? '…' : mode === 'login' ? 'Log in' : 'Create account'}
        </button>
        <p style={{ textAlign: 'center', marginTop: 16, fontSize: 12 }} className="muted">
          {mode === 'login' ? "No account? " : 'Already registered? '}
          <a href="#" className="mono" style={{ color: 'var(--neon)' }} onClick={(e) => { e.preventDefault(); setMode(mode === 'login' ? 'register' : 'login') }}>
            {mode === 'login' ? 'Register' : 'Log in'}
          </a>
        </p>
        <p className="muted" style={{ fontSize: 11, textAlign: 'center' }}>
          Authorized security testing only. Every scan requires an explicitly authorized project and a whitelisted target.
        </p>
      </form>
    </div>
  )
}
