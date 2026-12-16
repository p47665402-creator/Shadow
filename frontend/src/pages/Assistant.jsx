import React, { useEffect, useState } from 'react'
import { api } from '../api.js'

export default function Assistant() {
  const [question, setQuestion] = useState('')
  const [messages, setMessages] = useState([])
  const [status, setStatus] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => { api.get('/assistant/status').then(setStatus).catch(() => {}) }, [])

  const ask = async (e) => {
    e.preventDefault()
    if (!question.trim()) return
    setBusy(true)
    setError('')
    try {
      const answer = await api.post('/assistant/ask', { question })
      setMessages((m) => [...m, { role: 'user', text: question }, { role: 'assistant', text: answer.answer, source: answer.source }])
      setQuestion('')
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }

  const suggestions = [
    'Explain the OWASP Top 10 and how to test each category.',
    'How do I fix missing security headers (CSP, HSTS)?',
    'What does a CVSS 9.8 mean and how do I prioritize it?',
    'Explain how nmap -sV works and how to keep it safe.',
    'How should passwords be stored securely in 2025?',
  ]

  return (
    <div className="fade-in">
      <h2 className="page-title">AI Assistant</h2>
      <p className="page-sub">
        Cybersecurity copilot: vulnerability explanations, remediation guidance, tool manuals and methodology.
        Mode: <span className="mono" style={{ color: 'var(--neon)' }}>{status?.mode || 'offline knowledge base'}</span>
      </p>
      {error && <div className="error-box">{error}</div>}

      <div className="card chat-box">
        {messages.length === 0 && (
          <div className="muted" style={{ fontSize: 13 }}>
            Try:{' '}
            {suggestions.map((s) => (
              <a key={s} href="#" onClick={(e) => { e.preventDefault(); setQuestion(s) }}
                style={{ color: 'var(--neon)', display: 'block', margin: '4px 0' }}>{s}</a>
            ))}
          </div>
        )}
        {messages.map((m, i) => (
          <div key={i} className={`chat-msg ${m.role}`}>
            <div>{m.text}</div>
            {m.source && <div className="src">source: {m.source}</div>}
          </div>
        ))}
        <form onSubmit={ask} style={{ display: 'flex', gap: 10 }}>
          <input value={question} onChange={(e) => setQuestion(e.target.value)} placeholder="Ask about a vulnerability, a tool, a remediation…" />
          <button disabled={busy || !question.trim()}>{busy ? '…' : 'Ask'}</button>
        </form>
      </div>
    </div>
  )
}
