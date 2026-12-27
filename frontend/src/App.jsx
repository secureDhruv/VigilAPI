import { useState } from 'react'
import './App.css'
import { CrtBackground } from './components/CrtBackground'

const API_BASE = 'http://127.0.0.1:8000'

function severityClass(sev) {
  if (sev === 'critical') return 'critical'
  if (sev === 'high') return 'high'
  if (sev === 'medium') return 'medium'
  if (sev === 'low') return 'low'
  return 'info'
}

function App() {
  const [token, setToken] = useState(null)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [authMode, setAuthMode] = useState('login')
  const [message, setMessage] = useState('')
  const [specUrl, setSpecUrl] = useState('https://petstore3.swagger.io/api/v3/openapi.json')
  const [endpoints, setEndpoints] = useState([])
  const [scanTarget, setScanTarget] = useState('http://127.0.0.1:9000')
  const [scanResult, setScanResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [manualPath, setManualPath] = useState('/pet/debug')
  const [manualMethod, setManualMethod] = useState('GET')

  async function handleAuth(e) {
    e.preventDefault()
    setMessage('')
    try {
      const res = await fetch(`${API_BASE}/auth/${authMode}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.detail || 'Request failed')

      if (authMode === 'register') {
        setMessage('Account created. Now log in.')
        setAuthMode('login')
      } else {
        setToken(data.access_token)
        setMessage('')
      }
    } catch (err) {
      setMessage(err.message)
    }
  }

  async function authedFetch(path, options = {}) {
    const res = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers: {
        ...(options.headers || {}),
        Authorization: `Bearer ${token}`,
      },
    })
    const data = await res.json()
    if (!res.ok) throw new Error(data.detail || 'Request failed')
    return data
  }

  async function importSpec() {
    setLoading(true)
    setMessage('')
    try {
      const data = await authedFetch('/discovery/scan-spec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ spec_url: specUrl }),
      })
      setMessage(`Imported ${data.discovered} endpoints (${data.newly_added} new)`)
      await loadEndpoints()
    } catch (err) {
      setMessage(err.message)
    } finally {
      setLoading(false)
    }
  }

  async function loadEndpoints() {
    try {
      const data = await authedFetch('/discovery/endpoints')
      setEndpoints(data)
    } catch (err) {
      setMessage(err.message)
    }
  }

  async function reportObserved() {
    setMessage('')
    try {
      const data = await authedFetch('/discovery/report-observed', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: manualPath, method: manualMethod }),
      })
      setMessage(data.shadow ? `Shadow endpoint recorded: ${manualMethod} ${manualPath}` : data.message)
      await loadEndpoints()
    } catch (err) {
      setMessage(err.message)
    }
  }

  async function runScan() {
    setLoading(true)
    setMessage('')
    setScanResult(null)
    try {
      const data = await authedFetch('/scanner/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ base_url: scanTarget }),
      })
      setScanResult(data)
    } catch (err) {
      setMessage(err.message)
    } finally {
      setLoading(false)
    }
  }

  if (!token) {
    return (
      <>
        <CrtBackground speed={1} opacity={0.35} />
        <div className="auth-screen">
          <h1>VIGILAPI</h1>
          <form onSubmit={handleAuth}>
            <input
              type="email"
              placeholder="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button type="submit">
              {authMode === 'login' ? '[ log in ]' : '[ register ]'}
            </button>
          </form>
          <button
            className="link-btn"
            onClick={() => setAuthMode(authMode === 'login' ? 'register' : 'login')}
            style={{ marginTop: 12 }}
          >
            {authMode === 'login' ? 'need an account? register' : 'have an account? log in'}
          </button>
          {message && <p className="message" style={{ marginTop: 16 }}>{message}</p>}
        </div>
      </>
    )
  }

  return (
    <>
      <CrtBackground speed={1} opacity={0.35} />
      <div className="app">
        <div className="brand">
          <h1>VIGILAPI</h1>
          <span className="tag">shadow api scanner</span>
        </div>
        <p className="subtitle">authorized-target heuristic security scanning</p>

        {message && <div className="message">{message}</div>}

        <div className="grid-2">
          <div className="panel">
            <h2>Import spec</h2>
            <div className="row">
              <input
                value={specUrl}
                onChange={(e) => setSpecUrl(e.target.value)}
                style={{ flex: 1, minWidth: 260 }}
              />
              <button onClick={importSpec} disabled={loading}>Import</button>
              <button onClick={loadEndpoints} disabled={loading}>Refresh</button>
            </div>
          </div>

          <div className="panel">
            <h2>Report observed endpoint</h2>
            <div className="row">
              <input
                placeholder="/pet/debug"
                value={manualPath}
                onChange={(e) => setManualPath(e.target.value)}
                style={{ flex: 1, minWidth: 200 }}
              />
              <select value={manualMethod} onChange={(e) => setManualMethod(e.target.value)}>
                <option>GET</option>
                <option>POST</option>
                <option>PUT</option>
                <option>DELETE</option>
                <option>PATCH</option>
              </select>
              <button onClick={reportObserved} disabled={loading}>Report</button>
            </div>
          </div>
        </div>

        {endpoints.length > 0 && (
          <div className="panel">
            <h2>Inventory — {endpoints.length} endpoints</h2>
            <table>
              <thead>
                <tr><th>Method</th><th>Path</th><th>Source</th><th>Status</th></tr>
              </thead>
              <tbody>
                {endpoints.map((ep) => (
                  <tr key={ep.id} className={ep.documented ? '' : 'shadow-row'}>
                    <td>{ep.method}</td>
                    <td>{ep.path}</td>
                    <td>{ep.source}</td>
                    <td>{ep.documented ? 'documented' : <span className="badge high">shadow</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="panel">
          <h2>Run scan</h2>
          <div className="row">
            <input
              value={scanTarget}
              onChange={(e) => setScanTarget(e.target.value)}
              style={{ flex: 1, minWidth: 260 }}
            />
            <button onClick={runScan} disabled={loading}>Run scan</button>
          </div>
        </div>

        {scanResult && (
          <div className="panel">
            <h2>Results — highest risk {scanResult.highest_risk}</h2>
            <table>
              <thead>
                <tr><th>Method</th><th>Path</th><th>Risk</th><th>Severity</th><th>Issues</th></tr>
              </thead>
              <tbody>
                {scanResult.results.map((r, i) => (
                  <tr key={i}>
                    <td>{r.method}</td>
                    <td>{r.path}</td>
                    <td className="risk-score">{r.risk_score}</td>
                    <td><span className={`badge ${severityClass(r.severity)}`}>{r.severity}</span></td>
                    <td className="issues-list">{r.issues.join('; ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  )
}

export default App