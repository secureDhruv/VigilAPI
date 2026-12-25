import { useState } from 'react'

const API_BASE = 'http://127.0.0.1:8000'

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
      <div style={{ maxWidth: 400, margin: '80px auto', fontFamily: 'sans-serif' }}>
        <h1>VigilAPI</h1>
        <form onSubmit={handleAuth}>
          <input
            type="email"
            placeholder="Email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
            style={{ display: 'block', width: '100%', marginBottom: 8, padding: 8 }}
          />
          <input
            type="password"
            placeholder="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            style={{ display: 'block', width: '100%', marginBottom: 8, padding: 8 }}
          />
          <button type="submit" style={{ width: '100%', padding: 8 }}>
            {authMode === 'login' ? 'Log in' : 'Register'}
          </button>
        </form>
        <button
          onClick={() => setAuthMode(authMode === 'login' ? 'register' : 'login')}
          style={{ marginTop: 8, background: 'none', border: 'none', color: 'blue', cursor: 'pointer' }}
        >
          {authMode === 'login' ? 'Need an account? Register' : 'Have an account? Log in'}
        </button>
        {message && <p style={{ color: 'red' }}>{message}</p>}
      </div>
    )
  }

  return (
    <div style={{ maxWidth: 900, margin: '40px auto', fontFamily: 'sans-serif' }}>
      <h1>VigilAPI</h1>
      {message && <p style={{ color: 'crimson' }}>{message}</p>}

      <section style={{ marginBottom: 24 }}>
        <h2>Import API spec</h2>
        <input
          value={specUrl}
          onChange={(e) => setSpecUrl(e.target.value)}
          style={{ width: '70%', padding: 8, marginRight: 8 }}
        />
        <button onClick={importSpec} disabled={loading}>Import spec</button>
        <button onClick={loadEndpoints} disabled={loading} style={{ marginLeft: 8 }}>
          Refresh inventory
        </button>
      </section>

      <section style={{ marginBottom: 24 }}>
        <h2>Report observed endpoint</h2>
        <input
          placeholder="/pet/debug"
          value={manualPath}
          onChange={(e) => setManualPath(e.target.value)}
          style={{ width: '40%', padding: 8, marginRight: 8 }}
        />
        <select
          value={manualMethod}
          onChange={(e) => setManualMethod(e.target.value)}
          style={{ padding: 8, marginRight: 8 }}
        >
          <option>GET</option>
          <option>POST</option>
          <option>PUT</option>
          <option>DELETE</option>
          <option>PATCH</option>
        </select>
        <button onClick={reportObserved} disabled={loading}>Report</button>
      </section>

      {endpoints.length > 0 && (
        <section style={{ marginBottom: 24 }}>
          <h2>Inventory ({endpoints.length})</h2>
          <table style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #ccc' }}>
                <th>Method</th>
                <th>Path</th>
                <th>Source</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((ep) => (
                <tr
                  key={ep.id}
                  style={{ background: ep.documented ? 'transparent' : '#ffe6e6' }}
                >
                  <td>{ep.method}</td>
                  <td>{ep.path}</td>
                  <td>{ep.source}</td>
                  <td>{ep.documented ? 'Documented' : 'Shadow API'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <section style={{ marginBottom: 24 }}>
        <h2>Run scan</h2>
        <input
          value={scanTarget}
          onChange={(e) => setScanTarget(e.target.value)}
          style={{ width: '70%', padding: 8, marginRight: 8 }}
        />
        <button onClick={runScan} disabled={loading}>Run scan</button>
      </section>

      {scanResult && (
        <section>
          <h2>Results — highest risk: {scanResult.highest_risk}</h2>
          <table style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #ccc' }}>
                <th>Method</th>
                <th>Path</th>
                <th>Risk</th>
                <th>Severity</th>
                <th>Issues</th>
              </tr>
            </thead>
            <tbody>
              {scanResult.results.map((r, i) => (
                <tr key={i} style={{ borderBottom: '1px solid #eee' }}>
                  <td>{r.method}</td>
                  <td>{r.path}</td>
                  <td>{r.risk_score}</td>
                  <td>{r.severity}</td>
                  <td>{r.issues.join('; ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  )
}

export default App