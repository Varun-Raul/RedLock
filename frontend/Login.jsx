import { useState } from 'react'
import Globe from './Globe'

const account = { username: 'admin', password: 'heimdall' }
const sessionKey = 'heimdall.demo.signedIn'

export default function Login({ children }) {
  const [signedIn, setSignedIn] = useState(() => sessionStorage.getItem(sessionKey) === 'yes')
  const [visible, setVisible] = useState(false)
  const [error, setError] = useState('')
  function login(event) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    if (fields.get('username').trim() !== account.username || fields.get('password') !== account.password) {
      setError('Incorrect username or password. Try the demo account below.')
      return
    }
    sessionStorage.setItem(sessionKey, 'yes')
    setError('')
    setVisible(false)
    setSignedIn(true)
  }
  function logout() {
    sessionStorage.removeItem(sessionKey)
    location.hash = '#/overview'
    setSignedIn(false)
  }
  // The connected client owns authentication for real data.
  if (window.heimdallRequest) return children(null)
  if (signedIn) return children(logout)
  return <main className="login">
    <div className="login-art">
      <div className="wordmark"><i className="brand"/>Heimdall</div>
      <Globe/>
      <div className="pitch">
        <div className="eyebrow">Agent security</div>
        <h1>See what your<br/>agents can do.</h1>
        <p>Verify permissions, inspect evidence and review policy changes in one workspace.</p>
      </div>
    </div>
    <form onSubmit={login}>
      <div className="eyebrow">Sandbox workspace</div>
      <h2>Welcome back</h2>
      <p>Sign in to review your verification runs.</p>
      <label>Username<input name="username" autoComplete="username" required placeholder="Enter username"/></label>
      <label>Password
        <div className="relative">
          <input name="password" type={visible ? 'text' : 'password'} autoComplete="current-password" required placeholder="Enter password"/>
          <button type="button" className="show" onClick={() => setVisible(!visible)}>{visible ? 'Hide' : 'Show'}</button>
        </div>
      </label>
      {error && <p role="alert">{error}</p>}
      <button className="primary w-full">Sign in &nbsp; →</button>
      <small>Demo credentials &nbsp; <code>{account.username}</code> / <code>{account.password}</code></small>
    </form>
  </main>
}
