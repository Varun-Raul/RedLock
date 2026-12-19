import { useState } from 'react'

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
    <form onSubmit={login} className="card">
      <div className="wordmark"><i className="brand"/>Heimdall</div>
      <p>Find what an AI agent can be tricked into doing, fix it, and prove the fix holds.</p>
      <label>Username<input name="username" autoComplete="username" required/></label>
      <label>Password
        <div className="relative">
          <input name="password" type={visible ? 'text' : 'password'} autoComplete="current-password" required/>
          <button type="button" className="show" onClick={() => setVisible(!visible)}>{visible ? 'Hide' : 'Show'}</button>
        </div>
      </label>
      {error && <p role="alert">{error}</p>}
      <button className="primary w-full">Sign in</button>
      <small>Demo account: <code>{account.username}</code> / <code>{account.password}</code></small>
    </form>
  </main>
}
