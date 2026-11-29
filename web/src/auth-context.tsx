import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { me as fetchMe, type User } from './api'

// enrol: the policy requires this account to set up a second factor, and it
// has none (point 15): every page but Security is held until it does.
type AuthState = { user: User | null; loading: boolean; setUser: (u: User | null) => void; enrol: boolean; setEnrol: (b: boolean) => void }

const AuthCtx = createContext<AuthState>({ user: null, loading: true, setUser: () => {}, enrol: false, setEnrol: () => {} })

export const useAuth = () => useContext(AuthCtx)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [enrol, setEnrol] = useState(false)
  useEffect(() => {
    fetchMe()
      .then(r => { setUser(r.user); setEnrol(!!r.mfa?.enrol) })
      .catch(() => setUser(null))
      .finally(() => setLoading(false))
  }, [])
  return <AuthCtx.Provider value={{ user, loading, setUser, enrol, setEnrol }}>{children}</AuthCtx.Provider>
}
