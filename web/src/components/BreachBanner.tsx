// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { getBreaches, type Breach } from '../api'
import { clockText } from '../pages/Breaches'

// While a breach is open, every page says so, with its nearest clock (point
// 16.5). Admins only: the register is theirs, and anyone else's request is
// refused, which shows nothing.
export default function BreachBanner() {
  const [open, setOpen] = useState<Breach[]>([])
  useEffect(() => {
    let live = true
    const look = () => getBreaches().then(r => { if (live) setOpen(r.breaches.filter(b => b.state === 'open')) }).catch(() => {})
    look()
    const t = setInterval(look, 60_000)
    return () => { live = false; clearInterval(t) }
  }, [])
  if (open.length === 0) return null
  return (
    <div className="pii-warning" role="alert" data-testid="breach-banner" style={{ marginBottom: 12 }}>
      {open.map(b => {
        const c = b.clocks.find(x => x.state === 'late') ?? b.clocks.find(x => x.state === 'due') ?? b.clocks.find(x => x.state === 'decide')
        return (
          <div key={b.id}>
            <b>Breach #{b.id}: {b.title}</b>{c ? <> — {c.what.split(' (')[0]}: {clockText(c)}</> : ' — every clock met'}{' '}
            <Link to="/breaches">The register</Link>
          </div>
        )
      })}
    </div>
  )
}
