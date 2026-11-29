// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { onStepUp, stepUp, stepUpPasskeyBegin, stepUpPasskeyFinish } from '../api'
import { passkeysAvailable, usePasskey } from '../webauthn'

// The step-up (point 15): a sensitive action answered "confirm it is you"
// opens this dialog; a fresh code or a passkey, and the action is sent again.
// Reading values back from the vault, its grants, rotating keys, unmasking,
// changing admins and resetting someone's second factor ask for one.
export function StepUpProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const [code, setCode] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const done = useRef<((ok: boolean) => void) | null>(null)

  const ask = useCallback(() => new Promise<boolean>(resolve => {
    done.current = resolve
    setCode(''); setErr(''); setOpen(true)
  }), [])
  useEffect(() => { onStepUp(ask); return () => onStepUp(null) }, [ask])

  const finish = (ok: boolean) => {
    setOpen(false)
    done.current?.(ok)
    done.current = null
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr('')
    try { await stepUp(code.trim()); finish(true) } catch (x) { setErr((x as Error).message); setCode('') } finally { setBusy(false) }
  }
  const withPasskey = async () => {
    setBusy(true); setErr('')
    try { await stepUpPasskeyFinish(await usePasskey(await stepUpPasskeyBegin())); finish(true) } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }

  return (
    <>
      {children}
      {open && (
        <div className="modal-overlay">
          <form className="modal fade-up" role="dialog" aria-modal="true" aria-label="Confirm it is you" data-testid="stepup" onSubmit={submit} style={{ maxWidth: 420 }}>
            <h3 style={{ marginTop: 0 }}>Confirm it is you</h3>
            <p className="muted" style={{ marginTop: 0 }}>This needs a fresh second factor: a code from your authenticator app, a recovery code, or your passkey. It stands five minutes.</p>
            <input aria-label="Step-up code" placeholder="123456" autoComplete="one-time-code" autoFocus value={code} onChange={e => setCode(e.target.value)} />
            {err && <div className="err" style={{ marginTop: 8 }}>{err}</div>}
            <div className="row" style={{ gap: 8, marginTop: 10, flexWrap: 'wrap' }}>
              <button className="primary" disabled={busy || !code.trim()}>Confirm</button>
              {passkeysAvailable() && <button type="button" className="ghost" disabled={busy} onClick={withPasskey}>Use a passkey</button>}
              <button type="button" className="ghost" onClick={() => finish(false)}>Cancel</button>
            </div>
          </form>
        </div>
      )}
    </>
  )
}
