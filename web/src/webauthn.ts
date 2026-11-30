// SPDX-License-Identifier: AGPL-3.0-or-later
// The browser's half of a passkey (point 15.2): the server's WebAuthn options
// carry binary fields as base64url, which navigator.credentials needs as
// bytes, and its answer goes back as base64url JSON, which the server parses.

const dec = (s: string): ArrayBuffer => {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4))
  const out = new Uint8Array(b.length)
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i)
  return out.buffer
}
const enc = (buf: ArrayBuffer | null | undefined): string => {
  if (!buf) return ''
  const bytes = new Uint8Array(buf)
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

type Opts = { publicKey: Record<string, any> }

export const passkeysAvailable = () => typeof window !== 'undefined' && !!window.PublicKeyCredential

// createPasskey makes a passkey from the server's creation options.
export async function createPasskey(opts: unknown): Promise<unknown> {
  const pk = { ...(opts as Opts).publicKey }
  pk.challenge = dec(pk.challenge)
  pk.user = { ...pk.user, id: dec(pk.user.id) }
  pk.excludeCredentials = (pk.excludeCredentials ?? []).map((c: any) => ({ ...c, id: dec(c.id) }))
  const cred = (await navigator.credentials.create({ publicKey: pk as PublicKeyCredentialCreationOptions })) as PublicKeyCredential | null
  if (!cred) throw new Error('No passkey was made.')
  const r = cred.response as AuthenticatorAttestationResponse
  return {
    id: cred.id, rawId: enc(cred.rawId), type: cred.type,
    response: { attestationObject: enc(r.attestationObject), clientDataJSON: enc(r.clientDataJSON), transports: r.getTransports?.() ?? [] },
    clientExtensionResults: cred.getClientExtensionResults(),
  }
}

// usePasskey answers the server's request options with one of the account's passkeys.
export async function usePasskey(opts: unknown): Promise<unknown> {
  const pk = { ...(opts as Opts).publicKey }
  pk.challenge = dec(pk.challenge)
  pk.allowCredentials = (pk.allowCredentials ?? []).map((c: any) => ({ ...c, id: dec(c.id) }))
  const cred = (await navigator.credentials.get({ publicKey: pk as PublicKeyCredentialRequestOptions })) as PublicKeyCredential | null
  if (!cred) throw new Error('No passkey was used.')
  const r = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id, rawId: enc(cred.rawId), type: cred.type,
    response: { authenticatorData: enc(r.authenticatorData), clientDataJSON: enc(r.clientDataJSON), signature: enc(r.signature), userHandle: enc(r.userHandle) },
    clientExtensionResults: cred.getClientExtensionResults(),
  }
}
