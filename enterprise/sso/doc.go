// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

// Package sso is single sign-on's protocol (point 14): OpenID Connect's
// discovery, the authorisation code flow with PKCE, and the ID token's
// signature, issuer, audience, expiry and nonce. internal/auth keeps the
// providers and decides who a sign-in is for.
package sso

// Untagged, so `go build ./...` succeeds without `-tags enterprise`. See
// enterprise/doc.go.
