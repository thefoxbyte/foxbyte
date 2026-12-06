// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

// Package vault is the vault's own logic, without the HSM (point 13,
// docs/FOX_P13_Vault_Design.md): its kinds, reference keys, the access log's
// chain, and the protocol between the engine and the vault service, with a
// client for it. The HSM side is enterprise/vault/hsm (cgo), and the service
// is enterprise/vault/cmd/fox-vault.
//
// It began as Gate 0's prototype; points 13.1 to 13.4 built the vault on it:
// the vault and its kinds (13.1), grants and limits (13.2), moving existing
// numbers in (13.3), and evidence, rotation, delete and update (13.4).
// Still to come (design, section 13): a backup and a standby of the vault
// database.
package vault

// Untagged, so `go build ./...` succeeds without `-tags enterprise`. See
// enterprise/doc.go.
