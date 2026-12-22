# T2F — Two-factor authentication for MTA:SA

This folder contains the standalone TwoFactor module. It is server-side only and does not add a login UI: integrate the exports into your existing login flow.

## Features
- TOTP (RFC 6238, SHA-1, 30-second period, six digits, ±1 time-step).
- Per-account secret storage through MTA account data.
- Enrollment confirmation before 2FA is enabled.
- One-time recovery codes, stored as hashes.
- Attempt throttling and one-use recovery-code consumption.
- Server-side exports; no client-supplied account identifiers are trusted.

## Install
1. Copy modules/twofactor/resource into mods/deathmatch/resources/[security]/t2f.
2. Add start t2f to mtaserver.conf.
3. Start this resource before your login resource.
4. Set storageSalt in settings.xml to a long random value. Back it up securely; changing it invalidates recovery codes.

## Lua API
All calls are server-side:

    local ok, secret, otpauthUri = exports.t2f:beginEnrollment(player)
    local enabled, recoveryCodes = exports.t2f:confirmEnrollment(player, code)
    local verified, reason = exports.t2f:verify(player, codeOrRecoveryCode)
    local enabled = exports.t2f:isEnabled(player)
    local disabled = exports.t2f:disable(player, codeOrRecoveryCode)

Call verify only after primary-password verification and before granting logged-in state. The player element determines the account; never accept an account name or user ID from a client event.

## Native library
MTA resources are Lua resources, not arbitrary DLL/SO files. The resource here is the directly loadable MTA implementation. The sibling native library is a portable cryptographic helper with a C ABI, built as DLL on Windows and SO on Linux by GitHub Actions. It is not falsely presented as an MTA server module and is not loaded by Lua automatically. The Lua resource remains usable without it.

## Security
Use HTTPS for enrollment UIs, never log secrets or submitted codes, restrict ACL access to exports, and protect account-data backups. This module cannot secure a login flow that marks a player logged in before calling verify.
