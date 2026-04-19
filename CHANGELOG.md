# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1]

### Security
- **[HIGH]** Adapter write paths no longer use prefix-based "already encrypted"
  detection. A plaintext value happening to start with `k1.` previously
  bypassed encryption in `sealRow()` (Drizzle) and the Prisma extension's
  create/update/upsert paths, silently storing it as-is. Writes now always
  call `knot.encrypt()`. See [GHSA-TODO].
- **[MEDIUM]** Adapter read paths are now fail-closed by default.
  `reveal()`, `revealRows()`, and the Prisma extension's read interceptors
  previously returned non-envelope values unchanged and swallowed decrypt
  failures. They now propagate `StrictModeViolationError` /
  `DecryptionFailedError`. An opt-in `allowPlaintext` (Drizzle) /
  `allowPlaintextReads` (Prisma) flag restores the old behavior for
  migration windows. Do not enable in normal production.

### Added
- `RevealOptions.allowPlaintext` (Drizzle helpers) — explicit opt-in for
  migration windows.
- `KnotPrismaOptions.allowPlaintextReads` — Prisma extension equivalent.
- Adapter test suite (14 tests) covering the above fixes.

## [0.1.0]

### Added
- Initial release.
- Core `Knot` class with per-tenant HKDF key derivation (RFC 5869) and
  AES-256-GCM envelope encryption.
- Versioned envelope wire format (`k1.<base64url>`).
- Master-key rotation via multi-master support + `rewrap()`.
- `BlindIndex` for deterministic per-tenant equality lookups.
- Strict-mode-by-default decryption (rejects non-envelope input).
- Master-key entropy validation at init.
- Prisma client extension (`knot/prisma`).
- Drizzle helper functions (`knot/drizzle`).
- CLI: `npx knot generate-key`.
- RFC 5869 HKDF known-answer tests.
- Cross-runtime support: Node 20+, Bun, Deno, Cloudflare Workers, Vercel Edge.
