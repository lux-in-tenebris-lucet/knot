# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial release scaffolding.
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
