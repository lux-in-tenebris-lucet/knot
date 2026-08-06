# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Mongoose adapter (`knot-tenant-encryption/mongoose`): a schema plugin
  (`schema.plugin(knotMongoose, config)`) that encrypts configured paths on
  save/update, decrypts on read, and maintains sibling blind-index fields
  for equality lookups. Same fail-closed semantics as the Prisma/Drizzle
  adapters. `mongoose` is an optional peer dependency; the core package
  stays zero-runtime-dependency (the adapter only imports Mongoose's types,
  erased at compile time).

## [0.2.0]

### Added
- Kysely adapter (`knot/kysely`): a `KyselyPlugin` (`knotKysely()`) that
  transparently decrypts configured columns on read (`transformQuery` /
  `transformResult`) and guards writes against silently storing plaintext.
  Since Kysely's `transformQuery` is synchronous and encryption is not,
  writes go through an explicit async step first — `sealField()` /
  `sealRow()` — and the plugin throws if a configured column receives a
  bare string instead of a sealed value.
- `blindIndexes` config on `KyselyTableConfig` — `sealRow()` populates a
  configured blind-index column alongside the ciphertext, for equality
  lookups against otherwise non-deterministic AES-GCM ciphertext. The
  plugin also throws if a query compares an encrypted column directly in
  a `WHERE ... = ...`, since that can never match.
- `kysely` added as an optional peer dependency, referenced only via
  `import type` in `src/kysely/index.ts` — the core package and the
  `knot/kysely` subpath's compiled output both remain free of any runtime
  dependency on `kysely`.
- 21 new tests covering the Kysely adapter against a real in-memory SQLite
  database (via `better-sqlite3`): round-trip encryption on insert /
  update / upsert / delete-with-returning, the write guard, fail-closed
  reads, blind-index lookups, and the documented single-table-only scope
  for automatic decryption.
- Kysely quickstart section in the README.
- TypeORM adapter (`knot/typeorm`), centered on an `encryptedColumn()`
  `ValueTransformer` factory for `@Column({ transformer })`. Because
  `ValueTransformer.to()`/`.from()` are synchronous and have no request
  context, while knot's encryption is async and needs the tenant id, the
  transformer is a fail-closed guard (passes through valid envelopes,
  throws on anything else) and delegates the actual encrypt/decrypt to a
  new `createKnotSubscriber()` (`EntitySubscriberInterface`), which runs
  before column transformers, can be async, and has the full entity.
- `runWithTenant()` / `getTenantId()` / `tryGetTenantId()` — an
  `AsyncLocalStorage`-based ambient tenant context for the TypeORM
  adapter. When set, the subscriber cross-checks it against each row's own
  tenant id column and throws `TenantContextMismatchError` on a mismatch —
  catching queries that are missing a tenant-scoping filter, a bug class
  the Prisma/Drizzle adapters can't detect.
- `encryptPartial()` / `decryptRows()` escape hatches for
  `repository.update()` / raw `QueryBuilder` calls, which bypass TypeORM's
  entity lifecycle (and therefore subscribers) entirely.
- Blind-index auto-population for the TypeORM adapter: an entity config's
  `blindIndex` entries are computed from plaintext and written alongside
  the encrypted field, on both the subscriber and `encryptPartial()` paths.
- `typeorm` added as an optional peer dependency; core remains at zero
  runtime dependencies.
- 34 new tests covering the transformer guard, subscriber hooks, tenant
  context isolation, the manual escape hatches, and an insert → load
  round trip.
- `MasterKeyProvider` interface for pluggable master key resolution, built
  around the existing multi-key rotation model (`listKeyIds` /
  `getCurrentKeyId` / `getKeyMaterial`).
- `Knot.fromProvider(provider, opts?)` — builds a `Knot` from any
  `MasterKeyProvider` by resolving every reported key id up front.
- `StaticMasterKeyProvider` and `EnvMasterKeyProvider` (core, no new
  dependencies) — the provider form of the existing `key`/`keys` config and
  `Knot.fromEnv()`, with `EnvMasterKeyProvider` generalizing env-based
  rotation to one env var per key id.
- New `knot-tenant-encryption/kms` subpath with three optional providers:
  `AwsKmsMasterKeyProvider` (`@aws-sdk/client-kms`, optional peer
  dependency, loaded lazily), `VaultMasterKeyProvider` (HashiCorp Vault KV
  v2, `fetch`-based), and `InfisicalMasterKeyProvider` (`fetch`-based). None
  of these are required to use Knot — the core package remains
  zero-runtime-dependency and works without any of them installed.
- README section on the two deployment modes (env master key vs KMS-held
  master key) and why per-tenant HKDF derivation stays local either way.

## [0.1.2]

### Security / correctness
- **[HIGH]** Prisma extension now wraps `findUniqueOrThrow`, `findFirstOrThrow`,
  `updateMany`, `updateManyAndReturn`, `createManyAndReturn`, `delete`, and
  `deleteMany`. Previously these methods fell through unmodified — an
  adapter positioned as "transparent encryption" silently returned raw
  ciphertext for any call that wasn't in the narrow supported set.
- **[MEDIUM]** Empty strings are now encrypted by the adapters. The prior
  `v.length === 0` skip left `""` values as plaintext on write, which then
  failed on readback with `StrictModeViolationError`.
- **[MEDIUM]** `SECURITY.md` now accurately describes the integrity model.
  The previous "replayed tags fail closed" claim was overstated — the
  baseline AAD binds only (version, keyId, tenantId), so same-tenant
  ciphertext is interchangeable across fields and rows. New section makes
  this explicit and points at the opt-in `aad`.
- **[MEDIUM]** `docs/MIGRATING.md` backfill recipe rewritten to use a raw
  Prisma client. The previous snippet either threw (no tenantId in
  `where`) or double-encrypted (adapter re-sealing an already-sealed
  value). Repro added to the test suite implicitly via the double-encrypt
  guard.

### Added
- Optional `aad` parameter on `Knot.encrypt()` / `Knot.decrypt()` /
  `Knot.decryptBytes()` for binding ciphertext to a context (field name,
  row id, etc.) within a tenant. Same `aad` required on decrypt.
- `aadFor` option on `ModelConfig` (Prisma) and `RevealConfig` (Drizzle)
  to auto-populate `aad` per field. Opt-in; default remains tenant-only
  binding.
- `updateMany` now requires the `where` clause to pin the tenant id.
  Without it, data cannot be safely encrypted across a multi-tenant
  result set — the adapter throws rather than silently mis-encrypting.
- 20 new tests covering AAD binding, new Prisma methods, empty-string
  handling, and cross-field-swap prevention.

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
