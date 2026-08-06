# Security Policy

## Reporting a vulnerability

**Do not open a public GitHub issue for security problems.**

Please use [GitHub private security advisories](https://github.com/lux-in-tenebris-lucet/knot/security/advisories/new)
or email abhilaksh@nox.today.

You can expect:
- Acknowledgement within 72 hours.
- A coordinated fix and disclosure timeline.

## Threat model

Knot is designed to compartmentalize customer secrets in a multi-tenant
database so that partial breaches degrade gracefully. This section is a
summary; see [THREAT_MODEL.md](./THREAT_MODEL.md) for the full writeup,
including the assumptions each guarantee depends on and pointers to the
vectors that verify them.

### What Knot protects against

- **Database-only leak.** An attacker who exfiltrates only the database sees
  ciphertext. They cannot derive tenant keys without the master key.
- **Master-key-only leak.** An attacker with only the master key has nothing
  to decrypt.
- **Cross-tenant data access.** Decrypting tenant A's ciphertext with tenant
  B's id fails — AES-GCM authenticated additional data binds each envelope
  to its tenant.
- **Tampered ciphertext.** Bit-flips to the wrapped DEK, nonces, or payload
  fail cleanly via GCM's authenticated encryption.
- **Silent plaintext acceptance.** Strict mode (default) rejects anything
  that isn't a valid knot envelope on decrypt.
- **Optional ciphertext-swap prevention (opt-in `aad`).** Callers can pass
  an `aad` string (e.g. field or row identifier) to bind ciphertext to a
  context within a tenant. Different `aad` on decrypt fails.

### What Knot does NOT protect against

- **Ciphertext replay within the same binding.** Without an `aad` value, a
  valid envelope encrypted for `(masterKey, tenantId)` is interchangeable
  with any other envelope for the same `(masterKey, tenantId)`. An attacker
  with database write access could copy tenant A's `apiKey` ciphertext into
  their `webhookSecret` column, or copy a stale ciphertext over a newer one.
  Decryption would succeed. To mitigate, pass `{ aad: fieldName }` (or a
  row-specific binding like `{ aad: \`${fieldName}:${rowId}\` }`) on both
  encrypt and decrypt. The ORM adapters expose an `aadFor` config for this.
- **Freshness / rollback.** The envelope has no timestamp or sequence
  number. An attacker who has seen prior ciphertexts can restore an older
  value if they have write access. Out of scope for the library; handle at
  the application layer (e.g. audit log, version columns).

### Other scenarios NOT in scope

- **Combined DB + master-key leak.** The attacker can derive each tenant's
  key and decrypt. Linear overhead only; not a cryptographic barrier.
- **Application-layer side channels.** Timing of your code outside
  knot is your responsibility.
- **Memory inspection.** Managed runtimes (V8, etc.) do not guarantee
  plaintext is never paged to swap.
- **Side-channel attacks on Web Crypto.** Knot uses the platform primitives;
  their side-channel resistance is the runtime's concern.
- **Master-key storage.** Put the master key in your environment via a
  proper secrets manager (AWS Secrets Manager, Doppler, Infisical, etc).
  Knot does not manage the lifecycle of the master key.

### Design choices

- **HKDF-SHA-256** for tenant wrap-key derivation. RFC 5869.
  Distinct salts for wrap keys and blind-index keys to prevent cross-use.
- **AES-256-GCM** for authenticated encryption of both the DEK and the
  data. 12-byte random nonces (96 bits). Additional authenticated data
  includes the envelope version, key id, and tenant id.
- **Envelope encryption.** Each encryption generates a random 32-byte DEK.
  The DEK is wrapped with the tenant-derived wrap key. Rotation re-wraps
  the DEK only; data ciphertext is untouched, so rotation scales
  linearly with the number of records, not their total size.
- **Versioned envelope format.** `k1.<base64url>` is the current wire
  format. Future versions change the prefix (`k2.`), never the algorithm
  silently.
- **Fail closed by default.** Strict mode rejects non-envelope input on
  decrypt. It is configurable per `Knot` instance via the `strict: false`
  constructor option; there is no per-call override. The ORM adapters
  expose their own migration-only opt-out flags (`allowPlaintextReads`
  for Prisma, `allowPlaintext` on `reveal()` / `revealRows()` for
  Drizzle) which should be disabled once a backfill is complete.

## Dependencies

Knot ships with **zero runtime dependencies**. Only dev dependencies exist for
build and test tooling.

## Audit status

Knot has not undergone a paid third-party security audit. It wraps
well-studied primitives (HKDF, AES-GCM) provided by the runtime. Review
every commit before using in production; see the full test suite for the
properties it claims to uphold.

## Scope

Knot is a library. It does not provide:
- Key storage (use a secrets manager).
- Access-control logic (your application's job).
- Audit logging (logs are your application's job).
- Network-level protections.
