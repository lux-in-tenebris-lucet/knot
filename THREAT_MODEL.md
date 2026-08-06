# Threat Model

This document is the formal threat model for knot: what it defends against,
what it explicitly does not, and the assumptions those guarantees depend on.
It complements the shorter summaries in [README.md](./README.md#threat-model)
and [SECURITY.md](./SECURITY.md), which point here for the full writeup.

Knot's design goal is narrow: **compartmentalize per-tenant secrets in a
shared, multi-tenant datastore so that a partial breach degrades gracefully
instead of exposing every tenant at once.** It is not a general-purpose
secrets manager, an access-control system, or a defense against a compromised
application.

## In scope

### 1. A database-only breach yields ciphertext, not plaintext

If an attacker exfiltrates the database (or a backup, replica, or logging
sink that captured a row) but never obtains the master key, every value they
see is an opaque `k1.<base64url>` envelope
([src/envelope.ts](./src/envelope.ts)). Recovering plaintext requires:

1. The master key.
2. Deriving the tenant's wrap key from it via HKDF-SHA-256
   ([src/hkdf.ts](./src/hkdf.ts)).
3. Unwrapping the per-record data-encryption key (DEK) and passing AES-256-GCM
   authentication ([src/aes.ts](./src/aes.ts)).

None of that is present in the database. A DB-only attacker with no master
key has ciphertext and nothing else.

### 2. Per-tenant derivation limits the blast radius of a single derived-key leak

Knot never encrypts with the master key directly. Each tenant's wrap key is
`HKDF-SHA-256(masterKey, salt="knot:v1:tenant-wrap", info=tenantId)` — a
one-way derivation. Consequences:

- **A leaked *derived* tenant key does not expose other tenants.** Because
  HKDF is a pseudorandom function, knowing tenant A's derived wrap key gives
  an attacker no advantage in computing tenant B's wrap key or the master
  key itself. Compare this to the common pattern of one shared AES key for
  every tenant, where a single key leak (via a logging bug, a cache dump, a
  debug endpoint) decrypts the entire table.
- **A leaked *derived* key does not decrypt other records under a different
  tenant ID even with the same master key.** `Knot.decrypt` re-derives the
  wrap key from `(masterKey, tenantId)` on every call; an envelope sealed
  for `tenant-a` fails GCM authentication if unwrapped under `tenant-b`,
  because the AAD used to wrap the DEK is bound to the key ID *and* tenant ID
  (see `src/knot.ts`, `knot:v1:wrap:${keyId}:${tenantId}`). This is exercised
  by the `tenant-mismatch` vector in `test-vectors.json` (`knotFailures`).
- **The wrap key is never the encryption key for data.** Each `encrypt()`
  call generates a fresh random 32-byte DEK, encrypts the payload with it,
  and only wraps *that* DEK with the tenant key. A single ciphertext
  compromise (e.g. an implementation bug that leaks one plaintext) does not
  expose the tenant's wrap key, let alone the master key.
- Combined DB + master-key compromise still requires deriving each tenant's
  key individually before decrypting that tenant's records — linear
  per-tenant work, not a single global key to steal. This raises the cost of
  bulk exfiltration and forces per-tenant targeting; it is not a
  cryptographic barrier once the master key is in hand (see "Out of scope"
  below).

### 3. Tamper detection via GCM authentication tags, fail-closed

Both layers of the envelope — the wrapped DEK and the data ciphertext — are
sealed with AES-256-GCM, an authenticated cipher. Any modification to the
ciphertext, the nonce, the wrapped DEK, or the additional authenticated data
(AAD) causes `crypto.subtle.decrypt` to throw, which knot converts to a
`DecryptionFailedError` ([src/aes.ts](./src/aes.ts),
[src/errors.ts](./src/errors.ts)) rather than returning corrupted or partial
plaintext. This is exercised directly by the `aesGcm.tamperedDecrypt` and
`knotFailures` (`tampered-data-ciphertext`) vectors in `test-vectors.json`.

Fail-closed extends beyond ciphertext tampering:

- **Structurally malformed envelopes** (wrong prefix, invalid base64url,
  truncated body, unsupported version byte) are rejected by
  `decodeEnvelope` with `InvalidEnvelopeError` before any cryptographic
  operation runs (`envelope.malformed` vectors).
- **Unknown key IDs** — an envelope referencing a `keyId` the running
  `Knot` instance doesn't have registered — raise `UnknownKeyIdError` rather
  than silently trying another key.
- **Non-envelope input** is rejected outright in strict mode (the default):
  `Knot` refuses to "decrypt" a plaintext string that happens to be sitting
  in an encrypted column (e.g. from an incomplete migration), instead of
  returning it verbatim. This prevents the specific failure mode where a
  backfill bug silently serves plaintext because the code assumed everything
  in that column was already encrypted.
- **Optional AAD binding** (`{ aad: 'fieldName' }` or a row-specific value)
  extends tamper detection to *ciphertext-swap* attacks within the same
  tenant — copying one field's ciphertext into another column, or replaying
  a stale value over a fresh one for the same field, fails authentication
  once the AAD differs. This is opt-in per encrypt/decrypt call; see
  [SECURITY.md](./SECURITY.md) for what happens when it's omitted.

## Out of scope

Knot is a data-at-rest encryption layer, not a runtime security boundary.
The following are explicitly **not** defended against:

- **A compromised application server.** If an attacker has code execution
  inside the process that holds the master key (or can call into it), they
  can call `knot.decrypt()` directly, dump the master key from process
  memory, or simply read plaintext as the application produces it. No
  library-level control can prevent this — the application server *is* the
  trust boundary knot sits behind, not one it protects.
- **Master key exfiltration from the environment.** If the master key is
  read out of `process.env`, a secrets manager response, a `.env` file
  checked into a repo, or a misconfigured logging pipeline, the attacker can
  derive any tenant's key on demand and decrypt everything in the database.
  Knot has no mechanism to detect, prevent, or limit this — see
  "Assumptions" below for what it expects of key storage instead.
- **Side channels.** This includes timing side channels in the calling
  application's code (e.g. non-constant-time comparisons elsewhere in your
  stack), any side-channel weaknesses in the runtime's Web Crypto
  implementation (V8, Node's OpenSSL bindings, Bun's BoringSSL, Deno's
  implementation — knot calls `crypto.subtle` and inherits whatever
  properties the host provides), and memory-based side channels such as
  plaintext or key material being paged to swap by a managed runtime. Knot
  zeroes the DEK buffer after use (`src/knot.ts`) as a defense-in-depth
  measure, but garbage-collected, JIT-compiled runtimes offer no guarantee
  against copies, deoptimized code paths, or swap.
- **Malicious insiders with application-level access.** Anyone with
  legitimate credentials to call the application's own decrypt path (an
  admin panel, an internal API, a support tool) can already read plaintext
  through that path. Knot protects the *database*, not the application's
  own authorization model — that's your access-control layer's job.
- **Freshness and rollback.** The envelope carries no timestamp or sequence
  number. An attacker with database write access who has observed a prior
  ciphertext can restore it over a newer value, and decryption will
  succeed. Detecting this requires application-layer versioning or audit
  logging.
- **Order-preserving or searchable encryption beyond equality.** The blind
  index (`src/blind-index.ts`) supports exact-match lookup only, via a
  keyed HMAC. It intentionally leaks equality (two rows with the same
  plaintext value produce the same blind index per tenant/field) and
  nothing else — no range queries, no partial matches.
- **Key storage, rotation triggers, access-control, audit logging, or
  network-level protections.** These are the calling application's
  responsibility; knot provides the primitive (`rewrap()`) for re-wrapping
  a DEK under a new master key once you decide to rotate, not a rotation
  scheduler or a place to keep the key.

## Assumptions

Every guarantee above holds only if the following hold:

- **Master key entropy.** Knot assumes the master key was generated by a
  cryptographically secure random source with close to full entropy across
  its 32–64 bytes — e.g. `npx knot generate-key`, or an equivalent CSPRNG.
  `parseMasterKey` ([src/key.ts](./src/key.ts)) rejects a small set of
  obviously degenerate keys (all-zero, all bytes identical, fewer than 8
  distinct byte values) as a last-resort sanity check against catastrophic
  misconfiguration. This is **not** an entropy audit — a low-entropy key
  that happens to pass those crude heuristics (e.g. a short human-chosen
  passphrase padded to length) defeats every guarantee in this document,
  because HKDF and AES-GCM security both assume the input key material is
  effectively uniform random.
- **Environment security.** The master key is assumed to be stored and
  transmitted with at least the same rigor as any other production secret:
  a secrets manager or equivalent, not committed to source control, not
  written to application logs, and accessible only to the processes and
  operators that need it. Knot reads the key once at `Knot` construction
  time (`Knot.fromEnv()` reads `process.env`) and does not manage its
  lifecycle, storage, rotation cadence, or access policy beyond that.
- **Nonce uniqueness.** Every AES-GCM nonce (12 bytes, for both DEK-wrapping
  and data encryption) is generated fresh via `crypto.getRandomValues`
  ([src/aes.ts](./src/aes.ts)) on every `encrypt()`/`rewrap()` call. AES-GCM
  security collapses if the same (key, nonce) pair is ever reused; knot
  never accepts a caller-supplied nonce, precisely to remove that failure
  mode from the API surface. This assumes the runtime's CSPRNG
  (`crypto.getRandomValues`) is not predictable or exhaustible in a way
  that would make a 96-bit nonce collide in practice.
- **Runtime cryptographic correctness.** Knot implements no cryptographic
  primitives itself — every derivation and encryption call goes through the
  host's Web Crypto (`crypto.subtle`) implementation for HKDF-SHA-256,
  AES-256-GCM, and HMAC-SHA-256. Its guarantees inherit whatever correctness
  and side-channel resistance the host runtime (Node/OpenSSL, Bun/BoringSSL,
  Deno, or a given edge platform's isolate) actually provides.
- **Tenant ID trustworthiness.** `tenantId` is mixed directly into the HKDF
  derivation and into the AAD for both wrap and data encryption. Knot
  assumes the calling application supplies a `tenantId` it has already
  authenticated (e.g. from a session or an authorized row), not one an
  end user can set arbitrarily on a decrypt call. Knot enforces that
  ciphertext for tenant A cannot be decrypted under tenant B's ID; it does
  not enforce that your application is asking on behalf of the right
  tenant in the first place.
- **Faithful storage/transport of the envelope string.** Whatever stores or
  moves the `k1.` envelope (a DB column, a queue message, a cache entry) is
  assumed not to mutate it in ways indistinguishable from tampering — e.g.
  Unicode normalization, whitespace trimming, or truncation applied by an
  intermediary would be caught as authentication failure (fail-closed, per
  "In scope" above) but would also mean legitimate data becomes
  undecryptable.

## Verifying these guarantees

The specific claims above that are mechanically checkable are pinned as
fixed test vectors in [test-vectors.json](./test-vectors.json) and verified
by `npm run verify:vectors` (see [package.json](./package.json)):

- Blast radius / tenant isolation → `knotFailures[label="tenant-mismatch"]`
- Tamper detection (data ciphertext) → `knotFailures[label="tampered-data-ciphertext"]`,
  `aesGcm.tamperedDecrypt`
- Fail-closed on malformed input → `envelope.malformed`
- Fail-closed on unknown key id → `knotFailures[label="unknown-key-id"]`
- Fail-closed on non-envelope input (strict mode) →
  `knotFailures[label="strict-mode-non-envelope-input"]`
- Deterministic per-tenant key derivation (the mechanism blast-radius
  limiting depends on) → `hkdf.deriveTenantWrapKey`,
  `hkdf.deriveTenantBlindIndexKey`

These are unit-level cryptographic checks, not a substitute for an
independent security audit — see "Audit status" in
[SECURITY.md](./SECURITY.md).
