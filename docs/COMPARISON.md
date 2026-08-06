# How knot compares

This is a decision aid, not a scoreboard. If another tool fits your stack, use it.

## TL;DR

| I want…                                                      | Use                        |
|--------------------------------------------------------------|----------------------------|
| Per-tenant encryption in a Node/TS app, no infra             | **knot**                   |
| Field-level encryption only in Prisma, single-key OK         | `@47ng/prisma-field-encryption` |
| Enterprise KMS with audit, HSM, key policies                 | AWS KMS + Encryption SDK   |
| On-prem key server with per-call EaaS                        | HashiCorp Vault transit    |
| Hosted multi-tenant key platform with SDKs                   | IronCore SaaS Shield       |
| Searchable encryption (blind indexes + tokenization)         | CipherSweet                |
| Just hash an API key, never decrypt                          | Better Auth `apiKey`       |

## Feature matrix

| Capability                              | knot | cryptr | @47ng/cloak | prisma-field-encryption | AWS Encryption SDK | Vault Transit | Unkey |
|-----------------------------------------|:----:|:------:|:-----------:|:-----------------------:|:------------------:|:-------------:|:-----:|
| Per-tenant key derivation (HKDF)        |  ✅  |   ❌   |     ❌      |           ❌            |        ❌          |       ✅      |   ✅  |
| AES-256-GCM (authenticated)             |  ✅  |   ✅   |     ✅      |           ✅            |        ✅          |       ✅      |   ✅  |
| Envelope encryption (rotate w/o re-enc) |  ✅  |   ❌   |     ❌      |           ❌            |        ✅          |       ✅      |   ✅  |
| Zero infrastructure                     |  ✅  |   ✅   |     ✅      |           ✅            |        ❌          |       ❌      |   ❌  |
| Pure Web Crypto (edge-runtime ready)    |  ✅  |   ❌   |     ❌*     |           ❌            |        ❌          |       n/a     |  n/a  |
| Open-source license (MIT/Apache)        |  ✅  |   ✅   |     ✅      |           ✅            |        ✅          |       BSL     |  AGPL |
| Zero runtime dependencies               |  ✅  |   ✅   |     ❌      |           ❌            |        ❌          |       n/a     |  n/a  |
| Fail-closed strict mode by default      |  ✅  |   n/a  |     ❌      |           ❌†           |        ✅          |       ✅      |   ✅  |
| Versioned wire format                   |  ✅  |   ❌   |     ✅      |           ❌            |        ✅          |       ✅      |   ✅  |
| Built-in master-key rotation tooling    |  ✅  |   ❌   |     ⚠️      |           ⚠️            |        ✅          |       ✅      |   ✅  |
| Deterministic blind-index for equality  |  ✅  |   ❌   |     ❌      |           ⚠️            |        ❌          |       ✅      |   ❌  |
| Prisma / Drizzle / Kysely adapters       |  ✅  |   ❌   |     Prisma  |           Prisma        |        ❌          |       ❌      |   ❌  |

\* `@47ng/cloak` has partial browser support, but the CLI flow depends on Node `crypto`.
† [`prisma-field-encryption` #152](https://github.com/47ng/prisma-field-encryption/issues/152) documents an open fail-open bug in strict mode as of this writing.

## When not to use knot

- **You are on AWS and already pay for KMS.** The AWS Encryption SDK with a KMS keyring is a fine answer. You pay KMS per call and get audit + HSM for free.
- **You need ordered or range queries on encrypted fields.** knot's blind index is equality-only. Use CipherSweet, or store derived bucket columns in plaintext for range queries.
- **You must not hold the master key in process memory at all.** Use Vault transit — every encrypt/decrypt hops to the Vault server.
- **You want to hash API keys, not encrypt them.** If you never need plaintext after issuance, `bcrypt(key)` + prefix index is simpler. Better Auth's `apiKey` plugin does exactly this.
- **You need homomorphic / format-preserving / order-preserving encryption.** Not in scope for knot.

## What knot specifically fixes

From the research we did before building this:

1. **[`cryptr` is a single-key trap](https://www.npmjs.com/package/cryptr).** 266K weekly downloads. Its own README says *"if you require anything more than basic encryption, you probably want to use something more advanced."* One `secret`, one keychain. Every tenant shares.
2. **[`@47ng/cloak` isn't per-tenant.](https://github.com/47ng/cloak)** It's a keychain with fingerprint-addressed rotation, but all tenants share the keychain. Per-tenant isolation is not a design goal.
3. **[`prisma-field-encryption #152`](https://github.com/47ng/prisma-field-encryption/issues/152): strict mode silently returns plaintext.** Fail-open defeats the point. knot rejects non-envelope input by default.
4. **[Tink JS is dead.](https://groups.google.com/g/tink-users/c/awhF4cs_mVE)** Google deprecated the JS port in 2023. Nothing took its place.
5. **KMS costs scale with tenant count.** [AWS's own architecture blog](https://aws.amazon.com/blogs/architecture/simplify-multi-tenant-encryption-with-a-cost-conscious-aws-kms-key-strategy/) acknowledges "thousands of keys" becomes expensive. knot derives in-process — same master key, per-tenant compartmentalization, zero per-tenant cost.
6. **Vault transit is a network hop per call.** [HashiCorp's own engineering blog](https://medium.com/hashicorp-engineering/scaling-data-encryption-with-hashicorp-vaults-transit-engine-2d0cb3d31c2f) notes it "is one of the most taxing operations on a Vault server." knot does crypto in-process.
7. **Unkey is AGPL and service-coupled.** You can't just import the encryption primitive; you adopt their stack. knot is a library.

## What knot does NOT try to be

- An auth library. Use Clerk, WorkOS, Better Auth, Lucia, etc.
- A secrets manager. Use AWS Secrets Manager, Doppler, Infisical, etc.
- A KMS. Use AWS KMS, GCP KMS, Azure Key Vault, etc.
- A searchable-encryption suite. Use CipherSweet.
