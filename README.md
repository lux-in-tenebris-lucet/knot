# Knot — per-tenant field-level encryption for multi-tenant SaaS

> No KMS required. No infra to stand up.

Knot is a TypeScript library for **per-tenant encryption** in **multi-tenant SaaS**
applications. It gives you **field-level encryption** with per-tenant keys
derived via HKDF-SHA-256 from a single master key, sealed with AES-256-GCM
under a versioned envelope format — with **Prisma**, **Drizzle**, and
**Mongoose** adapters so encryption happens at the ORM/ODM boundary instead
of scattered through your codebase. **No KMS required**: no per-tenant keys
to provision in a vendor console, no hosted key-management bill, no infra
beyond an environment variable.

A DB leak alone yields ciphertext — an attacker still needs the master key
*and* must derive each tenant's key individually.

Runs in Node, Bun, Deno, Cloudflare Workers, Vercel Edge.

```ts
import { Knot } from 'knot-tenant-encryption';

const knot = Knot.fromEnv();

const sealed = await knot.encrypt(tenantId, 'sk_live_abc123');
const plain  = await knot.decrypt(tenantId, sealed);
```

**IMPORTANT:** Pre-1.0. API and envelope format may change before v1.

## Why

I wrote this after getting sick of every npm encryption library using one master
key to encrypt every customer's data in a multi-tenant database. The prototype
lived inside a proxy I built to handle Razorpay and Decentro webhooks from a
Bubble app — Bubble couldn't do HMAC verification on raw request bodies, so my
proxy did. The proxy ended up storing a lot of customer secrets, and the
"industry standard" of one shared encryption key meant one DB leak would unlock
every tenant. HKDF-per-tenant derivation fixes that without a KMS bill or a
Vault cluster to run.

## Install

```sh
npm install knot-tenant-encryption
```

## Quickstart

### Core

```ts
import { Knot } from 'knot-tenant-encryption';

// Generate a master key once: `npx knot generate-key`
// Store it as MASTER_KEY in your environment.
const knot = Knot.fromEnv();

// Encrypt a customer secret
const sealed = await knot.encrypt(organization.id, customer.stripeApiKey);
await db.insert(apiKeys).values({ orgId: organization.id, value: sealed });

// Decrypt later
const row = await db.query.apiKeys.findFirst();
const plain = await knot.decrypt(row.orgId, row.value);
```

### Prisma

```ts
import { PrismaClient } from '@prisma/client';
import { Knot } from 'knot-tenant-encryption';
import { knotPrisma } from 'knot-tenant-encryption/prisma';

const knot = Knot.fromEnv();
const prisma = new PrismaClient().$extends(knotPrisma({
  knot,
  models: {
    ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] },
  },
}));

// Auto-encrypts on create/update, auto-decrypts on read.
await prisma.apiKey.create({ data: { organizationId: org.id, value: 'sk_live_abc' } });
const row = await prisma.apiKey.findFirst();
console.log(row.value); // 'sk_live_abc'
```

### Drizzle

```ts
import { seal, revealRows } from 'knot-tenant-encryption/drizzle';

await db.insert(apiKeys).values({
  organizationId: org.id,
  value: await seal(knot, org.id, 'sk_live_abc'),
});

const rows = await revealRows(knot, await db.select().from(apiKeys), {
  tenantIdColumn: 'organizationId',
  fields: ['value'],
});
```

### Mongoose

```ts
import mongoose, { Schema } from 'mongoose';
import { Knot } from 'knot-tenant-encryption';
import { knotMongoose } from 'knot-tenant-encryption/mongoose';

const knot = Knot.fromEnv();

const apiKeySchema = new Schema({
  organizationId: String,
  apiKey: String,
  apiKeyIndex: String, // sibling blind-index field — see below
});

apiKeySchema.plugin(knotMongoose, {
  knot,
  tenantIdColumn: 'organizationId',
  fields: ['apiKey'],
  blindIndex: {
    key: process.env.BLIND_INDEX_KEY!,
    fields: { apiKey: 'apiKeyIndex' },
  },
});

const ApiKey = mongoose.model('ApiKey', apiKeySchema);

// Auto-encrypts on save, auto-decrypts on read.
const doc = await ApiKey.create({ organizationId: org.id, apiKey: 'sk_live_abc' });
console.log(doc.apiKey); // 'sk_live_abc'

const found = await ApiKey.findOne({ organizationId: org.id });
console.log(found.apiKey); // 'sk_live_abc'

// Equality lookup via the blind index, without decrypting the table:
const found2 = await (ApiKey as any).findOneByKnotIndex('apiKey', org.id, 'sk_live_abc');
```

## How it compares

| | Key model | Infra required | Notes |
|---|---|---|---|
| **Knot** | Per-tenant, HKDF-derived from one master key | None — just an env var | Zero dependencies, ORM adapters, self-hosted |
| [prisma-field-encryption](https://github.com/47ng/prisma-field-encryption) / [@47ng/cloak](https://github.com/47ng/cloak) | Single static key for *all* tenants | None | Field-level encryption, but a DB leak + key leak exposes every tenant at once — no per-tenant isolation |
| [mongoose-field-encryption](https://github.com/AlexanderZaytsev/mongoose-field-encryption) | Single static key for *all* tenants | None | Same tradeoff as prisma-field-encryption, for Mongoose: one key encrypts every tenant's data, so a key leak unlocks everyone at once |
| [CipherStash Protect.js](https://github.com/cipherstash/protectjs) | Per-tenant keys | Hosted KMS (CipherStash) | Strong isolation, but ties you to a commercial hosted key-management service |
| [IronCore SaaS Shield](https://ironcorelabs.com/products/saas-shield/) | Per-tenant keys | Hosted KMS (IronCore) | Same tradeoff — per-tenant isolation via a commercial hosted KMS, not self-hosted |

Knot's niche: per-tenant key isolation *without* handing key management to a
vendor. That's a smaller trust surface for some teams and a worse fit for
others — see the threat model below.

## Threat model

Knot protects against **one-factor leaks**: if only your database leaks, the
attacker sees per-tenant ciphertext and cannot derive plaintext without the
master key. If only the master key leaks, the attacker has nothing without
the DB. Because each tenant's key is independently derived, a leak also
**limits cross-tenant blast radius** — an attacker who compromises one
tenant's data doesn't automatically get every other tenant's, unless they
also have the master key and target each tenant individually.

If *both* leak, the attacker must still derive each tenant's wrap key
individually (HKDF-SHA-256) and unwrap each DEK. This is linear overhead that
slows bulk exfiltration and forces per-tenant targeting — not a cryptographic
barrier.

**Knot does not protect against a compromised app server.** The master key
lives in your application's environment, so any attacker with code execution
or environment access in that environment can read it directly and decrypt
everything, the same as any envelope-encryption scheme without a remote KMS.
If your threat model includes a compromised app server, you need a hosted KMS
or HSM that keeps the key material out of your application process — Knot
trades that protection for having no external key-management infrastructure
to run.

**Out of scope:**
- Timing side-channels in your application layer
- Order-preserving / format-preserving encryption
- Secret storage for the master key itself (use a secrets manager)
- Hardware security modules

See [SECURITY.md](./SECURITY.md) for the full model and disclosure policy.

## Key rotation

Supply multiple master keys; `currentKeyId` controls which one encrypts new
data. Both keys can decrypt existing data. Re-wrap at your own pace:

```ts
const knot = new Knot({
  keys: [
    { id: 'v1', key: process.env.KNOT_V1! }, // legacy
    { id: 'v2', key: process.env.KNOT_V2! }, // new
  ],
  currentKeyId: 'v2',
});

// Background job: rewrap one row at a time, no plaintext re-encryption needed.
const rewrapped = await knot.rewrap(row.tenantId, row.ciphertext);
```

## Prisma adapter details

**Fail-closed by default.** The adapter always encrypts on write (a plaintext
value starting with `k1.` does not bypass encryption) and raises on read when
a configured field isn't a valid envelope, was tampered with, or was
encrypted for a different tenant. Pass `allowPlaintextReads: true` only
during a migration window where some rows are still plaintext — never in
normal production.

## Drizzle adapter details

Same fail-closed semantics as the Prisma adapter. Pass
`{ allowPlaintext: true }` to `reveal()` / `revealRows()` only during a
migration window.

## Mongoose adapter details

`knotMongoose` is a schema plugin (`schema.plugin(knotMongoose, config)`),
not a global client wrapper — apply it per schema. Same fail-closed
semantics as the other adapters. Unlike
[mongoose-field-encryption](https://github.com/AlexanderZaytsev/mongoose-field-encryption),
keys are derived **per tenant** via HKDF, not a single static key shared
across every document in the collection.

**Tenant id resolution** is checked in this order:
1. An explicit context override — `.setOptions({ knotTenantId })` on a
   query, or `doc.$locals.knotTenantId` on a document.
2. The configured `tenantIdColumn`, read from the document, the query
   filter, or the update payload.

**Known sharp edges:**
- `updateOne`, `updateMany`, `findOneAndUpdate`, `findOneAndReplace`, and
  `replaceOne` are intercepted (their top-level and `$set` fields get
  encrypted). `Model.collection.*` (the raw driver), `bulkWrite`, and
  `insertMany` are **not** — Mongoose runs no schema middleware for those at
  all. Route writes through the intercepted methods, or call
  `knot.encrypt()` yourself first.
- `.lean()` skips document hydration, so results never pass through `init`.
  The adapter decrypts lean results directly from the same query hooks it
  uses for hydrated documents, so this is handled — call it out here
  because it's the most common way a naive field-encryption plugin quietly
  leaks ciphertext to callers.
- Decryption deliberately does **not** happen in `post('init')`: Mongoose
  documents that `init` hooks are always synchronous, so a Promise returned
  from one is discarded rather than awaited. Async decryption there would
  race the caller. Reads are decrypted from `post('find')` /
  `post('findOne')` / `post('findOneAndUpdate')` / `post('findOneAndDelete')`
  / `post('findOneAndReplace')` instead, which are real, awaited async hooks.

**Blind index equality lookup** — the query helper takes an
already-computed index value rather than raw plaintext, since computing the
HMAC needs Web Crypto (inherently async) while Mongoose query helpers must
return synchronously to stay chainable:

```ts
const computed = await ApiKey.computeKnotIndex('apiKey', org.id, 'sk_live_abc');
const rows = await ApiKey.find().whereKnotIndex('apiKey', computed);

// or, for the common case, the one-call convenience statics:
const row = await ApiKey.findOneByKnotIndex('apiKey', org.id, 'sk_live_abc');
const rows2 = await ApiKey.findByKnotIndex('apiKey', org.id, 'sk_live_abc');
```

Plugin-injected statics and query helpers aren't visible to TypeScript
through `mongoose.model()`'s return type — that's a general limitation of
how Mongoose plugins interact with generics, not specific to this adapter.
Either cast (`(ApiKey as any).findOneByKnotIndex(...)`) or declare them on
your own model type.

## Blind index (equality lookup)

Deterministic HMAC per tenant, so you can `WHERE email_index = ?` without
decrypting the whole table:

```ts
import { BlindIndex } from 'knot-tenant-encryption';

const bi = new BlindIndex({ key: process.env.MASTER_KEY! });

const emailIndex = await bi.compute(org.id, 'email', 'user@example.com');
// → stable, tenant-scoped, indexable.
```

## Compatibility

| Runtime              | Supported |
|----------------------|-----------|
| Node.js ≥ 20         | ✅        |
| Bun ≥ 1.1            | ✅        |
| Deno ≥ 1.40          | ✅        |
| Cloudflare Workers   | ✅        |
| Vercel Edge          | ✅        |

Pure Web Crypto under the hood. Zero runtime dependencies.

## Status

Pre-1.0. Envelope format version is `k1` and is committed to stability once we
hit 1.0. API may change until then.

## Security disclosure

Email **abhilaksh@nox.today** (or open a private GitHub security advisory).
See [SECURITY.md](./SECURITY.md).

## License

MIT
