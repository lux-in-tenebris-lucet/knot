# Knot — per-tenant field-level encryption for multi-tenant SaaS

> No KMS required. KMS supported, if you already run one.

Knot is a TypeScript library for **per-tenant encryption** in **multi-tenant SaaS**
applications. It gives you **field-level encryption** with per-tenant keys
derived via HKDF-SHA-256 from a single master key, sealed with AES-256-GCM
under a versioned envelope format — with **Prisma**, **Drizzle**, **Kysely**,
**Mongoose**, and **TypeORM** adapters so encryption happens at the
ORM/ODM boundary instead of scattered through your codebase. **No KMS
required**: no per-tenant keys to provision in a vendor console, no hosted
key-management bill, no infra beyond an environment variable. If you
already run AWS KMS, Vault, or Infisical, Knot can pull the *one* master
key from there instead — see
[Master key providers](#master-key-providers).

A DB leak alone yields ciphertext — an attacker still needs the master key
*and* must derive each tenant's key individually.

Runs in Node, Bun, Deno, Cloudflare Workers, Vercel Edge. Ships with Prisma,
Drizzle, Kysely, Mongoose, and TypeORM adapters, plus a NestJS integration.

```ts
import { Knot } from 'knot-tenant-encryption';

const knot = Knot.fromEnv();

const sealed = await knot.encrypt(tenantId, 'sk_live_abc123');
const plain  = await knot.decrypt(tenantId, sealed);
```

**IMPORTANT:** Pre-1.0. API and envelope format may change before v1.

**Using an AI coding agent?** See [AGENTS.md](./AGENTS.md) for a terse,
example-heavy integration guide, or [llms-full.txt](./llms-full.txt) for the
complete flattened API reference. [llms.txt](./llms.txt) indexes all docs.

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

### Kysely

```ts
import { Kysely, SqliteDialect } from 'kysely';
import { Knot } from 'knot-tenant-encryption';
import { knotKysely, sealRow } from 'knot-tenant-encryption/kysely';

const knot = Knot.fromEnv();
const cfg = { tenantIdColumn: 'organizationId', fields: ['value'] };

const db = new Kysely<DB>({
  dialect: new SqliteDialect({ database: sqliteDb }),
  plugins: [knotKysely({ knot, tables: { apiKeys: cfg } })],
});

// Write: seal the row first (Kysely's query builder can't run async code).
await db.insertInto('apiKeys')
  .values(await sealRow(knot, { organizationId: org.id, value: 'sk_live_abc' }, cfg) as any)
  .execute();

// Read: decrypted automatically.
const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirst();
console.log(row.value); // 'sk_live_abc'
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

### TypeORM

```ts
import { Knot } from 'knot-tenant-encryption';
import { encryptedColumn, createKnotSubscriber, runWithTenant } from 'knot-tenant-encryption/typeorm';

const knot = Knot.fromEnv();

@Entity()
class ApiKey {
  @Column() organizationId!: string;
  @Column({ transformer: encryptedColumn({ label: 'ApiKey.value' }) }) value!: string;
}

const dataSource = new DataSource({
  entities: [ApiKey],
  subscribers: [
    createKnotSubscriber({
      knot,
      entities: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    }),
  ],
});

// Auto-encrypts on save, auto-decrypts on find — see "TypeORM adapter
// details" below for why runWithTenant() matters here.
await runWithTenant(org.id, async () => {
  const repo = dataSource.getRepository(ApiKey);
  await repo.save({ organizationId: org.id, value: 'sk_live_abc' });
  const row = await repo.findOneBy({ id });
  console.log(row.value); // 'sk_live_abc'
});
```

### NestJS

```ts
import { KnotModule, KnotTenantMiddleware, KnotService } from 'knot-tenant-encryption/nestjs';

@Module({ imports: [KnotModule.forRoot({ knot: { key: process.env.MASTER_KEY! } })] })
export class AppModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(KnotTenantMiddleware).forRoutes('*');
  }
}

// Elsewhere: no tenantId argument — KnotService reads it from the request.
await this.knot.encrypt(customer.stripeApiKey); // knot: KnotService
```

## How it compares

| | Key model | Infra required | Notes |
|---|---|---|---|
| **Knot** | Per-tenant, HKDF-derived from one master key | None — just an env var (KMS/Vault/Infisical optional) | Zero dependencies, ORM adapters, self-hosted |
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

See [THREAT_MODEL.md](./THREAT_MODEL.md) for the full formal threat model
(in-scope guarantees, out-of-scope scenarios, and the assumptions they rest
on), and [SECURITY.md](./SECURITY.md) for the disclosure policy.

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

## Master key providers

Everything above assumes the master key lives in an environment variable
(`Knot.fromEnv()`) or is passed in directly (`new Knot({ key })` /
`new Knot({ keys, currentKeyId })`). That's still the default and requires no
extra dependencies. `MasterKeyProvider` generalizes *where the master key
material comes from*, so the same rotation model — multiple key ids, one
`currentKeyId` for new writes, all of them decryptable — works whether the
key sits in your environment or in a secrets manager you already run:

```ts
export interface MasterKeyProvider {
  listKeyIds(): Promise<string[]>;
  getCurrentKeyId(): Promise<string>;
  getKeyMaterial(keyId: string): Promise<string | Uint8Array>;
}
```

`Knot.fromProvider(provider)` resolves every key id a provider reports once,
up front, and builds a regular `Knot` from the result — so a provider-backed
`Knot` behaves exactly like one built from static `keys`.

### Two deployment modes

**Env master key (default).** `Knot.fromEnv()` / `EnvMasterKeyProvider` reads
the master key from process env vars — one var per rotation version if you
want multiple. Zero infrastructure, zero dependencies.

**KMS-held master key (optional).** `knot-tenant-encryption/kms` ships three
providers — `AwsKmsMasterKeyProvider`, `VaultMasterKeyProvider`,
`InfisicalMasterKeyProvider` — that fetch the master key from AWS KMS,
HashiCorp Vault, or Infisical instead of an env var:

```ts
import { Knot } from 'knot-tenant-encryption';
import { AwsKmsMasterKeyProvider } from 'knot-tenant-encryption/kms';

// ciphertextBlob is the master key, encrypted once with your CMK
// (`kms:Encrypt`) — only the ciphertext needs to be stored anywhere.
const provider = new AwsKmsMasterKeyProvider({
  region: 'us-east-1',
  keys: [{ id: 'v1', ciphertextBlob: process.env.KNOT_KMS_BLOB_V1! }],
  currentKeyId: 'v1',
});
const knot = await Knot.fromProvider(provider);
```

```ts
import { VaultMasterKeyProvider } from 'knot-tenant-encryption/kms';

// KV v2 versioning maps directly onto Knot's key ids: each `vault kv put`
// creates a new version, and old versions stay decryptable.
const provider = new VaultMasterKeyProvider({
  address: process.env.VAULT_ADDR!,
  token: process.env.VAULT_TOKEN!,
  path: 'knot/master-key',
});
```

```ts
import { InfisicalMasterKeyProvider } from 'knot-tenant-encryption/kms';

// One Infisical secret name per rotation version, same pattern as
// EnvMasterKeyProvider.
const provider = new InfisicalMasterKeyProvider({
  token: process.env.INFISICAL_TOKEN!,
  projectId: process.env.INFISICAL_PROJECT_ID!,
  environment: 'prod',
  keys: { v1: 'MASTER_KEY_V1' },
  currentKeyId: 'v1',
});
```

**Why per-tenant derivation still happens locally either way.** None of these
providers hand tenant data to KMS/Vault/Infisical, and none of them ask a
remote service to do the AES-GCM sealing. They do exactly one thing: resolve
the *one* master key's raw bytes. Every per-tenant key is still derived with
local HKDF-SHA-256, and every encrypt/decrypt is still local AES-256-GCM —
identical to the env-var mode, just sourced from a hardened secrets store
instead of `process.env`. This keeps Knot's core zero-dependency and
keeps the per-tenant isolation property (a DB leak alone still isn't enough)
regardless of which mode you pick.

Be precise about what a KMS-backed master key actually buys you: once
`Knot.fromProvider()` resolves the key, it's held in memory for the process
lifetime exactly like the env-var mode, so it doesn't change the "compromised
app server" caveat in the [threat model](#threat-model) — an attacker with
code execution in a running process can still read the resolved key from
memory either way. What it *does* change is exposure at rest and over
config/deploy pipelines: the value sitting in your environment or CI secrets
is a KMS ciphertext blob or a Vault/Infisical token scoped to one secret,
not the master key itself.

### Optional dependencies

`AwsKmsMasterKeyProvider` uses `@aws-sdk/client-kms`, loaded lazily and
listed as an optional peer dependency — install it only if you use that
provider (`npm install @aws-sdk/client-kms`). `VaultMasterKeyProvider` and
`InfisicalMasterKeyProvider` are pure `fetch`, no SDK needed. The core
package (`knot-tenant-encryption`) never imports any of `knot-tenant-encryption/kms`'s
code and has zero runtime dependencies regardless of what you install.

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

## Kysely adapter details

Kysely's plugin hook for building queries (`transformQuery`) is
synchronous, but encryption (Web Crypto) isn't — so the plugin can't
encrypt a value the moment `.values()` is called, the way Prisma's async
`$extends` hooks can. Writes go through an explicit step first:
`sealField()` / `sealRow()` encrypt ahead of time and wrap the result in a
`SealedValue` marker, which the plugin unwraps back to ciphertext when it
builds the query — and **throws if a configured column instead receives a
plain string**, so a forgotten `await seal...()` fails loudly instead of
writing plaintext. `transformResult` (which *is* async) then decrypts
every configured column automatically on the way back, for `select`,
`insert`/`update`/`delete` with `.returning()`, and upserts.

`blindIndexes` on the table config maps an encrypted field to a column
that stores its `BlindIndex` hash; `sealRow()` populates it automatically.
Query the index column for equality lookups — the plugin throws if a
`WHERE` clause compares an encrypted column directly, since AES-GCM
ciphertext is non-deterministic and can never match.

**Limitations:** automatic read-side decryption only applies to
single-table queries (no joins, no aliased/subquery `FROM`) — decrypt
joined rows manually with `knot.decrypt()`. Only plain literal values
passed to `.values()` / `.set()` are checked; raw `sql` expressions,
subqueries, or column references bypass the seal guard. `INSERT ...
SELECT` isn't intercepted.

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

## TypeORM adapter details

TypeORM's `ValueTransformer.to()`/`.from()` are synchronous and never see
the tenant id — but knot's encryption is async (WebCrypto has no sync API)
and needs a tenant id per call. Rather than force a broken sync transformer,
`encryptedColumn()` is a **fail-closed guard**: it passes through values
that are already knot envelopes and throws on anything else. The actual
async encrypt/decrypt happens in the `EntitySubscriberInterface` returned by
`createKnotSubscriber()` and registered on your `DataSource`, which runs
*before* column transformers, is allowed to be async, and receives the full
entity — so it has the tenant id. Call `runWithTenant()` once per
request/job at your app boundary (middleware, GraphQL context, queue
handler) to make the ambient tenant available to it.

**Why `runWithTenant` matters here, beyond convenience:** the subscriber
cross-checks the ambient tenant id against each row's own tenant id column.
If they don't match, it throws `TenantContextMismatchError` instead of
decrypting — which catches a real bug class the Prisma/Drizzle/Kysely
adapters can't: a query that's missing its tenant-scoping `WHERE` clause and
returns another tenant's row. Outside of `runWithTenant`, the subscriber
falls back to trusting the row's own tenant id column, matching the
Prisma/Drizzle/Kysely adapters' behavior.

**Coverage and escape hatches.** The subscriber covers the entity lifecycle:
`repository.save()` (insert and update) and any `find*()` load. It does
**not** cover `repository.update()` or a raw `QueryBuilder` update/insert —
TypeORM does not run subscribers for those. Use the exported helpers instead:

```ts
import { encryptPartial, decryptRows } from 'knot-tenant-encryption/typeorm';

const cfg = { tenantIdColumn: 'organizationId', fields: ['value'] };

// Pre-encrypt before repository.update() / QueryBuilder writes:
await repo.update({ id }, await encryptPartial(knot, org.id, cfg, { value: 'new-secret' }));

// Decrypt raw QueryBuilder reads (.getRawMany()), which never produce real
// entity instances and so never trigger afterLoad:
const rows = await decryptRows(knot, cfg, await repo.createQueryBuilder().getRawMany());
```

**Blind index for equality lookups**, auto-populated by the subscriber
(and by `encryptPartial()` for the escape-hatch path):

```ts
import { BlindIndex, createKnotSubscriber } from 'knot-tenant-encryption/typeorm';

const emailIndex = new BlindIndex({ key: process.env.MASTER_KEY! });

createKnotSubscriber({
  knot,
  entities: {
    User: {
      tenantIdColumn: 'organizationId',
      fields: ['email'],
      blindIndex: [{ sourceField: 'email', column: 'emailBlindIndex', index: emailIndex }],
    },
  },
});

// Query by blind index instead of decrypting the whole table:
const hash = await emailIndex.compute(org.id, 'email', 'user@example.com');
const user = await repo.findOneBy({ organizationId: org.id, emailBlindIndex: hash });
```

Same fail-closed semantics as the other adapters: a configured field that
isn't a valid envelope, was tampered with, or was encrypted for a different
tenant raises on read rather than returning unverified data. `typeorm` is
an optional peer dependency — install it yourself; knot's core stays at
zero runtime dependencies either way.

## NestJS adapter details

```sh
npm install @nestjs/common @nestjs/core   # if not already installed
```

```ts
// app.module.ts
import { Module } from '@nestjs/common';
import { KnotModule, KnotTenantMiddleware } from 'knot-tenant-encryption/nestjs';

@Module({
  imports: [
    KnotModule.forRoot({
      knot: { key: process.env.MASTER_KEY! },
      blindIndex: { key: process.env.MASTER_KEY! }, // optional, for equality lookups
    }),
  ],
})
export class AppModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(KnotTenantMiddleware).forRoutes('*');
  }
}
```

```ts
// api-keys.service.ts
import { Injectable } from '@nestjs/common';
import { KnotService } from 'knot-tenant-encryption/nestjs';

@Injectable()
export class ApiKeysService {
  constructor(private readonly knot: KnotService) {}

  async store(value: string) {
    // No tenantId argument — KnotService reads it from the current request.
    return this.knot.encrypt(value);
  }
}
```

`KnotTenantMiddleware` resolves the tenant id per request (defaults to the
`x-tenant-id` header; pass `tenantIdResolver` to `forRoot()`/`forRootAsync()`
to read it from a subdomain, JWT claim, or anywhere else) and binds it via
`AsyncLocalStorage` for the rest of the request — not a `REQUEST`-scoped
provider, so the rest of your DI graph stays singleton-scoped. `KnotService`
then resolves `encrypt`/`decrypt`/`decryptBytes`/`rewrap`/`blindIndex`
against that tenant automatically.

If the tenant id is only available after another guard runs (e.g. an auth
guard that populates `req.user`), use `KnotTenantGuard` instead — apply it
after that guard:

```ts
@UseGuards(JwtAuthGuard, KnotTenantGuard)
```

For code that runs outside request context — background jobs, queue
consumers — call `knotService.forTenant(tenantId)` to get the same API bound
to an explicit tenant instead of the ambient request context:

```ts
await this.knot.forTenant(job.tenantId).decrypt(row.value);
```

Async configuration (e.g. pulling the master key from `ConfigService`):

```ts
KnotModule.forRootAsync({
  imports: [ConfigModule],
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    knot: { key: config.getOrThrow('MASTER_KEY') },
  }),
});
```

`@nestjs/common` and `@nestjs/core` are optional peer dependencies — the
core `knot-tenant-encryption` package has zero runtime dependencies
regardless of whether you use this integration.

## Blind index (equality lookup)

Deterministic HMAC per tenant, so you can `WHERE email_index = ?` without
decrypting the whole table:

```ts
import { BlindIndex } from 'knot-tenant-encryption';

const bi = new BlindIndex({ key: process.env.MASTER_KEY! });

const emailIndex = await bi.compute(org.id, 'email', 'user@example.com');
// → stable, tenant-scoped, indexable.
```

## Recipes

Practical, code-complete guides for pairing Knot's multi-tenant encryption with common
multi-tenant stacks:

- [better-auth](./docs/recipes/better-auth.md) — derive the tenant ID from better-auth's
  organizations plugin and encrypt org-scoped data.
- [Supabase](./docs/recipes/supabase.md) — RLS isolates rows, Knot encrypts them: pairing Postgres
  Row Level Security with per-tenant field encryption.
- [ZenStack](./docs/recipes/zenstack.md) — pairing ZenStack's access policies on Prisma with
  per-tenant encryption at the field level.
- [Nile](./docs/recipes/nile.md) — mapping Nile's tenant-aware Postgres and `nile.tenant_id`
  context to per-tenant key derivation.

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
