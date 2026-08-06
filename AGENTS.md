# AGENTS.md

Instructions for a coding agent integrating **knot** — per-tenant encryption
for multi-tenant SaaS (HKDF-derived tenant keys, AES-256-GCM, blind indexes).
Zero runtime dependencies. Pre-1.0: API may change.

For the full API reference, read [llms-full.txt](./llms-full.txt) or
[README.md](./README.md). This file is the fast path: install → key → encrypt
→ done, plus the mistakes that break the security model.

## Install

```sh
npm install knot-tenant-encryption
```

Optional peers, only if you use the matching adapter: `@prisma/client >=5.0.0`,
`drizzle-orm >=0.30.0`, `kysely >=0.27.0`, `mongoose >=7.0.0`,
`typeorm >=0.3.0`, `@nestjs/common`/`@nestjs/core >=9.0.0`,
`@aws-sdk/client-kms ^3` (only for the AWS KMS master-key provider).

## 1. Generate a master key

```sh
npx knot generate-key
```

Prints a fresh, valid 32-byte base64url key to stdout. Put it in the
environment as `MASTER_KEY` (via a secrets manager — `.env` for local dev
only). **Never generate a key by hand** (e.g. a random string you typed) —
`parseMasterKey` rejects low-entropy input, but don't rely on that as your
only check.

```sh
npx knot generate-key >> .env.local   # then move the value into MASTER_KEY=...
```

## 2. Initialize

```ts
import { Knot } from 'knot-tenant-encryption';

const knot = Knot.fromEnv(); // reads process.env.MASTER_KEY, throws if unset
```

## 3. Encrypt / decrypt per tenant

`tenantId` must be the **real** tenant identifier (org id, workspace id) —
every call, every time. This is what makes the per-tenant guarantee real.

```ts
const sealed = await knot.encrypt(organization.id, customer.stripeApiKey);
// sealed === 'k1.<base64url>' — store this string in your DB column

const plain = await knot.decrypt(organization.id, row.value);
```

Binary data: use `knot.decryptBytes()` instead of `decrypt()` to get a
`Uint8Array` back instead of a decoded string.

Optional context binding (recommended once you have more than one encrypted
field per tenant):

```ts
const sealed = await knot.encrypt(org.id, secret, { aad: 'ApiKey.value' });
const plain  = await knot.decrypt(org.id, sealed, { aad: 'ApiKey.value' });
// aad must match exactly on both sides, or decrypt throws.
```

## 4. Blind index — equality lookups without decrypting

Encryption is non-deterministic (random nonces), so you can't
`WHERE encrypted_col = ?`. For exact-match search, compute a separate
deterministic HMAC and store/index it alongside the ciphertext.

```ts
import { BlindIndex } from 'knot-tenant-encryption';

const bi = new BlindIndex({ key: process.env.MASTER_KEY! });

// write
const emailIndex = await bi.compute(org.id, 'email', email);
await db.insert(users).values({ organizationId: org.id, email: await knot.encrypt(org.id, email), emailIndex });

// lookup — hash the query value the same way, then equality-match
const queryIndex = await bi.compute(org.id, 'email', queryEmail);
const row = await db.query.users.findFirst({ where: eq(users.emailIndex, queryIndex) });
```

## 5. Key rotation

Register multiple keys; `currentKeyId` picks which one encrypts new writes.
Any registered key can still decrypt data wrapped under it.

```ts
const knot = new Knot({
  keys: [
    { id: 'v1', key: process.env.KNOT_V1! },
    { id: 'v2', key: process.env.KNOT_V2! },
  ],
  currentKeyId: 'v2',
});

// Background job — re-wrap old rows onto the new key.
// Cheap: re-wraps only the 32-byte DEK, never touches the data ciphertext.
const rewrapped = await knot.rewrap(row.tenantId, row.ciphertext);
```

Don't remove an old key id from `keys` until every row referencing it has
been rewrapped — a leftover reference then throws `UnknownKeyIdError`.

## 6. Prisma adapter (`knot-tenant-encryption/prisma`)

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

await prisma.apiKey.create({ data: { organizationId: org.id, value: 'sk_live_abc' } });
const row = await prisma.apiKey.findFirst();
row.value; // 'sk_live_abc' — decrypted transparently
```

Fail-closed by default: any configured field that isn't a valid, authentic
envelope on read throws. Covers `create`, `createMany`,
`createManyAndReturn`, `update`, `updateMany`, `updateManyAndReturn`,
`upsert`, `findUnique(OrThrow)`, `findFirst(OrThrow)`, `findMany`, `delete`,
`deleteMany`. `updateMany`/`updateManyAndReturn` require the `where` clause
to pin `tenantIdColumn`.

**Limitation:** nested relation writes (e.g. `organization.create({ data: {
apiKeys: { create: [...] } } })`) are NOT intercepted. Create child rows via
their own top-level `prisma.apiKey.create()` call instead.

## 7. Drizzle adapter (`knot-tenant-encryption/drizzle`)

No middleware hook exists for Drizzle, so this is explicit functions at the
query boundary:

```ts
import { seal, revealRows, sealRow } from 'knot-tenant-encryption/drizzle';

await db.insert(apiKeys).values({
  organizationId: org.id,
  value: await seal(knot, org.id, 'sk_live_abc'),
});

const rows = await revealRows(knot, await db.select().from(apiKeys), {
  tenantIdColumn: 'organizationId',
  fields: ['value'],
});
```

Also available: `reveal(knot, tenantId, envelope, opts?)` for a single
value, `sealRow(knot, row, cfg)` for a single row object. Same fail-closed
semantics as Prisma.

## 8. Kysely adapter (`knot-tenant-encryption/kysely`)

A `KyselyPlugin` decrypts on read. Writes must be sealed explicitly, because
Kysely's query builder is synchronous and can't await inside `.values()`.

```ts
import { knotKysely, sealRow } from 'knot-tenant-encryption/kysely';

const cfg = { tenantIdColumn: 'organizationId', fields: ['value'] };
const db = new Kysely<DB>({
  dialect,
  plugins: [knotKysely({ knot, tables: { apiKeys: cfg } })],
});

await db.insertInto('apiKeys')
  .values(await sealRow(knot, { organizationId: org.id, value: 'sk_live_abc' }, cfg) as any)
  .execute();

const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirst();
row.value; // 'sk_live_abc' — decrypted by the plugin
```

## 9. Mongoose adapter (`knot-tenant-encryption/mongoose`)

Schema plugin: encrypts on save, decrypts on read, maintains sibling
blind-index paths.

```ts
import { knotMongoose } from 'knot-tenant-encryption/mongoose';

apiKeySchema.plugin(knotMongoose, {
  knot,
  tenantIdColumn: 'organizationId',
  fields: ['apiKey'],
  blindIndex: { key: process.env.BLIND_INDEX_KEY!, fields: { apiKey: 'apiKeyIndex' } },
});

// Equality lookup without decrypting the collection:
await (ApiKey as any).findOneByKnotIndex('apiKey', org.id, 'sk_live_abc');
```

Declare the sibling index path (`apiKeyIndex: String`) in the schema.

## 10. TypeORM adapter (`knot-tenant-encryption/typeorm`)

`encryptedColumn()` marks the column; `createKnotSubscriber()` does the
actual crypto; `runWithTenant()` binds the ambient tenant.

```ts
import { encryptedColumn, createKnotSubscriber, runWithTenant } from 'knot-tenant-encryption/typeorm';

@Column({ transformer: encryptedColumn({ label: 'ApiKey.value' }) }) value!: string;

// subscribers: [createKnotSubscriber({ knot, entities: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } } })]

await runWithTenant(org.id, async () => {
  await repo.save({ organizationId: org.id, value: 'sk_live_abc' });
});
```

`runWithTenant` isn't just convenience: the subscriber cross-checks the
ambient tenant against each row's own tenant id, so a query that forgets its
tenant filter fails loudly instead of decrypting under the wrong key.

## 11. NestJS module (`knot-tenant-encryption/nestjs`)

```ts
import { KnotModule, KnotTenantMiddleware, KnotService } from 'knot-tenant-encryption/nestjs';

@Module({ imports: [KnotModule.forRoot({ knot: { key: process.env.MASTER_KEY! } })] })
export class AppModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(KnotTenantMiddleware).forRoutes('*');
  }
}

// KnotService reads the tenant from the request — no tenantId argument.
await this.knot.encrypt(customer.stripeApiKey);
```

`KnotModule.forRootAsync()` exists for config injection. **NestJS + TypeORM:**
both share one underlying tenant context, so a tenant bound by
`KnotTenantMiddleware`/`KnotTenantGuard` is already visible to the TypeORM
subscriber — don't bind it twice.

## 12. Master key providers (`knot-tenant-encryption/kms`) — optional

The default is an env var. If you already run a KMS, it can hold the *one*
master key instead; per-tenant derivation still happens locally, so this
changes where the master key lives, not the security model.

```ts
import { AwsKmsMasterKeyProvider } from 'knot-tenant-encryption/kms';

const knot = await Knot.fromProvider(new AwsKmsMasterKeyProvider({ /* ... */ }));
```

Note it's the static `await Knot.fromProvider(...)`, not a constructor
option. The provider is resolved once at startup, so no KMS call sits in
your per-request encrypt/decrypt path.

Also `VaultMasterKeyProvider` and `InfisicalMasterKeyProvider`. Each SDK is
an optional peer dep, loaded lazily — the core stays dependency-free.

## Common mistakes

- **Reusing one key/tenantId across all tenants.** Defeats the entire
  point. Always pass the real tenant id — never a constant, never a
  fallback default.
- **Storing the master key in the database.** knot never manages key
  storage. Environment variable + secrets manager only. A master key sitting
  next to the ciphertext it protects breaks the threat model completely.
- **Swallowing fail-closed errors.** `StrictModeViolationError`,
  `DecryptionFailedError`, `UnknownKeyIdError` mean real problems — tampered
  data, wrong tenant, un-migrated row, dropped key. Don't blanket-catch and
  ignore them; handle each explicitly or let them propagate.
- **Leaving `allowPlaintextReads` (Prisma) / `allowPlaintext` (Drizzle) on
  in production.** These exist only for the read window during a
  plaintext-to-knot backfill. Turn them off once the backfill finishes.
- **Re-encrypting an already-sealed value.** Adapters always encrypt
  non-null string fields on write — passing an existing `k1.` envelope back
  through `encrypt()`/`seal()`/an adapter write path double-wraps it and it
  will never decrypt correctly again. For backfills, write with a **raw**
  (non-extended) client and call `knot.encrypt()` exactly once per plaintext
  value.
- **Changing (or adding) `aad` without a migration plan.** `aad` is bound
  into the ciphertext itself; a changed value makes existing data
  permanently undecryptable. Pick your `aad`/`aadFor` scheme before you have
  production data.
- **Assuming ciphertext for the same tenant can't be swapped between
  fields.** Without `aad`, any two envelopes for the same tenant *are*
  interchangeable — an attacker with DB write access could copy one
  column's ciphertext into another and it decrypts without error. Pass
  `{ aad: fieldName }` (or `aadFor` on the adapters) whenever field/row
  binding matters.
