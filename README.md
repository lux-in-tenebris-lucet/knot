# knot

> Per-tenant encryption for multi-tenant SaaS. No KMS. No infra.

knot is a TypeScript library for encrypting customer data in multi-tenant SaaS.
One master key in your environment; per-tenant keys derived via HKDF-SHA-256;
AES-256-GCM under a versioned envelope format. A DB leak alone yields ciphertext —
an attacker still needs the master key *and* must derive each tenant's key individually.

Runs in Node, Bun, Deno, Cloudflare Workers, Vercel Edge. Ships with Prisma,
Drizzle, and Kysely adapters.

```ts
import { Knot } from 'knot';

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
npm install knot
```

## Quickstart

```ts
import { Knot } from 'knot';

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

## Threat model

Knot protects against **one-factor leaks**: if only your database leaks, the
attacker sees per-tenant ciphertext and cannot derive plaintext without the
master key. If only the master key leaks, the attacker has nothing without
the DB.

If *both* leak, the attacker must still derive each tenant's wrap key
individually (HKDF-SHA-256) and unwrap each DEK. This is linear overhead that
slows bulk exfiltration and forces per-tenant targeting — not a cryptographic
barrier.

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

## Prisma

```ts
import { PrismaClient } from '@prisma/client';
import { Knot } from 'knot';
import { knotPrisma } from 'knot/prisma';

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

**Fail-closed by default.** The adapter always encrypts on write (a plaintext
value starting with `k1.` does not bypass encryption) and raises on read when
a configured field isn't a valid envelope, was tampered with, or was
encrypted for a different tenant. Pass `allowPlaintextReads: true` only
during a migration window where some rows are still plaintext — never in
normal production.

## Drizzle

```ts
import { seal, revealRows } from 'knot/drizzle';

await db.insert(apiKeys).values({
  organizationId: org.id,
  value: await seal(knot, org.id, 'sk_live_abc'),
});

const rows = await revealRows(knot, await db.select().from(apiKeys), {
  tenantIdColumn: 'organizationId',
  fields: ['value'],
});
```

Same fail-closed semantics as the Prisma adapter. Pass
`{ allowPlaintext: true }` to `reveal()` / `revealRows()` only during a
migration window.

## Kysely

```ts
import { Kysely, SqliteDialect } from 'kysely';
import { Knot } from 'knot';
import { knotKysely, sealRow } from 'knot/kysely';

const knot = Knot.fromEnv();
const cfg = { tenantIdColumn: 'organizationId', fields: ['value'] };

const db = new Kysely<DB>({
  dialect: new SqliteDialect({ database: sqliteDb }),
  plugins: [knotKysely({ knot, tables: { apiKeys: cfg } })],
});

// Write: seal the row first, then insert normally.
await db.insertInto('apiKeys')
  .values(await sealRow(knot, { organizationId: org.id, value: 'sk_live_abc' }, cfg) as any)
  .execute();

// Read: decrypted automatically.
const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirst();
console.log(row.value); // 'sk_live_abc'
```

**Reads are fully transparent; writes need one explicit `await` first.**
Kysely's plugin hook for building queries (`transformQuery`) is
synchronous, but encryption (Web Crypto) isn't — so the plugin can't
encrypt a value the moment you call `.values()`. Instead, `sealField()` /
`sealRow()` encrypt beforehand and wrap the result in a `SealedValue`
marker; the plugin unwraps it back to ciphertext when it builds the query,
and **throws if a configured column receives a plain string instead** — a
forgotten `await seal...()` fails loudly at query time rather than writing
plaintext. `transformResult` (which *is* async) then decrypts every
configured column on the way back, for `select`, `insert`/`update`/`delete`
with `.returning()`, and upserts — no extra step needed on read.

```ts
import { BlindIndex } from 'knot';

const bi = new BlindIndex({ key: process.env.MASTER_KEY! });
const cfg = {
  tenantIdColumn: 'organizationId',
  fields: ['email'],
  blindIndexes: { email: 'emailIndex' }, // field -> index column
};

// sealRow populates both `email` (ciphertext) and `emailIndex` (hash).
await db.insertInto('users')
  .values(await sealRow(knot, { organizationId: org.id, email: 'user@example.com' }, cfg, bi) as any)
  .execute();

// Equality lookups go through the index column, not the encrypted one —
// AES-GCM ciphertext is non-deterministic, so `WHERE email = ...` can
// never match. The plugin detects that mistake and throws.
const idx = await bi.compute(org.id, 'email', 'user@example.com');
const user = await db.selectFrom('users').where('emailIndex', '=', idx).executeTakeFirst();
```

**Limitations:** automatic read-side decryption only applies to
single-table queries (no joins, no aliased/subquery `FROM`) against a
configured table — decrypt joined rows manually with `knot.decrypt()`.
Only plain literal values passed to `.values()` / `.set()` are checked;
raw `sql` expressions, subqueries, or column references in a configured
column bypass the seal guard. `INSERT ... SELECT` isn't intercepted.

## Blind index (equality lookup)

Deterministic HMAC per tenant, so you can `WHERE email_index = ?` without
decrypting the whole table:

```ts
import { BlindIndex } from 'knot';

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
