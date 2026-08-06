# How to encrypt customer data per-tenant in Prisma and Drizzle

If you're building a multi-tenant SaaS app and you need to encrypt something —
API keys, OAuth tokens, PII, webhook secrets — the first thing almost everyone
reaches for is a single `ENCRYPTION_KEY` environment variable and a call to
Node's `crypto` module. It works. It also means that the day your database
leaks, every tenant's secrets leak with it, in one shot.

This post covers the pattern for fixing that: deriving a distinct encryption
key per tenant from a single master key, so a database leak doesn't hand an
attacker the keys to every customer at once. We'll build it up from first
principles, then wire it into Prisma and Drizzle using
[Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption), a small TypeScript
library that implements this pattern with zero dependencies and no KMS.

## Why single-key encryption fails multi-tenant apps

Say you're storing customers' Stripe API keys, Slack tokens, or webhook
secrets in a shared Postgres database — one `api_keys` table, rows scoped by
`organization_id`. The obvious approach:

```ts
import crypto from 'node:crypto';

const KEY = crypto.createHash('sha256').update(process.env.SECRET!).digest();

function encrypt(plaintext: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
}
```

This is roughly what every `cryptr`-style npm package does under the hood —
[`cryptr` itself](https://www.npmjs.com/package/cryptr) has 266K weekly
downloads and its own README says *"if you require anything more than basic
encryption, you probably want to use something more advanced."* One `secret`,
one key, every row in every tenant's data encrypted with it.

The problem isn't the algorithm — AES-256-GCM is fine. The problem is the
**blast radius**. If an attacker gets your database (a leaked backup, a
misconfigured replica, a SQL injection dump) and *separately* gets your
`SECRET` env var (a leaked `.env`, a compromised CI runner, an
overly-permissive secrets manager policy), they don't just decrypt one row —
they decrypt every tenant's data in the table, in one pass. There's no
additional cost to the attacker for going from "we got in" to "we got
everything."

In a single-tenant app that's just "the app got popped." In a multi-tenant
SaaS app, that's every customer you have, notified simultaneously, on the
same incident report.

## The fix: derive a key per tenant, not one key for everyone

The fix doesn't require a KMS, a Vault cluster, or storing N keys for N
tenants. You derive each tenant's key **on the fly** from one master key,
using [HKDF](https://datatracker.ietf.org/doc/html/rfc5869) (HMAC-based Key
Derivation Function, RFC 5869) with the tenant's ID as derivation context:

```
tenantKey = HKDF-SHA256(masterKey, salt, info = "tenant:" + tenantId)
```

This one property changes the whole threat model. If *only* the database
leaks, the attacker has ciphertext and nothing to decrypt it with — same as
before. If *only* the master key leaks, the attacker has a key that's useless
without the DB. But now, even if **both** leak, the attacker doesn't get every
tenant for free: they have to run HKDF and unwrap a DEK for *each tenant
individually*. That's linear work instead of instant blast radius — it turns
"one leak, every customer" into "one leak, then per-customer targeting,"
which is a meaningfully different incident to explain to customers and
regulators, even though it isn't a hard cryptographic wall.

You don't provision anything per tenant. No per-tenant secret to generate at
signup, no key-vault entry to create, no per-tenant billing line from a KMS
provider. It's one master key in your environment and a deterministic
derivation function — the compartmentalization is a property of the math, not
of infrastructure you have to run.

### Envelope encryption, so rotation doesn't mean re-encrypting every row

The other piece worth knowing: don't derive a key and use it to encrypt data
directly. Use **envelope encryption** — generate a random per-record Data
Encryption Key (DEK), encrypt the data with the DEK, then encrypt (*wrap*)
the DEK with the tenant's derived key:

```
DEK = random(32 bytes)
ciphertext = AES-256-GCM(DEK, plaintext)
wrappedDEK = AES-256-GCM(tenantKey, DEK)
```

The payoff: when you rotate the master key, you only need to re-wrap the
(tiny) DEKs, not re-encrypt every row of actual data. Rotation cost scales
with record count, not record size.

## Blind indexes: querying encrypted data without decrypting the table

Encryption alone breaks equality lookups. If you encrypt `email` with a
random nonce per row (as you should — deterministic ciphertext leaks
duplicates), then `WHERE email = 'user@example.com'` can never match, because
the same plaintext produces different ciphertext every time.

The standard fix — and it shows up independently in nearly [every Stack
Overflow thread](https://stackoverflow.com/questions/79891041/search-where-conditions-on-aes-gcm-encrypted-columns-using-prisma-middleware)
about searching encrypted Prisma columns — is a **blind index**: a
deterministic HMAC of the plaintext, stored alongside the ciphertext in its
own indexed column.

```
emailIndex = HMAC-SHA256(tenantIndexKey, email)
```

Two things matter here that generic "just hash it" answers usually miss:

1. **Use HMAC, not a bare hash.** A bare `SHA256(email)` is vulnerable to
   offline dictionary attacks — an attacker with the hash can just hash
   common emails and compare. HMAC with a secret key closes that off.
2. **Derive the HMAC key per tenant too, from a different HKDF salt than the
   encryption key.** If you reuse a single global HMAC secret across all
   tenants (the most common suggestion you'll find), you've just rebuilt the
   single-key problem for your index — tenant A's blind index and tenant B's
   blind index are computed with the same secret, so an attacker who
   recovers that one secret can pattern-match values across every tenant. A
   *tenant-scoped* blind index key keeps that compartmentalized too.

This gets you `WHERE email_index = ?` — equality lookups without decrypting
the table — while keeping the isolation property. Blind indexes are
equality-only, though: they don't support `LIKE`, ranges, or `contains`.
That's an inherent tradeoff of the approach, not a bug in any particular
implementation — if you need range or partial-match search on encrypted data,
you're looking at a different tool (order-preserving/searchable encryption
schemes), not a blind index.

## Implementing it: Knot

[Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption) implements exactly the
pattern above — HKDF-SHA-256 tenant key derivation, AES-256-GCM envelope
encryption, HMAC blind indexes, all built on the platform's native Web Crypto
API. Zero runtime dependencies, so it runs in Node, Bun, Deno, Cloudflare
Workers, and Vercel Edge without a shim.

```sh
npm install knot-tenant-encryption
```

### Core API

```ts
import { Knot } from 'knot-tenant-encryption';

// Generate a master key once: `npx knot generate-key`
// Store it as MASTER_KEY in your environment.
const knot = Knot.fromEnv();

const sealed = await knot.encrypt(organization.id, customer.stripeApiKey);
await db.insert(apiKeys).values({ orgId: organization.id, value: sealed });

const row = await db.query.apiKeys.findFirst();
const plain = await knot.decrypt(row.orgId, row.value);
```

Every envelope is versioned (`k1.<base64url>`) and, by default, **fails
closed**: if you pass it something that isn't a valid Knot envelope — a raw
plaintext string, a tampered ciphertext, a value encrypted for a different
tenant — it throws instead of silently returning garbage or, worse, silently
returning the plaintext. That default matters more than it sounds: a
[documented issue in `prisma-field-encryption`](https://github.com/47ng/prisma-field-encryption/issues/152)
shows what happens when strict mode fails open instead — silent plaintext
passthrough defeats the entire point of encrypting the column.

### Prisma: encrypt and decrypt at the ORM boundary

Wiring encryption into every service-layer call site is how you end up with
one call site that forgets to encrypt. Knot's Prisma adapter is a client
extension — you configure it once, and every `create`/`update`/`find*` call
encrypts or decrypts automatically:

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
console.log(row.value); // 'sk_live_abc' — decrypted transparently
```

(There's also a `prisma-extension-knot` package on npm — a thin,
more-discoverable wrapper around this same adapter, for anyone searching npm
directly for "prisma extension encryption" rather than starting from the
core library.)

This directly answers the shape of question that keeps coming up on Stack
Overflow — ["How to write a hook to decrypt data on query with Prisma
ORM"](https://stackoverflow.com/questions/73116381/how-to-write-a-hook-to-decrypt-data-on-query-with-prisma-orm)
is a good example: someone hand-rolling encrypt/decrypt around Prisma calls
with `crypto-js` and hitting exactly the two walls above — no hook to
decrypt on read, and no way to query the encrypted field. The extension
model plus a blind-index column solves both.

One limitation worth knowing up front: the extension doesn't intercept
**nested relation writes**. `prisma.organization.create({ data: { apiKeys: {
create: [...] } } })` won't encrypt the nested `ApiKey.value` — create child
records with their own `prisma.apiKey.create()` calls so the extension runs
on the model it's configured for.

### Drizzle: explicit encrypt/decrypt at the query boundary

Drizzle doesn't have a middleware/extension hook the way Prisma does, so the
adapter is a set of composable functions you call explicitly at read/write
time:

```ts
import { seal, revealRows } from 'knot-tenant-encryption/drizzle';

// write
await db.insert(apiKeys).values({
  organizationId: org.id,
  value: await seal(knot, org.id, 'sk_live_abc'),
});

// read
const rows = await revealRows(knot, await db.select().from(apiKeys), {
  tenantIdColumn: 'organizationId',
  fields: ['value'],
});
```

Same fail-closed semantics as the Prisma adapter: a non-envelope value on
read throws, unless you explicitly opt into `{ allowPlaintext: true }` for a
migration window.

### Blind index for equality search

```ts
import { BlindIndex } from 'knot-tenant-encryption';

const bi = new BlindIndex({ key: process.env.MASTER_KEY! });

const emailIndex = await bi.compute(org.id, 'email', 'user@example.com');
// → stable per (tenant, field, value); safe to store and index.

await db.insert(users).values({
  organizationId: org.id,
  email: await knot.encrypt(org.id, 'user@example.com'),
  emailIndex,
});

// later: WHERE emailIndex = ? — no decryption needed to find the row
const user = await db.query.users.findFirst({
  where: eq(users.emailIndex, await bi.compute(org.id, 'email', input.email)),
});
```

### Key rotation without re-encrypting every row

Because encryption is enveloped, rotating the master key is a background job
that re-wraps DEKs, not a migration that re-encrypts payloads:

```ts
const knot = new Knot({
  keys: [
    { id: 'v1', key: process.env.KNOT_V1! }, // legacy
    { id: 'v2', key: process.env.KNOT_V2! }, // new
  ],
  currentKeyId: 'v2',
});

const rewrapped = await knot.rewrap(row.tenantId, row.ciphertext);
```

Both keys can decrypt existing data during the transition; new writes use
`currentKeyId`.

## What this doesn't protect against

Worth being direct about this, because "encryption" as a word implies more
guarantees than any envelope scheme actually provides. Per-tenant derivation
protects against a **database-only** leak or a **master-key-only** leak, and
it limits — but does not cryptographically prevent — the blast radius of a
combined leak. It does **not** protect against a compromised application
server: the master key lives in your app's environment, so code execution in
that process gets the key directly, same as any envelope-encryption scheme
without a remote KMS. If your threat model specifically includes "attacker
gets a shell in prod," you want a hosted KMS or HSM that never lets the key
material enter your process — that's a real, different tradeoff, and it's
the right answer for some teams. This pattern trades that protection away in
exchange for having no key-management infrastructure to run at all. Know
which tradeoff you're making.

## Further reading

- [Knot on GitHub](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption) — source,
  full API reference, and the threat model in detail.
- [THREAT_MODEL.md](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption/blob/main/THREAT_MODEL.md) —
  the complete threat model, including what's explicitly out of scope
  (ciphertext replay without AAD binding, rollback attacks, side channels).
- [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869) — the HKDF spec,
  if you want to understand the derivation function itself rather than take
  it on faith.
