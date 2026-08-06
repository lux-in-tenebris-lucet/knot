# Migrating to knot

This is the mechanical guide. For *why*, see [COMPARISON.md](./COMPARISON.md)
and the announcement post (link TBD, see repo).

## From `cryptr`

You have code like this:

```ts
import Cryptr from 'cryptr';
const cryptr = new Cryptr(process.env.ENCRYPTION_KEY!);

const sealed = cryptr.encrypt(stripeKey);
const plain  = cryptr.decrypt(sealed);
```

The problem: a single key encrypts every tenant's secrets. A DB leak unlocks
all tenants at once.

### Step 1 — generate a master key for knot

```sh
npx knot generate-key   # stash in MASTER_KEY=<...>
```

You can keep your existing cryptr key around for the decrypt-only phase.

### Step 2 — introduce knot alongside cryptr in your app reads

```ts
import Cryptr from 'cryptr';
import { Knot } from 'knot';

const cryptr = new Cryptr(process.env.ENCRYPTION_KEY!);
const knot   = Knot.fromEnv();

export async function seal(tenantId: string, plain: string): Promise<string> {
  return knot.encrypt(tenantId, plain);
}

export async function reveal(tenantId: string, sealed: string): Promise<string> {
  // Prefer knot format; fall back to cryptr for legacy rows.
  if (sealed.startsWith('k1.')) return knot.decrypt(tenantId, sealed);
  return cryptr.decrypt(sealed);
}
```

All **new writes** go through knot. Reads handle both formats.

> **Adapter migration flag.** If you're using the Prisma, Drizzle, or Kysely
> adapters during the transition, pass `allowPlaintextReads: true` (Prisma,
> Kysely) or `{ allowPlaintext: true }` on `reveal()` / `revealRows()`
> (Drizzle). By default the adapters are fail-closed and will refuse to
> return a non-envelope value. Flip the flag off once the backfill is
> complete.

### Step 3 — backfill (background job)

Run the backfill with a **raw** Prisma client (not the extended one). This
avoids double-encryption — the adapter would otherwise re-encrypt the
already-sealed value you pass in.

```ts
import { PrismaClient } from '@prisma/client';
import Cryptr from 'cryptr';
import { Knot } from 'knot';

const raw    = new PrismaClient();            // NOT extended with knotPrisma
const cryptr = new Cryptr(process.env.ENCRYPTION_KEY!);
const knot   = Knot.fromEnv();

async function backfill() {
  while (true) {
    const batch = await raw.apiKey.findMany({
      where: { value: { not: { startsWith: 'k1.' } } },
      take: 500,
    });
    if (batch.length === 0) break;
    for (const row of batch) {
      const plain  = cryptr.decrypt(row.value);
      const sealed = await knot.encrypt(row.organizationId, plain);
      await raw.apiKey.update({
        where: { id: row.id },
        data:  { value: sealed },
      });
    }
  }
}
```

Why a raw client: your extended client (with `knotPrisma`) always encrypts
on write. If you pass it an already-sealed envelope, it will encrypt it
again, producing nested ciphertext that won't round-trip. Raw client writes
the string verbatim.

### Step 4 — retire cryptr

Remove the fallback branch, delete `ENCRYPTION_KEY`, and turn off any
`allowPlaintextReads` / `allowPlaintext` flags. Done.

---

## From `@47ng/cloak` or `@47ng/prisma-field-encryption`

Same shape. Detect envelope format prefix on read; prefer knot on write;
backfill in the background with a raw Prisma client.

```ts
// cloak format: "v1.aesgcm256.<fingerprint>.<data>"
// knot format:  "k1.<base64url>"

if (sealed.startsWith('k1.')) return knot.decrypt(tenantId, sealed);
if (sealed.startsWith('v1.aesgcm256.')) return cloak.decrypt(sealed);
throw new Error('unknown ciphertext format');
```

### Extra wrinkle for prisma-field-encryption users

Switch your Prisma client from the cloak extension to the knot extension:

```ts
// before
import { fieldEncryptionExtension } from 'prisma-field-encryption';
const prisma = new PrismaClient().$extends(fieldEncryptionExtension());

// after
import { Knot } from 'knot';
import { knotPrisma } from 'knot/prisma';
const knot = Knot.fromEnv();
const prisma = new PrismaClient().$extends(knotPrisma({
  knot,
  models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
  allowPlaintextReads: true, // during migration only — remove after backfill
}));
```

Remove the `/// @encrypted` schema annotations — knot doesn't read schema
comments; models are configured at the extension level.

---

## From rolling your own AES-GCM with `crypto.createCipheriv`

You probably have something like:

```ts
const iv  = crypto.randomBytes(12);
const key = crypto.createHash('sha256').update(process.env.SECRET!).digest();
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
const tag = cipher.getAuthTag();
return Buffer.concat([iv, tag, ct]).toString('base64');
```

Pitfalls in that code:
- Key is derived from a secret by `SHA-256` rather than HKDF with salt+info
- Format is undocumented; no version byte
- Single key encrypts every tenant
- No AAD binding tenant id
- Rotation means re-encrypting every row

Switching to knot:

```ts
const knot = Knot.fromEnv();
const sealed = await knot.encrypt(tenantId, plain);   // same shape
const plain  = await knot.decrypt(tenantId, sealed);
```

Read-side migration: detect your homemade format, decrypt, re-encrypt with
knot. Same staged rollout as the cryptr migration above. Use a raw Prisma
client for the backfill if you're using the adapter.

---

## From AWS Encryption SDK / KMS envelope encryption

If you're on AWS, staying with KMS is often correct. Move to knot only if:
- KMS request costs are material at your scale, or
- You want edge-runtime compatibility, or
- You want the same library to run in non-AWS environments.

Because both formats are envelope-based, migration is straightforward: decrypt
via AWS Encryption SDK, re-encrypt via knot. The tenant id becomes the HKDF
context. Run it as a background job with the same staged rollout pattern.
