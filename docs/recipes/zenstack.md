# Multi-tenant encryption with ZenStack access policies

> Scoped to **ZenStack v2.x** (the Prisma-based line — `zmodel` schemas, `@zenstackhq/runtime`'s
> `enhance()`, `.zmodel` → Prisma schema transpilation). ZenStack v3 drops Prisma for Kysely and
> has different `enhance`/extension semantics; this recipe doesn't apply there.

ZenStack layers row-level **access policies** on top of Prisma — who can read or write which rows.
Knot layers per-tenant **field encryption** underneath it — what those bytes actually are. They
compose: ZenStack decides whether a query is allowed to touch a row at all; Knot decides whether
the sensitive columns in that row are recoverable without the master key and that row's tenant ID.

## The problem

ZenStack's `@@allow`/`@@deny` policies are enforced by rewriting your Prisma queries — they're a
strong, declarative row-visibility layer, evaluated on every `enhance()`-wrapped client call. But
like any row-level access control, they say nothing about the data once it's inside the row: a
policy bug, a raw `$queryRaw` escape hatch, a backup, or a debugging session against the raw
(non-enhanced) `PrismaClient` all bypass policy checks and expose plaintext columns. Multi-tenant
SaaS needs both: policies gating *access*, and encryption gating *legibility* if access control is
ever bypassed or misconfigured.

## The wiring

### 1. Tenant-scoped access policy in `schema.zmodel`

```zmodel
model ApiKey {
  id             String @id @default(cuid())
  organizationId String
  provider       String
  value          String // encrypted envelope — see knotPrisma below

  organization   Organization @relation(fields: [organizationId], references: [id])

  // deny anything outside the caller's current org
  @@deny('all', auth().currentOrgId != organizationId)
  // members of the org can read/write within it
  @@allow('all', auth() != null)
}
```

`auth()` resolves to whatever context object you pass into `enhance()` — typically populated from
your session/JWT, independent of Knot.

### 2. Compose ZenStack's `enhance()` with Knot's Prisma extension

```ts
// db.ts
import { PrismaClient } from '@prisma/client';
import { enhance } from '@zenstackhq/runtime';
import { Knot } from 'knot-tenant-encryption';
import { knotPrisma } from 'knot-tenant-encryption/prisma';

const basePrisma = new PrismaClient();
export const knot = Knot.fromEnv();

// Base client gets the encryption extension first...
const encryptedPrisma = basePrisma.$extends(
  knotPrisma({
    knot,
    models: {
      ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] },
    },
  })
);

// ...then enhance() wraps it per-request with the caller's auth context.
export function getDb(user: { userId: string; currentOrgId: string }) {
  return enhance(encryptedPrisma, { user });
}
```

As of ZenStack v2.9.0, `enhance()` and `$extends()` compose in either order — but building the
encrypted base client once and calling `enhance()` fresh per request (below) is the natural shape,
since policy context is per-request while the encryption extension config is static.

### 3. Use it in a request handler

```ts
// app/api/keys/route.ts
import { getDb } from '@/db';
import { getSessionUser } from '@/lib/auth'; // your own session lookup

export async function POST(req: Request) {
  const user = await getSessionUser(req); // { userId, currentOrgId }
  const db = getDb(user);

  const { provider, apiKey } = await req.json();

  // ZenStack's @@deny blocks this if organizationId !== user.currentOrgId.
  // knotPrisma encrypts `value` under a key derived from organizationId
  // once the policy check passes.
  const row = await db.apiKey.create({
    data: { organizationId: user.currentOrgId, provider, value: apiKey },
  });

  return Response.json({ id: row.id });
}
```

`db` here is a fully drop-in `PrismaClient` — `enhance()`'s proxy preserves the standard
`.create`/`.findMany`/etc. surface, so nothing about your query code changes; the policy and
encryption hooks run underneath it.

## ZenStack's own `@encrypted` field attribute — and why per-tenant HKDF is different

ZenStack ships built-in field encryption (`@encrypted` in the zmodel, configured via `enhance()`'s
third argument), which is a reasonable option if you only need "encrypted at rest under some key."
Knot's value-add is specifically **per-tenant key derivation**: every tenant's data is encrypted
under a key HKDF-derived from your master key *and that tenant's ID*, so a single leaked DEK or a
compromised row doesn't cascade into every other tenant's data — an attacker still has to derive
each tenant's key individually. If your `@@deny`/`@@allow` policies are already keyed on
`organizationId`/tenant, reusing that same ID as Knot's `tenantId` keeps both layers aligned to the
same boundary. Don't combine both — pick one field-encryption layer per column, since ZenStack's
`@encrypted` and `knotPrisma`'s field interception would otherwise double-encrypt.

## Caveats

- **Raw client bypasses everything.** Both ZenStack's policies and Knot's encryption only apply to
  clients built through `enhance(encryptedPrisma, ...)`. Any code holding a reference to the raw
  `basePrisma` (migrations, seed scripts, admin tooling) sees unencrypted policy-free access —
  scope those code paths deliberately, the same way you'd scope a raw Prisma client under Knot
  alone.
- **`$queryRaw`/`$executeRaw` bypass both layers.** Neither ZenStack policies nor Prisma Client
  Extensions intercept raw SQL. Avoid raw queries against encrypted columns, or handle
  encryption/decryption manually around them.
- **Nested writes bypass `knotPrisma`.** Same limitation as the plain Prisma adapter: a nested
  create (`db.organization.create({ data: { apiKeys: { create: [...] } } })`) doesn't run the
  `ApiKey` extension hook. Issue a separate `db.apiKey.create()` call.
- **Policy checks run against the values you pass in, not post-encryption ciphertext.** Don't write
  a policy that inspects the plaintext content of an encrypted field (e.g. `@@allow('read',
  value.startsWith(...))`) — by the time a policy on a *different* operation could see it, it may
  already be ciphertext from a prior read/write path. Keep policies scoped to tenant/ownership
  fields, not the encrypted payload itself.
- **Test your specific ZenStack version.** Extension composition semantics changed across ZenStack
  releases (interchangeable order landed in v2.9.0); verify against the version you're pinned to
  before relying on the ordering shown here.

## See also

- [README](../../README.md) — Knot's core API, threat model, key rotation.
- [better-auth.md](./better-auth.md) — deriving the tenant/org ID that both ZenStack's `auth()` and
  Knot's `tenantId` end up scoped to.
