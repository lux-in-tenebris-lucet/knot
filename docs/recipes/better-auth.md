# Multi-tenant encryption with better-auth organizations

better-auth's [organization plugin](https://better-auth.com/docs/plugins/organization) gives you
multi-tenant auth — orgs, members, invitations, an "active organization" on the session — but it
has no opinion on how you protect the data those organizations own. Knot fills that gap: derive
the tenant ID for encryption directly from better-auth's active organization, and every row you
write is encrypted with a key that's unique to that org.

## The problem

A typical better-auth + Prisma/Drizzle app scopes queries by `organizationId`, but scoping a query
isn't the same as protecting the bytes. If your database leaks — a misconfigured backup, a
compromised read replica, an over-permissioned analytics role — every organization's secrets come
out as plaintext, all encrypted (if at all) under the same key. Multi-tenant encryption should mean
each tenant's data is only recoverable with both your master key *and* that tenant's ID, so a bulk
DB leak doesn't unlock every organization at once.

## The wiring

### 1. Enable the organization plugin

```ts
// auth.ts
import { betterAuth } from 'better-auth';
import { organization } from 'better-auth/plugins';

export const auth = betterAuth({
  plugins: [organization()],
});
```

This adds `organization`, `member`, and `invitation` tables, plus an `activeOrganizationId` column
on `session`. Run `npx @better-auth/cli migrate` to apply it.

### 2. Derive the tenant ID from the active organization

`organization.id` is the stable, immutable primary key — use it as Knot's `tenantId`, not `slug`
(which users can rename).

```ts
// lib/tenant.ts
import { headers } from 'next/headers';
import { auth } from './auth';

export async function requireTenantId(): Promise<string> {
  const session = await auth.api.getSession({ headers: await headers() });
  const tenantId = session?.session.activeOrganizationId;
  if (!tenantId) {
    throw new Error('No active organization on session');
  }
  return tenantId;
}
```

This is the one hook point that matters: every write and read that touches encrypted data should
go through `requireTenantId()` first, rather than trusting a `tenantId` passed in from the client.

### 3. Wire the tenant ID into Knot's Prisma adapter

```ts
// db.ts
import { PrismaClient } from '@prisma/client';
import { Knot } from 'knot-tenant-encryption';
import { knotPrisma } from 'knot-tenant-encryption/prisma';

export const knot = Knot.fromEnv();

export const db = new PrismaClient().$extends(
  knotPrisma({
    knot,
    models: {
      // organizationId here matches better-auth's own foreign key naming —
      // both point at the same tenant.
      ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] },
    },
  })
);
```

```prisma
model ApiKey {
  id             String @id @default(cuid())
  organizationId String
  provider       String
  value          String // encrypted envelope
  organization   Organization @relation(fields: [organizationId], references: [id])
}
```

### 4. Use it in a route handler / server action

```ts
// app/api/keys/route.ts
import { requireTenantId } from '@/lib/tenant';
import { db } from '@/db';

export async function POST(req: Request) {
  const tenantId = await requireTenantId();
  const { provider, apiKey } = await req.json();

  // organizationId comes from requireTenantId(), never from the request body —
  // knotPrisma encrypts under whatever tenantIdColumn value is in the row.
  const row = await db.apiKey.create({
    data: { organizationId: tenantId, provider, value: apiKey },
  });

  return Response.json({ id: row.id });
}
```

Because `knotPrisma` derives the encryption key from `row.organizationId` on every write, and
better-auth's session is the only place `activeOrganizationId` comes from, there's no path for a
client to make you encrypt data under the wrong tenant's key — as long as you always resolve the
tenant ID server-side via `getSession()`, never from a client-supplied field.

### Switching the active organization

The client-side switch happens through better-auth's own API — it doesn't need to know Knot exists:

```ts
import { authClient } from '@/lib/auth-client';

await authClient.organization.setActive({ organizationId: newOrgId });
```

The next `getSession()` call server-side reflects the new `activeOrganizationId`, so the next
request encrypts/decrypts under the new tenant's derived key automatically.

## Caveats

- **Never trust a client-supplied tenant ID.** Always resolve `tenantId` from
  `auth.api.getSession()` server-side (§2), not from a request body, query param, or hidden form
  field — that's the whole point of tying key derivation to session state instead of app state.
- **Personal/individual accounts.** If your app also supports personal workspaces without an
  organization, decide on a tenant ID for that case up front (e.g. the user's own `id`) — don't
  fall back to a shared/global ID, or you lose per-tenant isolation for those users.
- **Nested writes bypass the adapter.** `knotPrisma` doesn't intercept nested relation writes
  (`prisma.organization.create({ data: { apiKeys: { create: [...] } } })`). Create child rows with
  a separate `db.apiKey.create()` call so the extension's `create` hook actually runs.
- **Org deletion.** better-auth deleting an organization doesn't touch your encrypted rows — you
  still own the cleanup (and, if you rotate or destroy tenant-specific data, do it as its own step,
  since Knot derives keys from `organization.id` on demand rather than storing a per-tenant key
  anywhere).

## See also

- [README](../../README.md) for Knot's core `encrypt`/`decrypt` API and threat model.
- [supabase.md](./supabase.md) if you're pairing this with Supabase Postgres instead of a
  self-hosted Prisma/Drizzle database.
