# Multi-tenant encryption on Supabase: RLS isolates rows, Knot encrypts them

Supabase's Postgres Row Level Security (RLS) and Knot's per-tenant field encryption solve two
different problems, and multi-tenant SaaS on Supabase usually needs both. RLS controls *which rows
a query can see*. Knot controls *what those bytes actually contain*. Neither substitutes for the
other.

## The problem

RLS is enforced by Postgres itself, based on the role and JWT claims a connection authenticates
with. That's real, solid row isolation for anything going through `supabase-js` with a user's
session. But RLS has a hole by design: `service_role` — and any Postgres role granted
`BYPASSRLS` — skips every policy entirely. Supabase explicitly recommends using the service role
key server-side, in Server Actions, API routes, and Edge Functions, for admin tasks and privileged
writes. That's the same key that, if it leaks, or if a background job or analytics role connects
with it, returns every tenant's rows as plaintext — a single `SELECT *` with no policy in the way.

RLS also does nothing for data at rest: a raw database dump, a misconfigured backup, or replica
access all bypass RLS the same way `service_role` does, because RLS is a query-time filter, not a
storage-time transform. If a `documents.body` column holds a customer's API keys or PII in
plaintext, isolating *rows* doesn't protect the *bytes* once something reads the table directly.

That's where Knot comes in: encrypt the sensitive columns with a key derived from the tenant ID, so
even a `BYPASSRLS` read or a raw backup only yields ciphertext without the master key.

## The wiring

### 1. RLS still does the row-isolation job

```sql
alter table public.documents enable row level security;

create policy "members can select org documents"
on public.documents
for select
to authenticated
using (
  organization_id in (
    select organization_id from public.organization_members
    where user_id = (select auth.uid())
  )
);

create policy "members can insert org documents"
on public.documents
for insert
to authenticated
with check (
  organization_id in (
    select organization_id from public.organization_members
    where user_id = (select auth.uid())
  )
);
```

Keep this. It's still the right layer for "can this signed-in user see this row at all," and it's
enforced by Postgres regardless of which client library issues the query.

### 2a. Supabase client (`supabase-js`) — RLS applies automatically

A user's own client, authenticated as `authenticated`, gets RLS for free — no extra code:

```ts
import { createClient } from '@supabase/supabase-js';

const supabase = createClient(supabaseUrl, anonKey); // carries the user's session

const { data, error } = await supabase
  .from('documents')
  .insert({ organization_id: org.id, body: sealed })
  .select();
```

The encryption has to happen before this call — `supabase-js` has no field-encryption hook, so seal
the value yourself with Knot first:

```ts
import { Knot } from 'knot-tenant-encryption';

const knot = Knot.fromEnv();
const sealed = await knot.encrypt(org.id, plaintextBody);

await supabase.from('documents').insert({ organization_id: org.id, body: sealed });
```

```ts
const { data: row } = await supabase
  .from('documents')
  .select('organization_id, body')
  .eq('id', docId)
  .single();

const plain = await knot.decrypt(row.organization_id, row.body);
```

### 2b. Drizzle against Supabase Postgres

```ts
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';

// Transaction pooler connection string; prepare: false is required there.
const client = postgres(process.env.DATABASE_URL!, { prepare: false });
export const db = drizzle(client);
```

Drizzle just issues SQL — RLS enforcement depends entirely on which Postgres role the connection
string authenticates as, not on Drizzle. The standard Supabase pooler connection string typically
authenticates as `postgres` (or a role with `BYPASSRLS`), which **bypasses RLS**, unlike the
`anon`/`authenticated` roles `supabase-js` uses. So a Drizzle connection is, by default, in the same
position as `service_role`: it sees every tenant's rows regardless of policy. Use Knot's Drizzle
helpers so the values themselves are still protected even though RLS isn't gating this connection:

```ts
import { seal, revealRows } from 'knot-tenant-encryption/drizzle';
import { Knot } from 'knot-tenant-encryption';
import { documents } from './schema';
import { eq } from 'drizzle-orm';

const knot = Knot.fromEnv();

await db.insert(documents).values({
  organizationId: org.id,
  body: await seal(knot, org.id, plaintextBody),
});

const rows = await revealRows(
  knot,
  await db.select().from(documents).where(eq(documents.organizationId, org.id)),
  { tenantIdColumn: 'organizationId', fields: ['body'] }
);
```

Note the explicit `.where(eq(documents.organizationId, org.id))` — since this connection bypasses
RLS, *you* are responsible for the tenant filter that Postgres would otherwise have enforced for
you. This is the crux of "RLS isolates rows, Knot encrypts them": on a privileged connection you've
lost the first layer, and it's the encryption — plus your own `WHERE` clause — carrying the weight.

## What RLS does and doesn't protect against

| Scenario | RLS | Knot |
|---|---|---|
| Signed-in user queries via `supabase-js`, wrong org's row | Blocked | N/A (query never returns the row) |
| Leaked `service_role` key, direct table read | **Not blocked** — bypasses RLS by design | Ciphertext only, unreadable without master key |
| Raw DB dump / backup / replica access | **Not blocked** — RLS is query-time, not storage-time | Ciphertext only |
| Drizzle connection via pooler (privileged role) | **Not blocked** by default | Ciphertext only, but *you* must still add tenant `WHERE` clauses |
| SQL injection that escapes your app's query but hits an `authenticated`-role connection | Blocked by policy | Ciphertext only if the leaked cells are encrypted columns |

## Caveats

- **RLS policies must exist on every table with sensitive rows, even encrypted ones.** Encryption
  protects column values; it says nothing about which rows a query returns. Don't treat "the
  column is encrypted" as a reason to skip RLS.
- **`service_role` and privileged Postgres roles bypass RLS by design** — that's documented,
  expected Supabase behavior, not a bug to route around. Treat any code path using `service_role`
  or a Drizzle pooler connection as needing its own tenant-scoping discipline (explicit `WHERE`
  clauses) since Postgres won't add it for you.
- **Encrypt before you leave the request boundary that knows the tenant.** Seal with Knot as close
  as possible to where you have a trusted `organization_id`, not deep in a shared helper that might
  be called with the wrong tenant ID.
- **Blind indexes for equality search.** RLS-filtered `WHERE body = ?` doesn't work once `body` is
  ciphertext (it's non-deterministic per encryption). Use Knot's `BlindIndex` to compute a
  deterministic, tenant-scoped hash column for equality lookups — see the [README](../../README.md#blind-index-equality-lookup).

## See also

- [README](../../README.md) — Knot's core API, threat model, and key rotation.
- [better-auth.md](./better-auth.md) — same pattern (derive tenant ID, encrypt at the boundary)
  applied to better-auth's organization plugin instead of Supabase auth.
