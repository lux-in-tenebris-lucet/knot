# Multi-tenant encryption on Nile: tenant-aware Postgres + per-tenant keys

[Nile](https://thenile.dev) builds tenancy into Postgres itself — tables declare a `tenant_id`
column, a session sets `nile.tenant_id` once, and every query on that connection is automatically
scoped to that tenant without a `WHERE tenant_id = ...` on every statement. Knot's tenant model maps
onto this almost one-to-one: Nile's `tenant.id` becomes Knot's `tenantId`, so the same identifier
that scopes *which rows* a query can see also derives *the key* those rows are encrypted under.

## The problem

Nile's tenant virtualization solves query-time isolation — a connection scoped to tenant A simply
cannot see tenant B's rows, without your application code enforcing it. But like any row-isolation
mechanism, it doesn't transform the data itself: a superuser/admin connection (Nile explicitly
supports unscoped access for analytics/admin use), a raw backup, or a bug that runs a query without
`nile.tenant_id` set on the right scope all return plaintext. If a column holds customer secrets,
tenant isolation at the query layer and encryption at the storage layer are separate guarantees —
you want both.

## The wiring

### 1. Schema — tenant-aware table

```sql
CREATE TABLE api_keys (
  tenant_id uuid,
  id        integer GENERATED ALWAYS AS IDENTITY,
  provider  text,
  value     text, -- encrypted envelope
  CONSTRAINT fk_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT pk_api_keys PRIMARY KEY (tenant_id, id)
);
```

Nile's built-in `tenants` table generates UUIDv7 IDs by default — stable and directly usable as
Knot's `tenantId`:

```sql
INSERT INTO tenants (name) VALUES ('acme corp') RETURNING id;
-- e.g. 018ade1a-7830-7981-b23f-f3a7f7b8f09f
```

### 2. Set tenant context per transaction, not per connection

Nile's `nile.tenant_id` session variable scopes a *connection*, but connections are usually pooled
and reused across requests/tenants. Setting it with a bare `SET` on a pooled connection can leak
into the next request that reuses that physical connection. Use `SET LOCAL` inside a transaction so
the scope is bounded to that transaction only:

```ts
// db.ts
import { Pool } from 'pg';

const pool = new Pool({ connectionString: process.env.NILEDB_POSTGRES_URL });

export async function withTenant<T>(
  tenantId: string,
  fn: (client: import('pg').PoolClient) => Promise<T>
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL nile.tenant_id = $1', [tenantId]);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
```

The same pattern applies with Drizzle (`drizzle-orm/node-postgres`), wrapping the tenant-scoped
work in `db.transaction()`:

```ts
import { drizzle } from 'drizzle-orm/node-postgres';
import { sql } from 'drizzle-orm';
import { Pool } from 'pg';

const pool = new Pool({ connectionString: process.env.NILEDB_POSTGRES_URL });
export const db = drizzle(pool);

function tenantDb<T>(tenantId: string, cb: (tx: typeof db) => Promise<T>) {
  return db.transaction(async (tx) => {
    await tx.execute(sql`set local nile.tenant_id = ${tenantId}`);
    return cb(tx as typeof db);
  });
}
```

> Nile's own Prisma guide doesn't document a runtime tenant-context pattern for Prisma's connection
> pool the way its Drizzle guide does for `SET LOCAL`. If you're on Prisma, apply the same
> `$transaction` + raw `SET LOCAL nile.tenant_id` approach by analogy — Prisma's pool has the same
> connection-reuse risk as any other pooled client — and verify against your Prisma/Nile version
> before relying on it in production.

### 3. Encrypt with Knot inside the same tenant scope

```ts
import { Knot } from 'knot-tenant-encryption';
import { withTenant } from './db';

const knot = Knot.fromEnv();

async function createApiKey(tenantId: string, provider: string, rawKey: string) {
  const sealed = await knot.encrypt(tenantId, rawKey);
  return withTenant(tenantId, (client) =>
    client.query(
      'INSERT INTO api_keys (tenant_id, provider, value) VALUES ($1, $2, $3) RETURNING id',
      [tenantId, provider, sealed]
    )
  );
}

async function readApiKey(tenantId: string, id: number) {
  const row = await withTenant(tenantId, (client) =>
    client.query('SELECT tenant_id, value FROM api_keys WHERE id = $1', [id])
  ).then((r) => r.rows[0]);

  return knot.decrypt(row.tenant_id, row.value);
}
```

`tenantId` here is the single value threaded through three places: the Nile session variable that
scopes the query, the column that scopes the row, and the HKDF context that scopes the key — all
derived from the same `tenant.id`.

## Caveats

- **Never call `SET nile.tenant_id` on a shared pooled connection outside a transaction.** It
  persists on that physical connection and can leak scope into whichever request the pool hands it
  to next. Always pair it with `SET LOCAL` inside `BEGIN`/`COMMIT`, as shown above.
- **Admin/analytics connections that omit `nile.tenant_id` see cross-tenant rows by design.** Treat
  those code paths — reporting jobs, internal tooling — the same way you'd treat a Supabase
  `service_role` key: privileged, and worth double-checking that they aren't also handling
  encrypted values they shouldn't decrypt.
- **Encrypt and decrypt with the row's actual `tenant_id`, not an assumed one.** Especially for
  admin/cross-tenant reads, always pull `tenant_id` from the row itself (as in `readApiKey` above)
  rather than the tenant ID your outer request context expects — otherwise `knot.decrypt` fails
  closed on a tenant mismatch, which is the correct behavior, but confusing if you passed the wrong
  ID by assumption instead of by reading the row.
- **Prisma's tenant-context story is less mature here than Drizzle's.** Nile's Prisma guide covers
  schema/migrations but not a documented runtime pattern for `nile.tenant_id` under Prisma's pool —
  confirm current guidance before shipping the analogized pattern above.

## See also

- [README](../../README.md) — Knot's core API, threat model, key rotation.
- [supabase.md](./supabase.md) — the same "row isolation vs. encryption" split applied to
  Postgres RLS instead of Nile's tenant virtualization.
