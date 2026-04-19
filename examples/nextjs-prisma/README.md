# Example: Next.js + Prisma + knot

Store per-tenant third-party API keys encrypted at rest. Auto-encrypt on write,
auto-decrypt on read.

## Schema

```prisma
model ApiKey {
  id             String @id @default(cuid())
  organizationId String
  provider       String
  value          String // encrypted envelope
  createdAt      DateTime @default(now())

  organization Organization @relation(fields: [organizationId], references: [id])
}
```

## Client

See [`src/db.ts`](./src/db.ts).

```ts
import { PrismaClient } from '@prisma/client';
import { Knot } from 'knot';
import { knotPrisma } from 'knot/prisma';

export const knot = Knot.fromEnv();

export const db = new PrismaClient().$extends(
  knotPrisma({
    knot,
    models: {
      ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] },
    },
  })
);
```

## Use

```ts
// Server action / route handler
await db.apiKey.create({
  data: {
    organizationId: org.id,
    provider: 'stripe',
    value: 'sk_live_abc123', // encrypted before it hits the DB
  },
});

const row = await db.apiKey.findFirst({ where: { organizationId: org.id } });
console.log(row.value); // decrypted plaintext
```

## Setup

```sh
# Once, per environment:
npx knot generate-key
# Put the output in MASTER_KEY in your .env
```
