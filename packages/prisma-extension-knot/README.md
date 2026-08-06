# prisma-extension-knot

> Prisma client extension for per-tenant field encryption.

This package is a thin, discoverable wrapper around the Prisma adapter
shipped by [`knot-tenant-encryption`](https://www.npmjs.com/package/knot-tenant-encryption)
— the actual per-tenant HKDF-derived key + AES-256-GCM envelope encryption
logic lives there. If you searched npm for "prisma extension encryption",
this is that adapter.

## Install

```sh
npm install prisma-extension-knot knot-tenant-encryption
```

## Usage

```ts
import { PrismaClient } from '@prisma/client';
import { Knot } from 'knot-tenant-encryption';
import { knotPrisma } from 'prisma-extension-knot';

const knot = Knot.fromEnv();

const prisma = new PrismaClient().$extends(
  knotPrisma({
    knot,
    models: {
      ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] },
    },
  })
);
```

Fields you list are transparently encrypted on write and decrypted on read,
scoped to the row's tenant id. Reads fail closed: plaintext, tampered
ciphertext, or a tenant-id mismatch raises instead of silently returning
unverified data.

## Why a separate package?

`knot-tenant-encryption` ships this adapter as the `knot-tenant-encryption/prisma`
subpath so the core package has no hard dependency on Prisma. This package
exists purely so the adapter is discoverable under a Prisma-specific name on
npm — it has no logic of its own.

## Docs

Full configuration options (`tenantIdColumn`, `fields`, `aadFor`,
`allowPlaintextReads`), the fail-closed read model, and migration notes for
existing plaintext data live in the main
[knot-tenant-encryption README](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption#readme)
and [docs/MIGRATING.md](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption/blob/main/docs/MIGRATING.md).

## License

MIT
