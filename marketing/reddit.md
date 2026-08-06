# Reddit drafts

Both subs are stricter about self-promotion than HN — post as a genuine
show-and-tell / "I built this, here's why" rather than an announcement, lead
with the problem before the library name, and plan to actually reply to
comments for the first few hours. r/typescript and r/node both remove posts
that read like a press release.

---

## r/node

**Title:**
```
Built a per-tenant encryption library after realizing every "encrypt this
field" npm package uses one key for every customer
```

**Body:**

I kept running into the same pattern building multi-tenant SaaS backends:
you need to encrypt something — API keys, OAuth tokens, PII — and every
"just encrypt it" library (`cryptr`, hand-rolled `crypto.createCipheriv`
wrappers, etc.) uses **one master key for every tenant's data**. Which means
if your DB leaks and your key leaks, that's not "one tenant compromised,"
that's every customer, all at once, in one query.

The fix isn't complicated, but I hadn't seen it packaged up for Node before:
derive a distinct key per tenant from a single master key using HKDF, so a
combined leak forces per-tenant key derivation instead of unlocking
everything in one shot. No KMS, no per-tenant key storage — just
HKDF-SHA-256 with the tenant ID as derivation context, HMAC-SHA-256 wraps for
distinct salts, and AES-256-GCM envelope encryption on top so key rotation
doesn't mean re-encrypting every row.

Ended up building [Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption)
around this — zero runtime deps, pure Web Crypto (runs in Node, Bun, Deno,
Workers, Vercel Edge without a shim), Prisma and Drizzle adapters so it sits
at the ORM boundary instead of scattered through service code, and an HMAC
blind-index helper for equality lookups on encrypted columns (`WHERE
email_index = ?` without decrypting the table).

```ts
const knot = Knot.fromEnv();
const sealed = await knot.encrypt(tenantId, 'sk_live_abc123');
const plain  = await knot.decrypt(tenantId, sealed);
```

Threat model is written down honestly in the repo — it protects against a
DB-only leak or a master-key-only leak, and turns a combined leak into
per-tenant targeting instead of instant blast radius, but it does **not**
protect against a compromised app server (master key lives in process
memory, same as any envelope scheme without a remote KMS). If you need that
guarantee, a hosted KMS is the right tool, not this.

Pre-1.0, no paid audit, would genuinely appreciate eyes on it —
[repo](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption) /
[threat model](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption/blob/main/THREAT_MODEL.md).

**Suggested flair:** Show and tell / Project (whichever r/node is currently
using — check before posting, flair requirements change).

---

## r/typescript

**Title:**
```
Knot: a zero-dependency TypeScript library for per-tenant field encryption (Prisma/Drizzle adapters)
```

**Body:**

Sharing a small library I built for a problem that kept showing up across
multi-tenant TypeScript projects: encrypting per-customer data (API keys,
tokens, PII) without every tenant sharing one encryption key.

The core idea is HKDF-SHA-256 key derivation — one master key in your env,
a distinct key derived per tenant at encrypt/decrypt time, AES-256-GCM
envelope encryption so key rotation re-wraps DEKs instead of re-encrypting
every row. All built on native Web Crypto, so it's genuinely zero
dependencies and runs anywhere the Web Crypto API exists — Node, Bun, Deno,
Cloudflare Workers, Vercel Edge — with full type safety and no `@types/*`
package to keep in sync.

```ts
import { Knot } from 'knot-tenant-encryption';

const knot = Knot.fromEnv();
const sealed = await knot.encrypt(tenantId, customer.stripeApiKey);
const plain  = await knot.decrypt(tenantId, sealed);
```

What might be more interesting to this sub specifically: the Prisma adapter
is a client extension (`$extends`), so encryption happens transparently at
`create`/`update`/`find*` — you configure which models/fields once and the
types stay exactly what Prisma already generates, no wrapper types leaking
through. The Drizzle adapter is a set of explicit `seal`/`reveal` functions
instead, since Drizzle doesn't have a middleware hook — trade-off is you
call them explicitly, upside is there's no magic interception to reason
about.

```ts
const prisma = new PrismaClient().$extends(knotPrisma({
  knot,
  models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
}));
```

Fails closed by default — anything that isn't a valid envelope (plaintext,
tampered ciphertext, wrong-tenant ciphertext) throws on decrypt rather than
silently passing through, which was a deliberate reaction to seeing that
exact failure mode reported against another Prisma encryption extension.

Repo's [here](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption), MIT licensed,
pre-1.0 so the API can still move before a 1.0 tag. Genuinely interested in
feedback on the type design if anyone digs into the adapter code — the
`ModelConfig`/`RevealConfig` generic constraints were the fiddliest part to
get right.

**Suggested flair:** Show and tell / Library.

---

### Posting notes (not for publication)

- Post the two subs at least a few hours apart, not simultaneously — cross-
  posting the identical text reads as spam to both communities' regulars.
- r/node skews more toward "does this solve my actual problem" — lead with
  the incident/threat-model framing, keep code samples minimal.
- r/typescript skews more toward type-system and DX questions — expect
  questions about the `ModelConfig`/generic typing; have answers ready.
- Don't post to both on the same day as the Show HN — spread launches over
  a week so each channel's discussion doesn't compete for the same early
  commenters, and so a rocky HN thread doesn't spill negative context into
  the Reddit ones before they've formed their own read.
