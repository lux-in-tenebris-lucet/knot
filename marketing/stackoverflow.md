# Stack Overflow answers

Found via the Stack Exchange API (live search, not guessed), then read in
full including existing answers so these add something rather than repeat
what's already there. All four are real, open questions with real view
counts as of this check.

**Ground rule for posting these:** answer the question fully on its own
merits first. Knot gets one mention, framed as "here's an existing
implementation of this pattern" — never as the entire answer. Stack Overflow
moderators and the community are fast to flag single-link answers as spam;
these are written to survive on their technical content even if the Knot
mention got stripped out entirely.

---

## 1. [search/where conditions on AES-GCM encrypted columns using Prisma middleware](https://stackoverflow.com/questions/79891041/search-where-conditions-on-aes-gcm-encrypted-columns-using-prisma-middleware)

*Score 2, 4 existing answers, tags: encryption/cryptography/nestjs/prisma.
Existing answers correctly land on "add a deterministic hash column" but
stop short of the per-tenant key issue.*

**Draft answer:**

> The existing answers here are right that a deterministic HMAC/hash column
> is the standard way to make an AES-GCM-encrypted field searchable — AES-GCM
> uses a random nonce per encryption specifically so identical plaintexts
> don't produce identical ciphertext, which is exactly why `WHERE ssn = ?`
> can never match against it directly. This pattern is usually called a
> **blind index**.
>
> Two details worth being careful about, since they're easy to get wrong in
> a way that silently weakens the index:
>
> 1. **Use HMAC, not a bare hash.** `SHA256(ssn)` alone is vulnerable to an
>    offline dictionary attack if the index column leaks — an attacker just
>    hashes candidate SSNs (there are only ~a billion of them) and compares.
>    `HMAC-SHA256(secretKey, ssn)` requires the attacker to also have
>    `secretKey`, which should live alongside your main encryption key, not
>    in the schema.
> 2. **If this is multi-tenant data, derive the HMAC key per tenant, not
>    globally.** A single global HMAC secret means every tenant's blind
>    index is computed with the same key — so if that key leaks, an
>    attacker can correlate values *across* tenants (e.g. spot that tenant A
>    and tenant B share a customer with the same SSN), even without
>    decrypting anything. Deriving a distinct HMAC key per tenant (HKDF off
>    your master key, tenant ID as context) keeps that compartmentalized the
>    same way your encryption key should already be.
>
> ```ts
> // conceptually, regardless of library:
> const tenantIndexKey = HKDF(masterKey, salt='blind-index', info=tenantId);
> const ssnIndex = HMAC_SHA256(tenantIndexKey, ssn);
> // store ssnIndex alongside the AES-GCM ciphertext; index it; query it directly
> ```
>
> If you'd rather not hand-roll the HKDF/HMAC wiring, [Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption)
> is a small library that does exactly this — per-tenant AES-256-GCM
> envelopes plus a `BlindIndex` helper for this exact case — but the pattern
> above is the actual answer regardless of what computes it.
>
> One limitation to flag either way: this only gets you equality lookups.
> If you also need range or `LIKE`-style search on the encrypted column,
> a blind index doesn't cover that — you're into
> order-preserving/searchable-encryption territory, which is a different
> (and more complex) tool.

---

## 2. [How to write a hook to decrypt data on query with Prisma ORM](https://stackoverflow.com/questions/73116381/how-to-write-a-hook-to-decrypt-data-on-query-with-prisma-orm)

*Score 2, 1 accepted answer suggesting a `hashed_email` column for lookup +
decrypt-after-fetch for display. Good answer, but pre-dates Prisma client
extensions — worth adding the current idiomatic mechanism.*

**Draft answer:**

> The accepted answer's `hashed_email` approach is the right shape (encrypt
> for storage, maintain a separate deterministic column for lookup — see my
> note below on making that HMAC-based rather than a bare hash, since a bare
> `SHA-3(email)` is guessable via dictionary attack if the column leaks).
>
> Since this was asked, Prisma added [client extensions](https://www.prisma.io/docs/orm/prisma-client/client-extensions),
> which give you the hook this question is actually asking for —
> intercepting queries to transparently decrypt on the way out, instead of
> a Prisma middleware (now deprecated) or manual decrypt calls at every
> call site:
>
> ```ts
> const prisma = new PrismaClient().$extends({
>   name: 'decrypt-email',
>   query: {
>     user: {
>       async findFirst({ args, query }) {
>         const result = await query(args);
>         if (result) result.email = decrypt(result.email);
>         return result;
>       },
>     },
>   },
> });
> ```
>
> For the lookup-by-email case specifically (your login flow): don't decrypt
> every row and compare in application code — that doesn't scale past a
> trivial user count, as you noted. Add a deterministic index column
> instead, but make it an **HMAC** keyed with a secret (not a bare hash), so
> it's not vulnerable to an attacker just hashing common emails and
> comparing:
>
> ```ts
> const emailIndex = HMAC_SHA256(indexKey, email.toLowerCase());
> // query: WHERE emailIndex = ?  →  then decrypt the matched row's email field
> ```
>
> [Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption) wraps this pattern
> as a Prisma extension plus a `BlindIndex` helper if you want it packaged
> rather than hand-rolled — `knotPrisma()` handles the encrypt/decrypt
> interception shown above automatically for configured fields — but the
> extension mechanism itself is the general answer to "how do I hook into
> Prisma queries" regardless of what library you use for the crypto.

---

## 3. [Prisma ORM: How to search with the findMany modelQuery and operator "contains" in an encrypted database?](https://stackoverflow.com/questions/73784881/prisma-orm-how-to-search-with-the-findmany-modelquery-and-operator-contains-i)

*Unanswered by a real solution — the one existing answer just says "you
probably shouldn't encrypt searchable data" without addressing what to do
instead. This deserves an honest, complete answer: `contains` genuinely
isn't achievable with the encrypt-and-index pattern, and the answer should
say so plainly rather than oversell a workaround.*

**Draft answer:**

> Being direct about this because it'll save you time: there's no way to do
> a real `contains` (substring / partial match) search on data encrypted
> with AES-GCM (or any standard authenticated encryption), full stop. AES-GCM
> is specifically designed so that similar plaintexts produce completely
> unrelated ciphertexts — that's a *feature*, not a limitation to work
> around, because the alternative (ciphertext that preserves substring
> relationships) leaks exactly the pattern information an attacker would
> want.
>
> What **is** achievable, depending on which query you actually need:
>
> - **Exact match** (`WHERE surname = ?`): maintain a deterministic HMAC
>   "blind index" column alongside the encrypted value —
>   `HMAC-SHA256(indexKey, surname)` — and query that instead. This is
>   the standard pattern; see the answers on [this related
>   question](https://stackoverflow.com/questions/79891041/search-where-conditions-on-aes-gcm-encrypted-columns-using-prisma-middleware)
>   for the details and a caveat about keying it per-tenant if this is a
>   multi-tenant app. [Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption)'s
>   `BlindIndex` class implements exactly this if you'd rather not hand-roll
>   the HKDF/HMAC wiring.
> - **Prefix match**, if that's actually enough for your real-time search:
>   you can build a blind index over prefixes of the value (e.g. index the
>   first 3–4 characters deterministically) and narrow the candidate set,
>   then decrypt just those rows for the final substring check
>   client/server-side. This leaks more than an exact-match index (prefix
>   frequency is now visible), so treat it as a real tradeoff, not a free
>   win.
> - **True substring search on encrypted data** is a different, much more
>   complex problem — order-preserving or searchable-symmetric-encryption
>   schemes exist in the literature, but nothing mainstream and
>   production-ready for a typical Prisma/Postgres stack as far as I'm
>   aware. If this is a hard requirement, it's worth reconsidering whether
>   the field needs to be encrypted at rest at all, versus relying on
>   access controls and encryption in transit/at the disk level — the
>   existing answer's instinct isn't wrong, it just doesn't say what to do
>   *instead*.
>
> For an admin realtime-search screen specifically (your use case): the
> prefix-index approach is usually the pragmatic middle ground — narrows
> the DB-side candidate set without full table decryption, accepts that
> prefix distribution is visible in exchange for the query working at all.

---

## 4. [Protecting & encrypting data in a shared database of a multitenant cloud application](https://stackoverflow.com/questions/34199979/protecting-encrypting-data-in-a-shared-database-of-a-multitenant-cloud-applicaton)

*Score 12, 1 existing answer (also decent, added years later) that correctly
says "separate key per tenant" and points to AWS KMS, but the question is
platform-agnostic and asks specifically about a **shared** database with
**no budget** for per-tenant infrastructure — worth adding the
derive-don't-provision angle, which neither the question nor the existing
answer covers.*

**Draft answer:**

> The existing answer is right that you want a separate key per tenant, not
> one shared key — that's the difference between "one leak exposes one
> tenant" and "one leak exposes everyone," and it's worth holding that line
> even under budget pressure. Where I'd add something: you don't need to
> *provision and store* N keys for N tenants, which is the part that made
> this feel expensive/hard to manage in the original question.
>
> Instead, **derive** each tenant's key from a single master key, using
> HKDF (RFC 5869) with the tenant ID as derivation context:
>
> ```
> tenantKey = HKDF-SHA256(masterKey, salt, info = "tenant:" + tenantId)
> ```
>
> This gets you the actual property you're after — a DB leak plus a master-
> key leak still doesn't hand over every tenant's data in one step, since
> the attacker has to run the derivation and unwrap a key per tenant rather
> than decrypt with one shared key — without any per-tenant provisioning
> step at signup, no per-tenant entry in a key vault, and no KMS bill that
> scales with tenant count (relevant since [AWS's own architecture
> guidance](https://aws.amazon.com/blogs/architecture/simplify-multi-tenant-encryption-with-a-cost-conscious-aws-kms-key-strategy/)
> acknowledges that "thousands of keys" gets expensive in KMS specifically).
> You still hold one master key — protect *that* with a proper secrets
> manager — but you're not managing a key-per-tenant inventory.
>
> On your specific sub-questions:
>
> - **Should tenants hold their own key and provide it at login?** This is
>   the strongest security posture (you literally can't decrypt without the
>   tenant present) but it's a real UX and product cost — password-manager-
>   style key handling, no recovery if they lose it, and it blocks anything
>   that needs to touch their data outside a live session (background jobs,
>   support access). Most SaaS products don't do this precisely because of
>   that tradeoff; it's the right call only if your compliance requirements
>   specifically demand it.
> - **Elastic scaling / moving off Azure later:** HKDF derivation doesn't
>   care about the underlying DB or cloud — it's math you run in your
>   application layer, not a platform feature, so this approach ports
>   cleanly if you later move providers. That portability is itself one of
>   the arguments for deriving instead of relying on a specific cloud's KMS
>   from day one.
>
> If you're on Node/TypeScript, [Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption)
> implements this exact derive-per-tenant-from-one-master-key pattern (plus
> envelope encryption, so rotating the master key later doesn't mean
> re-encrypting every row) — but the architecture above is the actual
> answer regardless of stack or language.
