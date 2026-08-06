# Show HN draft

## Title

```
Show HN: Knot – per-tenant encryption for multi-tenant SaaS, no KMS required
```

(80 chars incl. "Show HN: " — under HN's title constraints. If it needs to
shrink further: "Show HN: Knot – per-tenant encryption for SaaS, no KMS
required".)

## URL

`https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption`

## First comment (post immediately after submitting, from the same account)

---

Hi HN, I'm the author.

**What it is:** Knot is a small TypeScript library for encrypting customer
data in multi-tenant SaaS apps — API keys, tokens, PII, whatever you're
storing that you'd rather not hand an attacker in one piece. One master key
in your environment; per-tenant keys derived on the fly via HKDF-SHA-256;
AES-256-GCM envelope encryption; optional HMAC blind indexes for equality
search on encrypted columns. Ships with Prisma and Drizzle adapters. Zero
runtime dependencies, pure Web Crypto, so it runs in Node, Bun, Deno,
Cloudflare Workers, and Vercel Edge without a shim.

**Why:** I built the prototype inside a proxy handling Razorpay and Decentro
webhooks for a Bubble app (Bubble can't do HMAC verification on raw request
bodies, so the proxy did, and ended up holding a lot of customer secrets).
Every "just encrypt it" npm package I found used one shared key for every
tenant's data — which means one DB leak plus one key leak unlocks every
customer at once, not just the one that got breached. HKDF-per-tenant
derivation fixes the blast-radius problem without needing a KMS bill or a
Vault cluster to run.

**Threat model, honestly:** Knot protects against a database-only leak (the
attacker gets ciphertext, no key to open it) and a master-key-only leak (the
key is useless without the DB). If *both* leak, the attacker still has to
derive each tenant's key individually and unwrap each DEK — that's linear
overhead that slows bulk exfiltration and forces per-tenant targeting, not a
cryptographic wall. It does **not** protect against a compromised app
server — the master key lives in your process's environment, so code
execution there gets the key directly, same as any envelope scheme without a
remote KMS. Full threat model, including what's explicitly out of scope
(ciphertext replay without AAD binding, rollback attacks, side channels), is
in [THREAT_MODEL.md](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption/blob/main/THREAT_MODEL.md).

**Why not [CipherStash](https://github.com/cipherstash/protectjs) /
[IronCore SaaS Shield](https://ironcorelabs.com/products/saas-shield/):**
Both are solid, and if you want per-tenant isolation *plus* a hosted KMS with
audit trails, key policies, and someone else operating the key-management
plane, they're a better fit than Knot. Knot's tradeoff is the opposite: no
hosted service to integrate or pay for, at the cost of the master key living
in your own process rather than behind a remote API boundary. Different
teams should land on different sides of that depending on whether "no
external dependency" or "key material never touches app memory" matters
more to them.

**Why not
[`prisma-field-encryption`](https://github.com/47ng/prisma-field-encryption):**
Great project, and if a single shared key is acceptable for your data,
it's simpler than what I built. The gap is per-tenant isolation — one key
encrypts every tenant, so it doesn't change the blast-radius math this
project is specifically trying to fix. There's also an [open issue](https://github.com/47ng/prisma-field-encryption/issues/152)
about strict mode failing open under certain conditions, which is the kind
of thing I designed Knot's default (fail-closed, reject any non-envelope
value on decrypt) specifically to avoid.

**One thing I want to say before someone else does:** I'm not a
cryptographer, and this library does **not** implement any cryptographic
primitives itself. It composes HKDF and AES-256-GCM as provided by the
platform's Web Crypto API — the same primitives your runtime already ships
and that browsers, Node, and every major cloud provider rely on. What this
project contributes is the *key-derivation and envelope structure* on top
of those primitives (per-tenant HKDF context, AAD binding, versioned wire
format, fail-closed defaults) — not new crypto. It hasn't had a paid
third-party audit. If you're going to bet customer data on it, read the
source (it's small) and the threat model before you do, and please tell me
if you find something wrong — private disclosure via GitHub security
advisories or the email in SECURITY.md, not a public issue.

Happy to answer questions about the design, the envelope format, or why I
made specific tradeoffs.

---

### Posting notes (not for publication)

- Post Tuesday–Thursday, ~8–10am Eastern for best front-page odds; avoid
  Friday–Sunday.
- Don't upvote your own post or ask others to — HN's ring detection is
  aggressive and a flagged launch is worse than a quiet one.
- Have the first comment ready to paste the moment the post is live — HN
  rewards early engagement, and "OP shows up immediately with context" reads
  well.
- Expect the first pushback thread to be either "just use a KMS" or "you're
  not a cryptographer, why should I trust this" — both are addressed above,
  but be ready to engage substantively rather than defensively. Concede
  points that are actually fair (no audit, compromised-server scenario is
  real) rather than arguing every critique.
