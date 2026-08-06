# Newsletter submissions

Verified submission routes as of this writing (checked live, not assumed):

- **Node Weekly / JavaScript Weekly** — both are Cooperpress publications and
  share editorial staff. There's no separate public submission form per
  newsletter; the general route is emailing **editor@cooperpress.com**
  directly with a short, specific pitch (see blurbs below). Cooperpress's
  own contact page (cooperpress.com/contact) confirms this address as the
  editorial route, distinct from sales@cooperpress.com (advertising only —
  don't use that one for a submission).
- **tldr;sec** — curated solo by Clint Gibler. There is **no public
  submission form** on tldrsec.com as of this check. The realistic route is
  reaching him directly — he's active at
  [@clintgibler on X/Twitter](https://twitter.com/clintgibler) — with a
  short, no-fluff pitch, not a cold blog-post link. Treat this as a
  long-shot outreach, not a submission with guaranteed review; tl;dr sec's
  focus is more AppSec/cloud-security tooling and research than general dev
  libraries, so the fit is narrower than Node/JavaScript Weekly. Consider
  whether the pitch below (security-engineer angle: fail-closed defaults,
  documented threat model, honest audit-status disclosure) is genuinely
  tl;dr sec's beat before sending it, or whether it's better held back
  entirely.

Keep each pitch to 2–3 sentences — both newsletters run link-plus-one-line
descriptions, not summaries, and a long pitch email reads as not
understanding the format.

---

## Node Weekly / JavaScript Weekly (via editor@cooperpress.com)

**Subject line:**
```
Knot: per-tenant field encryption for Node/TS, no KMS — submission for Node Weekly
```

**Body:**

Hi — submitting a project for consideration in Node Weekly (and/or
JavaScript Weekly, whichever fits better).

**Knot** — a zero-dependency TypeScript library for per-tenant field
encryption in multi-tenant SaaS apps. Derives a distinct AES-256-GCM key per
tenant from one master key via HKDF, so a combined DB+key leak doesn't
unlock every customer's data in one shot. Ships with Prisma and Drizzle
adapters, runs anywhere the Web Crypto API exists (Node, Bun, Deno, Workers,
Vercel Edge) with zero runtime dependencies.

Repo: https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption

Thanks for considering it — happy to answer any questions.

---

## tldr;sec (via direct outreach to Clint Gibler — see caveat above)

**Pitch (X/Twitter DM or email, if a contact turns up):**

Built a small OSS library for a gap I kept hitting in multi-tenant SaaS
security reviews: per-tenant field encryption without a KMS. HKDF-derived
tenant keys from one master key, AES-256-GCM envelopes, fail-closed by
default (rejects non-envelope/tampered/wrong-tenant ciphertext on decrypt
instead of silently passing through — reacting to a real fail-open bug
[reported](https://github.com/47ng/prisma-field-encryption/issues/152) in
another Prisma encryption extension). Threat model documented honestly,
including what it doesn't cover (compromised app server, ciphertext replay
without AAD binding). No paid audit yet — flagged prominently in the repo,
not hidden. Might be a fit for the newsletter if you're covering
practical/defensive tooling this cycle: https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption

---

### If either responds asking for more

Have ready: a one-paragraph "why," the [COMPARISON.md](../docs/COMPARISON.md)
table (shows exactly where Knot fits vs. AWS KMS / Vault / CipherStash /
IronCore / `prisma-field-encryption`), and a direct link to
[THREAT_MODEL.md](../THREAT_MODEL.md) — editors at both publications tend to
check whether a security-adjacent submission is honest about limitations
before featuring it, and this project's docs already do that work.
