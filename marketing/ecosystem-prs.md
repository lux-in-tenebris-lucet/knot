# Ecosystem PR targets

Verified live against each repo (current file contents, star counts, and
contribution guidelines fetched directly — not assumed). One important
correction to the original ask: **Prisma and Drizzle don't have official
"community projects" pages that take PRs.** Here's what actually exists for
each of the four targets, and the exact entry to submit.

---

## 1. awesome-nodejs-security (lirantal)

**Repo:** https://github.com/lirantal/awesome-nodejs-security
**PR target file:** `README.md`

There is **no dedicated "Encryption" category** in this list — I checked the
full table of contents. The closest fit is **"Security Hardening"**, which
already includes other crypto-adjacent entries (e.g. an AES-256-GCM-based
tool, a WACZ signature-verification tool). Adding it there is a better fit
than forcing a new category for one entry.

**Contribution rules** (from their `CONTRIBUTING.md`, verified live):
- Add to the **end** of the category list (first-come-first-served ordering).
- Start the description with a capital letter, end with a period.
- One PR per suggestion.
- **They explicitly fast-track agent-authored PRs** — add `🤖🤖🤖` to the end
  of the PR title to opt in to expedited review. (Real, current policy —
  worth using since this PR would in fact be agent-drafted.)

**Entry to append to the end of the "Security Hardening" section:**

```markdown
- [knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption) - Per-tenant field encryption for multi-tenant SaaS. HKDF-derived tenant keys, AES-256-GCM envelopes, zero runtime dependencies, fail-closed by default.
```

**PR title:** `Add knot to Security Hardening 🤖🤖🤖`

**PR body:**
```
Adds knot, a per-tenant field-encryption library, to Security Hardening.

- HKDF-SHA-256 tenant key derivation from a single master key (no per-tenant
  key provisioning/storage)
- AES-256-GCM envelope encryption
- Fail-closed by default: rejects non-envelope/tampered/wrong-tenant
  ciphertext on decrypt rather than silently passing through
- Zero runtime dependencies, pure Web Crypto

Threat model documented in the repo's THREAT_MODEL.md, including what's
explicitly out of scope. No paid third-party audit yet — disclosed
prominently in the README rather than omitted.

Added to the end of the list per the contributing guidelines.
```

---

## 2. awesome-prisma (catalinmiron)

**Repo:** https://github.com/catalinmiron/awesome-prisma (660 stars, the
active/canonical Prisma awesome-list — there's no separate official one from
the Prisma org itself)
**PR target file:** `readme.md` (lowercase — verified exact filename)

**Contribution rules** (from `contributing.md`, verified live): submit a PR
following the `[Resource Name](link)` format. Very lightweight — no category
restrictions beyond fitting the existing structure.

**Section:** `## :safety_vest: Community Prisma Tools` — this is where every
comparable entry lives (e.g. "Prisma Redis Middleware", "Multi-tenancy with
Prisma", "Prisma Audit Trails"). The list's own convention in this section is
`[Name - short description](link)`, not the bare `[Name](link)` the
contributing doc technically asks for — match the section's actual existing
style, not just the letter of the CONTRIBUTING doc, since PR reviewers judge
against what's already there.

**Entry to append to the end of "Community Prisma Tools":**

```markdown
- [knot - Per-tenant field encryption for Prisma via client extension, HKDF-derived keys, no KMS](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption)
```

**PR title:** `Add knot (per-tenant encryption) to Community Prisma Tools`

**PR body:**
```
Adds knot to Community Prisma Tools.

knot is a per-tenant field-encryption library with a Prisma client extension
adapter — configure models/fields once, encryption happens transparently on
create/update/find*. Distinct from prisma-field-encryption (already listed
elsewhere in Prisma's ecosystem) in that it derives a separate key per
tenant via HKDF rather than using one shared key, which changes the blast
radius of a combined DB+key leak.

Added in [Resource Name](link) format per contributing.md, matching the
existing "Name - description" style already used in this section.
```

---

## 3. Prisma's official community projects page

**Finding, checked live:** Prisma does **not** have a PR-able "community
projects" listing page. `prisma.io/community` is a marketing page pointing
to Discord and GitHub Discussions, not a curated project directory —
there's no file to submit a PR against. The closest official-adjacent
channel is `prisma/prisma-examples`, which accepts full example apps (not
one-line ecosystem entries), and isn't the right shape for a library
listing.

**Recommendation:** don't force a PR here — send it through the channels
Prisma actually curates:
- Post in the **#showcase channel on Prisma's Discord** (linked from
  prisma.io/community) with a short "built this on top of Prisma" message.
- If you want it surfaced in written form on GitHub, the awesome-prisma PR
  above (#2) is the real equivalent of "Prisma's community projects page"
  in practice — it's the list the community and Prisma staff actually
  reference.

**Discord message draft, if posting to #showcase:**
```
Built knot — per-tenant field encryption for multi-tenant SaaS, with a
Prisma client extension so encryption happens transparently at the ORM
boundary instead of scattered through service code. HKDF-derived tenant
keys from one master key (no per-tenant key storage/KMS), fail-closed by
default. Repo: https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption — feedback
very welcome, especially on the client extension implementation.
```

---

## 4. Drizzle's ecosystem docs

**Finding, checked live:** Drizzle also has **no official ecosystem/
community-extensions page** — I checked the `drizzle-team/drizzle-orm-docs`
repo's full doc tree; there's no `ecosystem.mdx`, `community.mdx`, or
equivalent. Docs are organized by feature/database, not by third-party
package.

What exists instead are two **unofficial** community-maintained lists:
- **matthiasfeist/awesome-drizzle** — https://github.com/matthiasfeist/awesome-drizzle
  (more recently active — pushed within the last few months as of this
  check, vs. the alternative below which hasn't been touched since late
  2024). This is the better target.
- austinm911/awesome-drizzle — exists but is smaller and less recently
  maintained; skip unless matthiasfeist's list rejects the PR or goes
  stale.

**Format** (verified from the live file): flat bullet list under
`## Packages`, no formal CONTRIBUTING.md — style is
`* [Name](link): description`.

**Entry to append to the end of the "Packages" section:**

```markdown
* [Knot](https://github.com/lux-in-tenebris-lucet/knot-tenant-encryption): Per-tenant field encryption for Drizzle via explicit seal/reveal helpers, HKDF-derived tenant keys, AES-256-GCM, zero dependencies.
```

**PR title:** `Add Knot (per-tenant encryption) to Packages`

**PR body:**
```
Adds Knot, a per-tenant field-encryption library with a Drizzle adapter, to
the Packages list.

Since Drizzle doesn't have a middleware/extension hook like Prisma's
$extends, the adapter is a set of explicit functions (seal/reveal/
revealRows) called at the query boundary rather than automatic
interception — listing here since this repo already covers utility/
extension packages in that same spirit.
```

---

## Summary table

| Target | Real PR-able location | Section | Format confirmed live |
|---|---|---|---|
| awesome-nodejs-security | `README.md` | Security Hardening | ✅ |
| awesome-prisma | `readme.md` | Community Prisma Tools | ✅ |
| Prisma "community projects page" | *(doesn't exist — use Discord #showcase or the awesome-prisma PR instead)* | — | ✅ confirmed absent |
| Drizzle ecosystem docs | *(doesn't exist — use matthiasfeist/awesome-drizzle instead)* | Packages | ✅ confirmed absent / substitute verified |
