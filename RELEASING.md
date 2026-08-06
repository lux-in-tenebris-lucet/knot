# Releasing

Publishing to npm is automated by [`.github/workflows/release.yml`](.github/workflows/release.yml):
pushing a tag matching `v*` builds, tests, and publishes with npm provenance.
Nothing needs to be published by hand.

## One-time setup

1. **npm account** — have (or create) an npm account that is an owner of the
   `knot-tenant-encryption` and `prisma-extension-knot` packages, with 2FA enabled.
2. **Automation token** — on npmjs.com, go to your avatar → *Access Tokens* →
   *Generate New Token* → **Granular Access Token** (or "Automation" on the
   classic UI). Scope it to the packages above, "Read and write" permission.
   This token type is required because CI runs non-interactively and can't
   satisfy an OTP prompt.
3. **Repo secret** — in the GitHub repo, go to *Settings → Secrets and
   variables → Actions → New repository secret*, name it `NPM_TOKEN`, and
   paste the token from step 2.
4. Nothing else to configure — `release.yml` already requests
   `permissions: id-token: write`, which is what enables npm provenance
   (the "Published with provenance" badge tying the package back to this
   exact commit and workflow run).

## Cutting a release

1. Bump `version` in [`package.json`](package.json) (and in
   [`packages/prisma-extension-knot/package.json`](packages/prisma-extension-knot/package.json)
   if that package changed).
2. Update [`CHANGELOG.md`](CHANGELOG.md).
3. Commit and merge to `main`.
4. Tag the release commit and push the tag:

   ```sh
   git tag v0.2.0
   git push origin v0.2.0
   ```

5. The `release` workflow picks up the tag, runs typecheck + tests, builds,
   and runs `npm publish --provenance --access public`. Check the *Actions*
   tab for status.

Tags are the trigger — pushing a version bump to `main` without a tag does
**not** publish anything.
