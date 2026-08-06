# Releasing

Releases are published **from your machine**. This repo deliberately has no
CI: `prepublishOnly` runs the build and the full test suite, so a broken
tree can't be published by accident.

## One-time setup

1. **npm account** — have (or create) an npm account with 2FA enabled. It
   will own `knot-tenant-encryption` and `prisma-extension-knot`.
2. `npm login`.

## Cutting a release

1. Bump `version` in [`package.json`](package.json) (and in
   [`packages/prisma-extension-knot/package.json`](packages/prisma-extension-knot/package.json)
   if that package changed).
2. Update [`CHANGELOG.md`](CHANGELOG.md).
3. Verify the tree is green:

   ```sh
   npm run typecheck && npm test && npm run build
   ```

4. Publish (`prepublishOnly` re-runs build + tests; npm will prompt for your
   2FA OTP):

   ```sh
   npm publish --access public
   ```

5. Tag the release commit and push:

   ```sh
   git tag v0.2.0 && git push origin v0.2.0
   ```

6. If `packages/prisma-extension-knot` changed, publish it too — from that
   directory, `npm publish --access public`.

## Note on provenance

npm's "Published with provenance" badge requires publishing from a CI
workflow with an OIDC token, so local publishes don't carry it. That's a
deliberate trade for keeping this repo CI-free. Everything else about the
release — reproducible build, tests gating the publish, the git tag — is
unaffected.
