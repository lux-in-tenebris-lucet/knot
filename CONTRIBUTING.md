# Contributing

Thank you for wanting to help.

## Before opening a PR

- Open an issue first for anything bigger than a typo or a one-line fix. I'd
  rather align on approach than turn down a full PR.
- Security issues: do not file a public issue. See [SECURITY.md](./SECURITY.md).

## Local setup

```sh
npm install
npm test
npm run typecheck
npm run build
```

## Guarantees we keep

- Zero runtime dependencies.
- Pure Web Crypto. No `node:crypto` in the public entry.
- All new crypto operations have known-answer tests where a public test vector
  exists (RFC 5869, NIST CAVP, Wycheproof).
- The envelope format version byte is never changed silently — bump it.

## What I'm likely to reject

- Adding a runtime dependency.
- Adding a new algorithm without a corresponding KAT test.
- Features that require master-key storage outside environment variables.
- "Optional" side-channel-unsafe paths.

## Style

TypeScript strict mode. No `any`. Narrow types at the boundary. Short files.
