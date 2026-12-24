# PromptGuard Gateway

A DLP gateway that masks sensitive data in prompts before they reach AI providers, then restores the values in the response locally.

## Commands

- `npm ci`: install
- `npm run dev`: dashboard dev server
- `npm run build`: type-check and build the dashboard into `dist/`
- `npm run lint`: oxlint
- `bash scripts/verify.sh`: end-to-end masking check of the daemon and proxy; also runs in CI
- `npm run bench`: measure added latency by message size (about a minute, offline, fake data)
- `node daemon/server.mjs`: run the daemon (API on 9119, HTTPS inspection proxy on 9120)

There is no unit test suite. Before shipping a change to the daemon, extension or SDK, run the `verify` skill.

## Layout

- `daemon/server.mjs`: local API and inspection proxy. Plain Node, not covered by the build.
- `extension/`: Manifest V3 extension. Plain JS with no build step; rules are in `promptguard-core.js`.
- `public/promptguard-web.js`: embeddable web SDK, served by the daemon.
- `src/`: React dashboard. `src/engine/` is its own detection engine; `src/data/mockData.ts` is demo data.

## Rules

- Detection rules are duplicated in the daemon, extension, SDK and `src/engine/`, and they already differ. When you change a rule, check all four and say which ones you left alone.
- Read `docs/SECURITY.md` before touching masking, the vault, the proxy, the CA or CORS.
- Never log or persist raw prompts, matched values or vault contents.
- Use made-up values in examples and checks, never real keys or personal data.
