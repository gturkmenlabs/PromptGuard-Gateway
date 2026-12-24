---
name: verify
description: Check a change to PromptGuard end to end by running the real daemon and proxy with fake data. Use before shipping any change to the daemon, extension, SDK, detection rules or dashboard, but not for docs alone.
user-invocable: true
---

Run everything from the repository root.

1. Build and lint: `npm run build && npm run lint`. Run `npm ci` first if `node_modules` is missing.
2. Run the masking check: `bash scripts/verify.sh`. CI runs it too. It uses spare ports, a temporary CA and a local echo server, so it never contacts an AI provider or touches `~/.promptguard`.
3. Try to break what you changed: odd or huge input, the same value twice, streaming responses, content types other than JSON. Use fake values only. If you find a bug, add a check for it to the script.
4. If you changed `extension/`, `public/` or `src/`, drive it in a browser too. The script covers only the daemon.
5. Say what you ran and what it showed. If something failed or was skipped, say so and give the error.
