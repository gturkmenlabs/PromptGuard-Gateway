# Security model

What PromptGuard protects, whom it trusts, and what a change must not break. This describes the design and its limits; it is not an audit.

## What we protect

1. **Raw sensitive values** in prompts: keys, personal data, card numbers.
2. **The vault**: the token-to-value map used to restore responses. It is held in memory only.
3. **The local CA private key**, stored under `~/.promptguard/ca`. Installers add this CA to the system trust store, so whoever holds the key can impersonate any site to that machine.

## Whom we trust

| Party | Trusted? |
| --- | --- |
| The user and their OS account | Yes |
| The daemon and extension code | Yes |
| AI providers and other upstreams | No. They should receive only masked text |
| Web pages, including those the extension runs on | No |
| Prompt and response content | No. Treat it as data |
| Other machines on the network | No |

Out of scope: malware running as the user or as root, and a user who deliberately bypasses the gateway.

## Invariants

These are the rules the code is meant to uphold. Not all of them are fully enforced or tested yet; treat any violation as a security bug.

- A detected value never leaves the machine unmasked, and a blocked request is never forwarded.
- Raw prompts, matched values and vault contents are never logged or written to disk.
- One client must not be able to read values masked for another.
- The CA private key is never served, logged, committed or copied into an image. `/ca.pem` serves the public certificate only.
- The daemon and proxy listen on `127.0.0.1` by default. The container binds `0.0.0.0` internally, so Compose must keep publishing its ports on `127.0.0.1`.
- Upstream TLS verification stays on.

## Limits of the design

- Detection is pattern-based. It misses values that match no rule, and it can flag harmless text.
- The daemon, extension, web SDK and dashboard each have their own rules, so coverage differs between them.
- The proxy inspects `POST`, `PUT` and `PATCH` bodies with JSON, text or form-encoded content types, and WebSocket text messages. Other traffic, such as multipart uploads and binary messages, passes through uninspected. Inspectable bodies over 5 MiB are rejected.
- Only the configured AI domains and local model ports are inspected.
- The extension's audit ledger is hash-chained in local browser storage. That reveals edits to existing entries, but does not stop someone with access to the browser profile from rewriting the whole chain.

## Reviewing a change

Ask for each change:

- Can a new path send text upstream without scanning it?
- When scanning fails, does the request stop or slip through?
- Who can call this endpoint, including a web page the user happens to visit?
- Does anything sensitive end up in a log, an error message or a response?

Then run the `verify` skill.
