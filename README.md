# Agentic Memory Standard (AMS)

An open standard for AI agent memory semantics: provenance, supersession,
forget propagation to derived memories, semantics-preserving portability,
and operator-blind conformance profiles.

Initiated by Allen Labs. The long-term goal is neutral foundation
stewardship, in the spirit of the Model Context Protocol's move to the
Linux Foundation's Agentic AI Foundation.

## Why

Existing agent memory systems store and retrieve well. What they do not
define as a contract:

- **Forget propagation** — deleting a memory must reach derived facts,
  summaries, and embeddings, and report what was removed.
- **Portability** — export/import must preserve meaning and report loss.
- **Conformance** — a public test suite that decides whether an
  implementation actually honors the semantics above.
- **Operator-blind profiles** — Sealed (only the user decrypts; the
  server stores ciphertext) and Connected (Share and Assist as separate
  grants), so "the operator cannot read your memories" is a verifiable
  property, not a promise.

The core requires no embeddings. Search is an implementation choice;
server-side embeddings are prohibited in the Sealed and Connected-Share
profiles because plaintext embeddings are quasi-plaintext.

## Quickstart

Requires Node.js 20+ (no external dependencies).

### Run the plugin tests

Run the reference plugin and Sealed WebCrypto test suites:

```sh
node --test plugin/reference/ams.test.mjs plugin/reference/crypto.test.mjs
```

### Sealed encryption demo

Encrypt and decrypt a memory record locally using WebCrypto AES-256-GCM
(`plugin/reference/crypto.mjs`), with AAD bound to the record ID:

```js
import {
  generateUserKey,
  sealRecord,
  openRecord,
} from "./plugin/reference/crypto.mjs";

const key = await generateUserKey();
const recordId = "rec-1";

// Provider only ever stores this ciphertext envelope
const envelope = await sealRecord(key, recordId, {
  statement: "User prefers dark mode",
});
console.log("Sealed envelope:", envelope);

// Client decrypts with the same key and record ID
const plaintext = await openRecord(key, recordId, envelope);
console.log("Opened record:", plaintext);
```

Run the snippet from the repository root with `node --input-type=module`.
For recipient key wrapping in Connected-Share mode, see
`wrapKeyForRecipient` and `unwrapKeyAsRecipient` in
`plugin/reference/crypto.mjs` and `plugin/reference/crypto.test.mjs`.

### Self-deploy a memory provider

To run your own AMS-conformant provider (supporting Sealed,
Connected-Share, and Connected-Assist across `memory`, `sqlite`, `d1`,
and `postgres` drivers), see the reference provider repository:

- [Allen Labs Memory Provider](https://github.com/allenlabs/memory-provider)
- [Self-deploy on Cloudflare Workers + D1](https://github.com/allenlabs/memory-provider#self-deploy-on-cloudflare)

### Participate in public review

The v0.1 specification draft (`spec/SPEC.md`) is open for public review:

1. Read the current open review questions in [`REVIEW.md`](REVIEW.md).
2. File concrete feedback using the
   [Specification review issue template](https://github.com/allenlabs/agentic-memory-standard/issues/new?template=spec-review.yml).
3. Join broader design threads in
   [GitHub Discussions](https://github.com/allenlabs/agentic-memory-standard/discussions).
4. See [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening pull requests
   (commits require DCO sign-off via `git commit -s`).

## Status

Draft v0.1 in progress. See `spec/SPEC.md`.

## License

Apache-2.0 for code and, during the draft phase, specification text.
A dedicated specification IP policy will be reviewed before external
contributions are accepted. Contributions require DCO sign-off.

## Agent plugin

`plugin/` contains the standardized agent plugin: manifest, capability
declaration, and a dependency-free reference implementation of the core
operations with tests.
