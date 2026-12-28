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

### Hosted free beta: Itnory

[Itnory](https://itnory.allenlabs.org) is Allen Labs' early-stage hosted
free beta built on the reference provider: Sealed-profile (ciphertext-
payload) storage, waitlist onboarding, and data export and deletion. No
AMS conformance claim is made for the hosted beta yet. Access is rolled
out gradually via waitlist invitation; joining the waitlist does not
guarantee immediate access, and public sign-up is not yet open.

For Sealed records the Itnory provider stores payload ciphertext only and
holds no decryption keys, so it cannot decrypt record content — conditioned
on the residual envelope metadata and access patterns it can still observe
(disclosed in the draft privacy policy; see the claim rules in
`spec/SPEC.md` Section 8.9). The guarantee covers the Itnory Provider
only: if you choose an external store such as Notion, EdgeEver, or
Obsidian, that store's operator is not covered, and putting plaintext into
an external store is your explicit choice. Under the draft privacy policy,
export covers all non-forgotten records and database backups expire on a
rolling schedule of up to 30 days.

The intended operating model is two mode-separated deployments, each with
its own database and JWT audience (a token minted for one mode is rejected
by the other). Mode is fixed per deployment; moving between modes is an
explicit migration:

- Sealed: https://sealed.itnory.allenlabs.org
- Connected: https://connected.itnory.allenlabs.org

Current enforcement status is documented in the provider's
[deployment mode segregation doc](https://github.com/allenlabs/memory-provider/blob/main/docs/segregation.md):
JWT audience separation is enforced in code, but route-level mode gating
is not yet implemented — the shared worker entry currently serves all
profiles on any deployment, `PROVIDER_MODE` is advisory only (no code
reads it yet), storage isolation is operational rather than code-enforced,
and no CI gate exists yet.

Draft legal documents (subject to counsel review):
[privacy policy](https://github.com/allenlabs/memory-provider/blob/main/docs/privacy.md),
[terms of service](https://github.com/allenlabs/memory-provider/blob/main/docs/terms.md).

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
