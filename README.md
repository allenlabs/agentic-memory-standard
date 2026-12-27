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
