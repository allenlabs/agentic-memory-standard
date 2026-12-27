# AMS Standardized Agent Plugin

The standard repository ships a reference agent plugin so any host agent
can attach to an AMS-conformant memory store the same way.

- `ams-plugin.json` — plugin manifest and capability declaration
  (spec Section 9).
- `reference/` — dependency-free Node.js reference implementation of the
  core operations over a local JSON store: `add`, `search`, `get`,
  `update` (supersession), `forget` (with derived-data propagation and a
  propagation report), and `explain` (provenance chain).

The reference implementation is a conformance demonstrator, not a hosted
service. Sealed deployments replace the local store with ciphertext sync;
the operation semantics do not change.

Run the tests:

```sh
node --test reference/ams.test.mjs
```
