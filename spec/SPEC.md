# Agentic Memory Standard — Specification v0.1 (Draft)

Status: draft. Normative language (MUST/SHOULD/MAY) follows RFC 2119.

## 1. Scope and non-goals

In scope: memory record semantics, provenance, supersession, forget
propagation, portability, disclosure grants, exposure history, and
conformance profiles.

Non-goals: a wire protocol (bindings such as MCP are adapters), an
embedding model, a ranking algorithm, a hosted service.

## 2. Entities

- `MemoryRecord` — id, content envelope, type, provenance, confidence,
  created_at, supersedes, scope, sensitivity.
- `DisclosureGrant` — recipient, permitted operations, scope, duration,
  expiry, revocability. Share, Assist, training, persistent access, and
  future records are separate grants.
- `ExposureEvent` — append-only record that a grant was exercised.
  Revocation stops future access; it does not undo past exposure.

## 3. Operations

`add`, `search`, `get`, `update`, `forget`, `explain`.
`forget` MUST propagate to derived records and report the result.
Export/import MUST preserve semantics and report loss.

## 4. Profiles

- **AMS-Sealed** — only the user decrypts; the server stores ciphertext
  only. No server plaintext, no server embeddings, no operator recovery.
- **AMS-Connected-Share** — client-side re-encryption to a chosen
  recipient; the operator remains blind.
- **AMS-Connected-Assist** — operator AI processes plaintext under an
  explicit grant, with controls and audit logs. Embeddings, if used, are
  quasi-plaintext and must be disclosed in the grant.

Internal boundaries (keys, storage, logs, tokens) MUST be separated
between profiles even when one service offers several.

## 5. Conformance

A public test suite decides conformance per profile. Claims are limited
to what the system cannot do and what tests verify.
