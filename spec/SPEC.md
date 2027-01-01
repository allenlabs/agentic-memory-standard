# Agentic Memory Standard — Specification v0.1 (Draft)

Status: draft for public review. Normative language follows RFC 2119.



- **Status:** Draft Specification (v0.1)
- **Repository:** `allenlabs/agentic-memory-standard`
- **Governance Note:** Developed as an open specification intended for eventual transfer to a neutral standards foundation (e.g., AAIF).

---


## 0. Normative decisions for public review

Where later sections conflict with this section, this section wins.
These decisions were adopted after internal review of the first draft.

1. **Connected-Share is a blind relay.** The client re-encrypts to the
   chosen recipient; the Store holds ciphertext only, never plaintext
   or recipient keys. `payload` MUST be null for `connected_share`,
   exactly as for `sealed`. The Store MUST NOT run content search
   (including lexical search) over Share records.
2. **Mutations are Principal-only in v0.1.** `add`, `update`, `forget`,
   profile transitions, and grant issuance require the Principal.
   Grants authorize reading and Assist processing only.
3. **Assist needs one complete basis.** Plaintext processing requires
   the Assist profile, Principal opt-in, and an active Assist grant
   covering the operation; embeddings additionally require the grant
   to name them, and retention requires a persistent grant.
4. **Nonce uniqueness is per encryption key**, across all records,
   retries, recovery, and devices.
5. **Idempotency never resurrects data.** A replayed response MUST be
   revalidated against current authorization and deletion state;
   response caches are forget-propagation targets.
6. **Import cannot resurrect.** Tombstones and revocations win over
   imported state; imported grants start inactive and need Principal
   re-approval.
7. **Profile transitions re-encrypt client-side** for the target
   records only. Sealed shared or root keys MUST NOT be transferred
   to the provider.
8. **Grant evaluation is single-basis and fail-closed.** One grant
   must authorize the whole request; unknown or must-understand
   constraints deny. Grants are record-level in v0.1; field projection
   is a client-side option.
9. **Exposure is recorded before disclosure** as a durable attempt
   record, then completed with the outcome; unknown outcomes stay
   visible as unknown.
10. **Forget report vocabulary** is defined once in Section 4.8 and
    used identically by conformance tests and the plugin.

## 1. Scope and Terminology

### 1.1 Scope

The Agentic Memory Standard (AMS) v0.1 defines a transport-independent data model and operational contract for storing, retrieving, updating, disclosing, auditing, and deleting long-lived agent memory across heterogeneous clients, models, and memory providers.

Specifically, AMS v0.1 specifies:

1. **Core Entities:** `MemoryRecord` (Section 2), `DisclosureGrant` and `ExposureEvent` (Section 5).
2. **Core Operations:** `add`, `search`, `get`, `update` (Section 3), `forget` (Section 4), and `explain` (Section 3.6).
3. **Service Levels:** `Sealed` (operator-blind, client-decrypted) and `Connected` (separated into `Share` and `Assist` capability tiers).
4. **Normative Guarantees:** Embedding-free core interoperability, provenance retention, explicit supersession, propagation of `forget` to derived data, semantic-preserving portability, and conformance-testable behavior.
5. **Unified Principal and Organizational Memory Extension:** Generalization of `Principal` to both `individual` and `organization` entities over the same core record, grant, key-lifecycle, and audit primitives — without separating personal core from enterprise tenant models (Section 12).

### 1.2 Design Constraints and Non-Goals

- **Embedding-Free Core:** Core AMS storage, export, and query semantics MUST NOT depend on vector embeddings, proprietary ranking models, or vendor-specific latent representations.
- **No Wire Protocol Mandate:** AMS v0.1 defines logical operations and JSON data representations. Bindings to HTTP/REST, gRPC, MCP, or local storage engines are outside the core specification unless specified in a binding profile.
- **No Cryptographic Primitive Invention:** AMS defines a ciphertext envelope and the trust boundaries for Sealed and Share. Implementations MUST use standard, peer-reviewed authenticated encryption (AEAD) schemes.
- **No Autonomous Inference Mandate:** AMS does not define how an agent extracts memories from conversations, resolves subjective truth, or prompts a language model.

### 1.3 Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

### 1.4 Terminology

- **Principal (Memory Owner):** A unified `individual` (human) or `organization` (collective/enterprise) entity that owns a memory store (`owner_id`), controls encryption keys in Sealed and Share, and authorizes mutations, service-level transitions, or disclosures (Section 12.1). Both principal types share the same core `MemoryRecord`, `DisclosureGrant`, `ExposureEvent`, and `KeySlot` primitives.
- **Store (Memory Provider):** The service or runtime implementing AMS operations over a Principal's memory records.
- **Client:** An agent runtime, application, or user tool invoking AMS operations on behalf of a Principal or an authorized grantee.
- **Service Level:** The operational trust boundary governing whether the Store may access record plaintext and perform server-side derivation:
  - **`Sealed` (Operator-Blind Profile):** A service level in which semantic memory payloads are encrypted client-side before submission. The Store holds ciphertext and minimal lifecycle metadata only; the Store MUST NOT possess decryption keys and MUST NOT generate server-side embeddings or semantic derivatives.
  - **`Connected`** groups two distinct profiles. Only Assist allows the Store to process plaintext.
    - **`Connected-Share`** is an operator-blind relay. The Principal's client re-encrypts selected content to the verified recipient under a `DisclosureGrant`. The Store handles only ciphertext and permitted operational metadata.
    - **`Connected-Assist`** allows the Store to process plaintext only under the authorization rules in Section 5.1. Implementations MUST explain the risk of recovering source meaning from embeddings and obtain affirmative Principal opt-in before enabling Assist.
- **MemoryRecord** is an immutable revision with a lifecycle state, provenance, supersession links and a semantic payload encrypted on the client for Sealed and Share.

- **Lineage:** The ordered chain of `MemoryRecord` revisions representing the evolution of a single logical memory fact or item, identified by a shared `lineage_id`.
- **Supersession:** The explicit replacement of an active `MemoryRecord` with a newer revision in the same lineage without destructively rewriting prior provenance.
- **Provenance:** Structured metadata documenting the origin, actor, method, and supporting references for a `MemoryRecord`.
- **Derived Data:** Any secondary artifact generated from a `MemoryRecord`, including full-text indexes, vector embeddings, summaries, entity graphs, caches, and materialized views. All Derived Data MUST remain traceable to source `record_id` values so `forget` propagation can eliminate it (see Section 4).
- **DisclosureGrant:** A policy object authorizing a specific recipient to read or an identified service to process a bounded set of revisions (defined in Section 5).
- **ExposureEvent:** An append-only audit record capturing when and under what authority a `MemoryRecord` was accessed or disclosed (defined in Section 5).
- **Blind Token:** A client-computed, keyed cryptographic token (e.g., HMAC over a normalized attribute) attached to a record to permit exact-match server filtering without revealing plaintext values.
- **Data Encryption Key (DEK):** A fresh, per-revision 256-bit symmetric key used to encrypt one `MemoryRecord` payload under `sealed` or `connected_share` (defined in Section 11).
- **Key Encryption Key (KEK):** A Principal- and profile-scoped 256-bit symmetric master wrapping key used to wrap per-record DEKs into `sealed_payload.wrapped_dek` (defined in Section 11).
- **Key Slot:** An authenticated wrapped-KEK entry bound either to a specific user-controlled device (`device` slot), a user-controlled recovery mechanism (`recovery` slot), or an organizational M-of-N recovery custodian (`org_recovery_share` slot) (defined in Sections 11.5 and 12.4).
- **OrgMembership:** A revocable binding granting an `individual` Principal role- and OU-scoped access to an `organization` Principal's memory store without transferring record ownership (Section 12.2).
- **Organizational Unit (OU):** A hierarchical administrative scope within an `organization` Principal used to bound delegated administrator authority, membership policies, and optional key partitioning (Section 12.3).
- **Retention Class:** An envelope classification (`retention_class`) governing minimum preservation rules and `forget` conflict checks (Section 12.5).
- **Legal Hold:** An organizational governance overlay that prevents destruction of covered `organization`-owned records during litigation or regulatory inquiry, transitioning conflicting `forget` requests to `conflict_pending` for legal review while suppressing operational access (Section 12.6).
- **Dual-Plane Audit Log:** Separation of append-only, tamper-evident organizational audit trails into Plane 1 (Governance / Control Plane) and Plane 2 (Data Access / Disclosure Plane, `ExposureEvent`) linked by opaque correlation identifiers (Section 12.7).
- **Organizational Policy (`OrgPolicy`):** A per-organization, versioned, scope-bound governance rule set configurable across multiple policy types — including `access` (IP allowlist, VPN, device posture), `write` (session taint cross-contamination control), `retention` (class/duration schedules), `logging` (read-to-write correlation and audit plane rules), and reverse-DNS extensions — enforced fail-closed alongside core authorization (Section 12.8).
- **Session Taint Label:** A sticky, opaque label attached to an agent or client execution context once it reads `organization`-owned memory, enabling Write Policy enforcement and read-to-write audit correlation when that session attempts cross-principal writes (Section 12.8.3).

---

## 2. `MemoryRecord` Data Model

### 2.1 Envelope and Payload Partitioning

The profile matrix in Section 6.2 governs the logical JSON representation.
Both `payload` and `sealed_payload` MUST be present. Exactly one is an object.

- In `sealed` and `connected_share`, `payload` MUST be `null`. The client
  encrypts the payload into `sealed_payload` before submission. The Store
  MUST NOT receive plaintext, content keys or recipient keys. A Share
  delivery (Section 6.4) is separate from the stored revision.
- In `connected_assist`, `payload` MUST be an object and `sealed_payload`
  MUST be `null`. Section 5.1 applies before plaintext enters the provider
  boundary. All profiles MUST encrypt stored content at rest.

The envelope carries the operational metadata in Section 2.2. For both
blind profiles, clients MUST use opaque identifiers and keep human-readable
scope names, titles, statements, kinds, tags, evidence and sensitive
provenance inside the encrypted payload. The Store MUST NOT accept such
content as metadata. Implementations MUST disclose residual leakage,
including timing, size, access patterns and equality of blind tokens.

### 2.2 Field Specification

All timestamps MUST be RFC 3339 UTC strings (e.g., `2026-12-27T07:45:00Z`). Identifiers (`record_id`, `lineage_id`, `owner_id`) MUST be opaque, URL-safe ASCII strings (`[A-Za-z0-9._:-]`, 1–128 characters).

| Field | Region | Type | Requirement | Mutability | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `schema_version` | Envelope | string | `REQUIRED` | Immutable | AMS record schema identifier. MUST be `"ams.record/0.1"`. |
| `record_id` | Envelope | string | `REQUIRED` | Immutable | Globally unique identifier for this exact record revision. |
| `lineage_id` | Envelope | string | `REQUIRED` | Immutable | Stable identifier shared across all superseding revisions of the same logical memory. |
| `version` | Envelope | integer | `REQUIRED` | Immutable | Monotonically increasing positive integer (`>= 1`) within `lineage_id`. |
| `owner_id` | Envelope | string | `REQUIRED` | Immutable | Identifier of the owning Principal (`individual` or `organization`, Section 12.1). |
| `namespace` | Envelope | string | `REQUIRED` | Immutable | Logical partition. MUST be opaque in Sealed and Share. |
| `service_level` | Envelope | string | `REQUIRED` | Immutable per revision | One of `"sealed"`, `"connected_share"`, or `"connected_assist"`. Changing service level creates a new revision (Section 3.5). |
| `retention_class` | Envelope | string | `OPTIONAL` | Immutable per revision | Retention classification governing minimum preservation and `forget` conflict checks: `"ephemeral"`, `"standard"` (default when omitted), `"regulated"`, `"permanent"`, or an opaque policy identifier / reverse-DNS extension (Section 12.5). In Sealed and Share, omit when `"standard"` or use only coarse enum values / opaque policy IDs. Outside `ams.aad/0.1` in v0.1. |
| `status` | Envelope | string | `REQUIRED` | Store-managed | `active`, `superseded` or `expired`. A forgotten revision is represented by a tombstone (Section 4.4). |
| `created_at` | Envelope | string (RFC 3339) | `REQUIRED` | Immutable | Timestamp when this revision was committed by the Store. |
| `effective_at` | Envelope | string (RFC 3339) | `OPTIONAL` | Immutable | Domain time. If absent, use `created_at` for filtering only. Preserve omission in storage and export. |
| `expires_at` | Envelope | string (RFC 3339) \| null | `REQUIRED` | Immutable | Expiration time, or explicit `null` for no expiration. |
| `supersedes` | Envelope | string \| null | `REQUIRED` | Immutable | `record_id` of the immediately preceding revision in `lineage_id`, or `null` when `version == 1`. |
| `superseded_by` | Envelope | string \| null | `REQUIRED` | Store-managed | `record_id` of the revision that superseded this record, or `null` if not superseded. Transitions from `null` to a single `record_id` at most once. |
| `content_hash` | Envelope | string | `REQUIRED` | Immutable | SHA-256 digest as `sha256:` followed by 64 lowercase hex digits. See Section 2.2.1. |
| `provenance` | Envelope | object | `REQUIRED` | Immutable | Operational provenance (Section 2.3). |
| `blind_tokens` | Envelope | array\<string\> | `OPTIONAL` | Immutable | Up to 64 opaque client-generated keyed tokens for exact equality only. The client keeps the token key. |
| `payload` | Payload | object \| null | `REQUIRED` | Immutable | Object only for `connected_assist`. MUST be `null` for `sealed` and `connected_share`. The following subfields also apply to the authenticated plaintext on the client. |
| `payload.kind` | Payload | string | `REQUIRED` (in payload) | Immutable | Semantic category for portability: `"fact"`, `"preference"`, `"episodic"`, `"procedural"`, or a reverse-DNS extension (e.g., `"org.example.custom"`). |
| `payload.statement` | Payload | string | `REQUIRED` (in payload) | Immutable | Canonical, self-contained natural-language statement expressing the memory without requiring external session context. |
| `payload.structured` | Payload | object | `OPTIONAL` | Immutable | Machine-readable key-value representation preserving exact semantics across migrations (e.g., normalized units, entities, ISO dates). |
| `payload.tags` | Payload | array\<string\> | `OPTIONAL` | Immutable | Case-normalized labels for deterministic filtering. |
| `payload.locale` | Payload | string | `OPTIONAL` | Immutable | BCP 47 language tag for `payload.statement` (e.g., `"en-US"`, `"ko-KR"`). |
| `payload.provenance` | Payload | object | `OPTIONAL` | Immutable | Additional provenance beyond the envelope `provenance` field (Section 2.3 rule 2); inside the encrypted payload for Sealed and Share. Dreaming outputs record `payload.provenance.dreaming` here (Section 13.6). |
| `sealed_payload` | Payload | object \| null | `REQUIRED` | Immutable except `wrapped_dek` | Object for `sealed` and `connected_share`. MUST be `null` for `connected_assist`. |
| `sealed_payload.alg` | Payload | string | `REQUIRED` in object | Immutable | `AES-256-GCM` in v0.1. |
| `sealed_payload.key_id` | Payload | string | `REQUIRED` in object | Immutable | Opaque reference to the per-record DEK (`dek_id`, Section 11), or to a client-held content key in Section 2.5 payload-layer test vectors. |
| `sealed_payload.nonce` | Payload | string | `REQUIRED` in object | Immutable | Base64url of a 12-byte nonce unique per actual encryption key. |
| `sealed_payload.aad_version` | Payload | string | `REQUIRED` in object | Immutable | `ams.aad/0.1`. |
| `sealed_payload.aad_fields` | Payload | array\<string\> | `REQUIRED` in object | Immutable | Exact list in Section 2.2.1. |
| `sealed_payload.ciphertext` | Payload | string | `REQUIRED` in object | Immutable | Base64url of ciphertext followed by its 16-byte authentication tag. |
| `sealed_payload.wrapped_dek` | Payload | object | `OPTIONAL` (`REQUIRED` under Section 11) | Principal-rewrappable | KEK-wrapped per-record DEK stored alongside the record ciphertext (Section 11.2). Outside payload AAD and `content_hash`. |

#### 2.2.1 Authenticated encryption and integrity

Throughout this specification, `JCS(x)` means the UTF-8 bytes of the
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) canonicalization of
`x`, without a BOM or trailing newline. Inputs MUST satisfy its input
constraints, including unique object member names. Base64url MUST use
the URL-safe alphabet without padding or whitespace.

For Sealed and Share the client MUST encrypt `JCS(payload)` with
[AES-256-GCM](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.2).
Before encryption the client MUST fix the immutable fields as specified in
Sections 3.2 and 3.5. `aad_fields` MUST equal the following ordered array.

```text
["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"]
```

The additional authenticated data (AAD) MUST be `JCS` of one flat object
containing exactly those names and their record values, plus `aad_version`,
`alg` and `key_id` from `sealed_payload`. Use `null` for absent `effective_at`
and `[]` for absent `blind_tokens` in this object only. Missing required
fields MUST fail validation. Preserve timestamp strings exactly. Store-assigned `created_at`, mutable state, optional `retention_class`
(Section 12.5), `content_hash` and `sealed_payload.wrapped_dek`
(Section 11.2) are outside the payload AAD. Because `sealed_payload.key_id`
identifies the immutable per-record DEK and `wrapped_dek` carries its own
authenticated wrapping AAD (`ams.wrap_aad/0.1`, Section 11.3), routine KEK
rotation re-wraps `wrapped_dek` without modifying the payload AAD, ciphertext
or `content_hash`.

The encrypting client MUST prevent nonce reuse under the same key material
across records, key aliases, devices, retries and recovery. This invariant
applies independently to payload DEKs, KEKs and key-slot wrapping keys
(Section 11.3). A retry resends the existing ciphertext unchanged. Any new
encryption MUST use a fresh nonce. If uniqueness cannot be assured after a
rollback or loss of state, the client MUST switch to a fresh key before
encrypting again.

For both blind profiles the Store MUST validate structure, encodings,
lengths and the exact AAD list and compute `content_hash` over the decoded
ciphertext **including the tag**. For Assist it MUST hash `JCS(payload)`
under Section 5.1. It MUST reject any supplied hash that differs.
The decrypting client MUST reconstruct the AAD, verify AEAD authentication
and validate the decrypted payload before returning, using or re-encrypting
any content. A matching digest alone is insufficient. On any failure it
MUST reject the record without releasing plaintext.

#### Normative Portability Constraints

- Every `payload.statement` SHOULD be self-contained (avoid unresolved pronouns such as "he", "there", or relative dates like "yesterday") so records retain meaning when exported to another AMS-compliant Store.
- Stores MUST preserve unknown extension keys inside `payload.structured` verbatim on `add` and return them unmodified on `get` and export.

### 2.3 Provenance Model

The `provenance` object establishes where a memory came from and how strongly it is supported.

| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `source_type` | string | `REQUIRED` | How the memory originated: `"user_explicit"`, `"agent_inferred"`, `"external_import"`, or `"system_migration"`. |
| `actor_id` | string | `REQUIRED` | Identifier of the user, agent, or importer that created the record. |
| `client_id` | string | `OPTIONAL` | Identifier of the software client or agent runtime that submitted the record. |
| `observed_at` | string (RFC 3339) | `REQUIRED` | Timestamp when the underlying statement or event was observed. |
| `confidence` | number | `OPTIONAL` | Floating-point value in `[0.0, 1.0]`. MUST be `1.0` or omitted when `source_type` is `"user_explicit"`. |
| `evidence_refs` | array\<object\> | `OPTIONAL` | Pointers to source artifacts (each object contains `ref_type`, `ref_id`, and optional `excerpt_hash`). |
| `supersession_reason` | string | `OPTIONAL` | Required when `version > 1`. Enumerated reason: `"correction"`, `"refinement"`, `"service_level_change"`, `"re_encryption"`, or `"schema_migration"`. |

Normative provenance rules:
1. A Store MUST reject any `add` or `update` request lacking `provenance.source_type`, `provenance.actor_id`, or `provenance.observed_at`.
2. In Sealed and Share, visible provenance MUST be limited to `source_type`, opaque `actor_id`, `observed_at` and the required `supersession_reason` for later revisions. The client MUST place any additional provenance inside `payload.provenance` before encryption.
3. Provenance fields MUST NOT be mutated after record creation. Optional `evidence_refs` never replace mandatory dependency tracking under Section 4.2.

### 2.4 Supersession Model

AMS v0.1 uses an append-only revision model for memory updates to preserve auditability, provenance continuity, and deterministic conflict detection.

1. **Immutability of Committed Revisions:** Once a `MemoryRecord` is committed, its `payload`, `provenance`, `supersedes`, `content_hash`, and the payload encryption fields of `sealed_payload` (`alg`, `key_id`, `nonce`, `aad_version`, `aad_fields`, and `ciphertext`) MUST NOT be altered. Only Store-managed lifecycle fields (`status` and `superseded_by`) and Principal-authorized `sealed_payload.wrapped_dek` re-wrapping during routine KEK rotation (Section 11.4) may transition.
2. **Linear Chain Invariant:** Count both surviving revisions and tombstone positions (Section 4.4) within a `lineage_id`. For a tombstone the predecessor is implicit in its version.
   - Exactly one record MUST have `version == 1` and `supersedes == null`.
   - Each subsequent revision `k` (`k > 1`) MUST set `version == k` and `supersedes == <record_id of version k-1>`.
   - At most one revision in a lineage MAY have `status == "active"` at any point in time.
3. **Atomic Transition:** When a superseding revision `R_new` is committed via `update`, the Store MUST atomically:
   - Persist `R_new` with `status == "active"`, `supersedes == R_prev.record_id`, and `superseded_by == null`; AND
   - Update `R_prev` to set `status = "superseded"` and `superseded_by = R_new.record_id`.
4. **No branching.** The head check and commit form one conditional operation (Section 3.5). A stale head or version MUST return `CONFLICT_STALE_VERSION`.
5. **Lifecycle.** Deletion takes precedence over expiration, then supersession, then active status. A Store MUST evaluate expiration (`expires_at` non-null and at or before the current time) on every read and commit. A superseded revision remains addressable subject to Sections 3–5. A tombstone replaces an erased revision without changing its neighbors. Deleting or expiring the head MUST NOT reactivate a predecessor.

### 2.5 JSON Examples

The records here and in Section 3 are reproducible test vectors. The
test-only key `key_01` consists of ascending bytes `00` through `1f` (hex),
and `key_02` of `20` through `3f`. Never use these keys in production.
Each decrypted object has exactly `kind` equal to `preference` and
`statement` equal to `Window seat.` (Share v1), `Aisle seat.` (Share v2)
or `Dark mode.` (Sealed v1). Repeated appearances of a revision reproduce
the same encryption. Section 3 shows the Principal's requests and responses.

#### Example 1: `Connected-Share` Record (Version 2, Superseding Version 1)

```json
{
  "schema_version": "ams.record/0.1",
  "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
  "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "version": 2,
  "owner_id": "usr_7f9a2c41",
  "namespace": "ns_8a1f4c9d",
  "service_level": "connected_share",
  "status": "active",
  "created_at": "2026-12-27T07:45:00Z",
  "effective_at": "2026-12-27T07:44:12Z",
  "expires_at": null,
  "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "superseded_by": null,
  "content_hash": "sha256:350a24bc81b14ced7c723f54f424400cd670a91a292d9e4edf2f4761f370b0e2",
  "provenance": {
    "source_type": "user_explicit",
    "actor_id": "actor_opaque_01",
    "observed_at": "2026-12-27T07:44:12Z",
    "supersession_reason": "correction"
  },
  "payload": null,
  "sealed_payload": {
    "alg": "AES-256-GCM",
    "key_id": "key_01",
    "nonce": "AAAAAAAAAAAAAAAC",
    "aad_version": "ams.aad/0.1",
    "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
    "ciphertext": "slNFFNov-OubfU50ESSZ6eh0UPLCi3zb7wk3VxS1L6beAbimVQ1NxGqug0S8QedvDNVCcjvgKfuc5aTZpDC-"
  }
}
```

#### Example 2: `Sealed` Record (Operator-Blind Profile)

```json
{
  "schema_version": "ams.record/0.1",
  "record_id": "rec_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
  "lineage_id": "lin_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
  "version": 1,
  "owner_id": "usr_7f9a2c41",
  "namespace": "ns_hmac_8a1f4c9d",
  "service_level": "sealed",
  "status": "active",
  "created_at": "2026-12-27T07:46:10Z",
  "effective_at": "2026-12-27T07:46:05Z",
  "expires_at": "2027-12-27T07:46:10Z",
  "supersedes": null,
  "superseded_by": null,
  "content_hash": "sha256:1bf20b98af67298fb09aa269a347e38f9600e70e70d51811fa8d331a7ae9ca4b",
  "provenance": {
    "source_type": "user_explicit",
    "actor_id": "actor_opaque_01",
    "observed_at": "2026-12-27T07:46:05Z"
  },
  "blind_tokens": [
    "bt:v1:K8mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9",
    "bt:v1:H2jL5nP8qR1sT4uV7wX0yZ3aB6cD9eF2"
  ],
  "payload": null,
  "sealed_payload": {
    "alg": "AES-256-GCM",
    "key_id": "key_02",
    "nonce": "AAAAAAAAAAAAAAAB",
    "aad_version": "ams.aad/0.1",
    "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
    "ciphertext": "cMkD1he-bZxitudEty82RmzRIKzmQGUGcSBSBSIKkr__hvAJB_HIvfxNlbW-FByM-ByKbvKOL2bsCPNIVKo"
  }
}
```

---

## 3. Core Record Operations (`add`, `search`, `get`, `update`)

### 3.1 Common Operational Rules

1. **Authorization.** Every operation MUST follow Section 5.1. Only the
   authenticated owning Principal may mutate records. A grant alone
   MUST NOT authorize a write. Before accepting content the Store MUST
   enforce the profile matrix (Section 6.2) and reject a missing or
   mismatched payload pair with `INVALID_SERVICE_LEVEL_PAYLOAD`.
2. **Reads and audit.** Apply Section 5.4 before processing, including
   cache hits. Every non-Principal `search`, `get` and `explain`, disclosure
   and authorized provider-side plaintext operation MUST follow the durable
   attempt and outcome protocol in Section 5.7. Missing, forgotten, blocked
   and unauthorized record lookups MUST have the same `NOT_FOUND` response,
   without distinguishing messages, links, counts or error details.
3. **Assist.** Before upload, the client and Store MUST establish the
   Section 5.1 conditions for the proposed record IDs and operations.
   Missing or withdrawn opt-in MUST return `ASSIST_OPT_IN_REQUIRED` to the
   Principal. A missing or insufficient grant MUST deny processing.
   Section 5.4 applies again at job start, disclosure and persistent commit.
4. **Idempotency.** `add` and `update` MUST accept an optional
   `idempotency_key` of 1–128 characters. After authenticating the Principal,
   check `(owner_id, operation, idempotency_key)` before applying fresh-write
   preconditions.
   - Atomically commit the mutation and a durable receipt with a protected
     fingerprint of the JCS request parameters, result IDs and commit time.
     Concurrent identical requests MUST join the same execution or receive
     a retryable response. Retain receipts for at least 24 hours from commit.
   - A different request under a live key MUST return `IDEMPOTENCY_CONFLICT`.
     For an identical request, return the committed revision only after
     rechecking current authorization, dependencies, expiration and deletion
     state. Return current lifecycle metadata. Deny revoked access and
     return `NOT_FOUND` without content for a forgotten or blocked result.
     A replay MUST NOT create another revision or repeat side effects.
   - Keep duplicate suppression separate from response bodies. Section 4
     covers all response caches. On deletion replace content-bearing state
     with minimal opaque replay markers, rejecting reuse without comparing
     erased content. After receipt expiry, permanently unique revision IDs
     and tombstones MUST still prevent re-creation by old requests.
5. **Standard Error Object:** Failed operations MUST return a deterministic error object containing `code`, `message`, and optional `details`:
   ```json
   {
     "error": {
       "code": "CONFLICT_STALE_VERSION",
       "message": "Target record has already been superseded.",
       "details": {
         "record_id": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
         "current_head_record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6"
       }
     }
   }
   ```

---

### 3.2 `add`

Creates a new `MemoryRecord` at `version: 1`, initiating a new `lineage_id`.

#### Normative Semantics

1. The Principal's client MUST select fresh `record_id` and `lineage_id`
   values or reserve them with the Store before encryption or Assist
   authorization. `record` MUST contain the immutable Section 2 fields
   except `created_at` and optional input `content_hash`. Use the authenticated
   `owner_id`, `version: 1`, `supersedes: null` and omit `supersession_reason`.
   The Store MUST reject reused identities, mismatched owner or reservation,
   and client-supplied lifecycle state.
2. The Store MUST validate provenance, dependencies and Section 2.2.1
   integrity. For Assist, `ingest` permission for the new ID is required
   in addition to Principal authority (Section 5.2.1). No blind-profile
   write may trigger server content indexing or semantic processing.
3. Commit the revision, its dependencies and any receipt atomically with
   `status` set to `active`, `superseded_by` set to `null` and `created_at`
   set to commit time. Reject already expired input. Return the committed
   `record`. Any subsequent derivation requires its own authorization check
   and Section 4.2 tracking.

#### JSON Request Example (`add`)

```json
{
  "operation": "add",
  "idempotency_key": "idem_20261227_001",
  "record": {
    "schema_version": "ams.record/0.1",
    "record_id": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "version": 1,
    "owner_id": "usr_7f9a2c41",
    "namespace": "ns_8a1f4c9d",
    "service_level": "connected_share",
    "effective_at": "2026-12-27T07:40:00Z",
    "expires_at": null,
    "supersedes": null,
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "actor_opaque_01",
      "observed_at": "2026-12-27T07:40:00Z"
    },
    "payload": null,
    "sealed_payload": {
      "alg": "AES-256-GCM",
      "key_id": "key_01",
      "nonce": "AAAAAAAAAAAAAAAB",
      "aad_version": "ams.aad/0.1",
      "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
      "ciphertext": "bvTUlSqQEiQsXiNcisNIknv8eXZIkCfwEnRmtENeB3wAtDCYRkjrS3mspmAYyiVOX4Rzg6Xk2CEDBJCQiW9xhg"
    }
  }
}
```

#### JSON Response Example (`add`)

```json
{
  "record": {
    "schema_version": "ams.record/0.1",
    "record_id": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "version": 1,
    "owner_id": "usr_7f9a2c41",
    "namespace": "ns_8a1f4c9d",
    "service_level": "connected_share",
    "status": "active",
    "created_at": "2026-12-27T07:40:01Z",
    "effective_at": "2026-12-27T07:40:00Z",
    "expires_at": null,
    "supersedes": null,
    "superseded_by": null,
    "content_hash": "sha256:8a9ca1cc960154b27477816c32f9666884674de9e046f335e449a4120047bca7",
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "actor_opaque_01",
      "observed_at": "2026-12-27T07:40:00Z"
    },
    "payload": null,
    "sealed_payload": {
      "alg": "AES-256-GCM",
      "key_id": "key_01",
      "nonce": "AAAAAAAAAAAAAAAB",
      "aad_version": "ams.aad/0.1",
      "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
      "ciphertext": "bvTUlSqQEiQsXiNcisNIknv8eXZIkCfwEnRmtENeB3wAtDCYRkjrS3mspmAYyiVOX4Rzg6Xk2CEDBJCQiW9xhg"
    }
  }
}
```

---

### 3.3 `search`

Queries `MemoryRecord` entries using deterministic core filters and, where permitted by service level, lexical or optional assistive retrieval.

#### Normative Semantics

1. **Authorized candidates.** Authenticate and validate the operation,
   profile and single authorization basis (Section 5). Establish the
   authorized, live revision set **before** filtering, candidate generation,
   scoring, ranking, aggregation or pagination. A grant-scoped search
   ranges over that grant alone. An explicit request for a broader scope
   MUST fail. Inaccessible records MUST NOT affect matches, top-k selection,
   scores, order, counts, facets, cursors or metadata. This also applies to
   indexes, combined artifacts and cached results.
2. **Core filters.** All Stores MUST support exact `namespaces` (prefix
   only with `namespace_prefix: true`), `statuses` (default `["active"]`),
   `service_levels`, `effective_range` and `created_range` (inclusive `from`,
   exclusive `to`), and exact `blind_tokens_any` and `blind_tokens_all`.
   Combine filters with AND. Within a list use OR except for `_all`.
   Reject empty lists and unknown filters. Apply Section 2.4 even if
   indexing or expiration sweeps lag. Never return forgotten records.
3. **Execution boundary.**
   - Sealed and Share Stores MUST use only these envelope and opaque
     token filters. They MUST NOT accept plaintext queries for those
     profiles or evaluate kinds, tags, lexical matches, embeddings,
     semantic ranking or other content predicates.
   - Server content filters (`kinds`, `tags_any`, `tags_all`, `lexical_query`)
     require an explicit `filter.service_levels: ["connected_assist"]`
     and Section 5.1 authorization for `search`. The same restriction
     applies to optional `retrieval_mode: "assist_semantic"` with permission
     for each processing step. Reject unsupported or mixed-profile
     content requests with `UNSUPPORTED_FOR_SERVICE_LEVEL` independent
     of matching data. Never silently drop a predicate or profile.
   - For blind profiles an authorized client can request encrypted
     candidates, authenticate and decrypt locally, then apply content
     filters and ranking locally. To claim complete results, it MUST
     cover all authorized candidate pages or an equivalent current local
     index before applying the final limit. It MUST invalidate stale
     entries on deletion, supersession or loss of authorization.
4. **Ordering and pages.** In `core` mode (default) use the requested
   `sort` or descending `created_at`, breaking ties by descending
   `record_id`. `limit` defaults to 20 and MUST be in 1–100. Return
   an opaque `next_cursor` bound to the caller, authorization, profile,
   query, order and snapshot, or `null` at exhaustion. Reject mismatched
   cursors. Revalidate authorization and lifecycle before each page,
   including retries. If the snapshot can no longer be served safely,
   invalidate it. Record the required attempt before release and the
   outcome afterwards (Section 5.7).

#### JSON Request Example (`search` — Core Mode)

```json
{
  "operation": "search",
  "retrieval_mode": "core",
  "filter": {
    "namespaces": [
      "ns_8a1f4c9d"
    ],
    "service_levels": [
      "connected_share"
    ],
    "statuses": [
      "active"
    ],
    "effective_range": {
      "from": "2026-01-01T00:00:00Z",
      "to": "2027-01-01T00:00:00Z"
    }
  },
  "sort": {
    "field": "created_at",
    "direction": "desc"
  },
  "limit": 20,
  "cursor": null
}
```

#### JSON Response Example (`search`)

```json
{
  "results": [
    {
      "record": {
        "schema_version": "ams.record/0.1",
        "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
        "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
        "version": 2,
        "owner_id": "usr_7f9a2c41",
        "namespace": "ns_8a1f4c9d",
        "service_level": "connected_share",
        "status": "active",
        "created_at": "2026-12-27T07:45:00Z",
        "effective_at": "2026-12-27T07:44:12Z",
        "expires_at": null,
        "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
        "superseded_by": null,
        "content_hash": "sha256:350a24bc81b14ced7c723f54f424400cd670a91a292d9e4edf2f4761f370b0e2",
        "provenance": {
          "source_type": "user_explicit",
          "actor_id": "actor_opaque_01",
          "observed_at": "2026-12-27T07:44:12Z",
          "supersession_reason": "correction"
        },
        "payload": null,
        "sealed_payload": {
          "alg": "AES-256-GCM",
          "key_id": "key_01",
          "nonce": "AAAAAAAAAAAAAAAC",
          "aad_version": "ams.aad/0.1",
          "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
          "ciphertext": "slNFFNov-OubfU50ESSZ6eh0UPLCi3zb7wk3VxS1L6beAbimVQ1NxGqug0S8QedvDNVCcjvgKfuc5aTZpDC-"
        }
      },
      "match_metadata": {
        "matched_by": [
          "namespaces",
          "service_levels",
          "statuses",
          "effective_range"
        ],
        "score": null
      }
    }
  ],
  "next_cursor": null,
  "query_metadata": {
    "retrieval_mode": "core",
    "embeddings_used": false
  }
}
```

---

### 3.4 `get`

Retrieves a single `MemoryRecord` by exact `record_id`, or resolves the current head revision of a `lineage_id`.

#### Normative Semantics

1. **Addressing:** A `get` request MUST provide exactly one of `record_id` or `lineage_id`. Providing both or neither MUST return `INVALID_REQUEST`.
2. **Resolution.** Resolve an exact `record_id` to that revision, including
   superseded or expired history, subject to authorization. Resolve
   `lineage_id` only to the actual latest revision, which MUST be active
   unless it is expired and `include_expired: true`. If the head is
   unavailable, return `NOT_FOUND`. Never fall back to an earlier revision.
3. **History.** With `include_lineage_summary: true`, return only authorized,
   non-forgotten entries as `{record_id, version, status, created_at}` in
   version order. Apply the same single grant to each entry.
4. **References in all reads.** Independently check each `supersedes`,
   `superseded_by`, provenance or evidence reference, graph node and link
   before disclosure in `get`, `search` or `explain`. Omit inaccessible
   references from summaries and views without counts or placeholders.
   If an intact record would expose a restricted reference, withhold it
   or use an authorized client-mediated disclosure (Section 6). Never
   alter an authenticated field to redact a record. The Principal may
   see the opaque identity of a tombstone to verify lineage.

#### JSON Request Example (`get`)

```json
{
  "operation": "get",
  "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "include_lineage_summary": true
}
```

#### JSON Response Example (`get`)

```json
{
  "record": {
    "schema_version": "ams.record/0.1",
    "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
    "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "version": 2,
    "owner_id": "usr_7f9a2c41",
    "namespace": "ns_8a1f4c9d",
    "service_level": "connected_share",
    "status": "active",
    "created_at": "2026-12-27T07:45:00Z",
    "effective_at": "2026-12-27T07:44:12Z",
    "expires_at": null,
    "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "superseded_by": null,
    "content_hash": "sha256:350a24bc81b14ced7c723f54f424400cd670a91a292d9e4edf2f4761f370b0e2",
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "actor_opaque_01",
      "observed_at": "2026-12-27T07:44:12Z",
      "supersession_reason": "correction"
    },
    "payload": null,
    "sealed_payload": {
      "alg": "AES-256-GCM",
      "key_id": "key_01",
      "nonce": "AAAAAAAAAAAAAAAC",
      "aad_version": "ams.aad/0.1",
      "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
      "ciphertext": "slNFFNov-OubfU50ESSZ6eh0UPLCi3zb7wk3VxS1L6beAbimVQ1NxGqug0S8QedvDNVCcjvgKfuc5aTZpDC-"
    }
  },
  "lineage_summary": [
    {
      "record_id": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
      "version": 1,
      "status": "superseded",
      "created_at": "2026-12-27T07:40:01Z"
    },
    {
      "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
      "version": 2,
      "status": "active",
      "created_at": "2026-12-27T07:45:00Z"
    }
  ]
}
```

---

### 3.5 `update`

Replaces an active `MemoryRecord` by creating an immutable superseding revision in the same `lineage_id`.

#### Normative Semantics

1. **Replacement.** The Principal MUST supply `target_record_id`,
   `expected_version` and a complete replacement `record` as in Section 3.2.
   Keep `owner_id`, `namespace` and `lineage_id` unchanged. Before encryption
   or Assist authorization, select or reserve a fresh `record.record_id`,
   set `version = expected_version + 1` and `supersedes = target_record_id`,
   and include a valid `provenance.supersession_reason`. Reject partial
   patches. Apply Sections 2.2.1, 3.1 and 4.2 to the replacement.
2. **Transitions.** Changing `service_level` requires explicit Principal
   approval, `supersession_reason: "service_level_change"` and client-side
   re-encryption of only the selected records under Section 6.7. A new
   Assist revision requires advance `ingest` authorization. A new Sealed
   or Share revision MUST reach the Store only as ciphertext.
3. **Conditional commit.** Atomically check that the target is the active,
   unexpired head at `expected_version`, the replacement ID is unused and
   deletion and authorization state still permit the write. Commit the
   Section 2.4 transition, dependencies and any receipt as one operation.
   Reject inaccessible or forgotten targets per Section 3.1. For an
   accessible stale, mismatched or expired target return
   `CONFLICT_STALE_VERSION`. Of two otherwise valid distinct updates of
   the same head, exactly one MUST succeed.
4. **Visibility.** Invalidate or update indexes and caches at commit so
   default search cannot serve superseded content. On leaving Assist,
   block incompatible derivatives immediately and propagate their removal
   under Section 4. Report prior Assist copies that remain accessible
   under their original profile. The Principal may `forget` prior revisions.
   Return the new `record` and `superseded_record_id`.

#### JSON Request Example (`update`)

```json
{
  "operation": "update",
  "idempotency_key": "idem_20261227_002",
  "target_record_id": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "expected_version": 1,
  "record": {
    "schema_version": "ams.record/0.1",
    "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
    "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "version": 2,
    "owner_id": "usr_7f9a2c41",
    "namespace": "ns_8a1f4c9d",
    "service_level": "connected_share",
    "effective_at": "2026-12-27T07:44:12Z",
    "expires_at": null,
    "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "actor_opaque_01",
      "observed_at": "2026-12-27T07:44:12Z",
      "supersession_reason": "correction"
    },
    "payload": null,
    "sealed_payload": {
      "alg": "AES-256-GCM",
      "key_id": "key_01",
      "nonce": "AAAAAAAAAAAAAAAC",
      "aad_version": "ams.aad/0.1",
      "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
      "ciphertext": "slNFFNov-OubfU50ESSZ6eh0UPLCi3zb7wk3VxS1L6beAbimVQ1NxGqug0S8QedvDNVCcjvgKfuc5aTZpDC-"
    }
  }
}
```

#### JSON Response Example (`update`)

```json
{
  "superseded_record_id": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "record": {
    "schema_version": "ams.record/0.1",
    "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
    "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "version": 2,
    "owner_id": "usr_7f9a2c41",
    "namespace": "ns_8a1f4c9d",
    "service_level": "connected_share",
    "status": "active",
    "created_at": "2026-12-27T07:45:00Z",
    "effective_at": "2026-12-27T07:44:12Z",
    "expires_at": null,
    "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "superseded_by": null,
    "content_hash": "sha256:350a24bc81b14ced7c723f54f424400cd670a91a292d9e4edf2f4761f370b0e2",
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "actor_opaque_01",
      "observed_at": "2026-12-27T07:44:12Z",
      "supersession_reason": "correction"
    },
    "payload": null,
    "sealed_payload": {
      "alg": "AES-256-GCM",
      "key_id": "key_01",
      "nonce": "AAAAAAAAAAAAAAAC",
      "aad_version": "ams.aad/0.1",
      "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
      "ciphertext": "slNFFNov-OubfU50ESSZ6eh0UPLCi3zb7wk3VxS1L6beAbimVQ1NxGqug0S8QedvDNVCcjvgKfuc5aTZpDC-"
    }
  }
}
```

### 3.6 `explain`

`explain(record_id)` returns authorized provenance, supersession and
derivation links and applicable grant and exposure references. Apply
Sections 3.1 and 3.4 to every node and edge. Only the owning Principal
may inspect the full audit trail. A grantee MUST have `explain` permission
and may see only events for that recipient, grant and authorized scope.
Omit unrelated recipients, grants and event metadata. Compute content-based
explanations for Sealed and Share on an authorized client only.

For a forgotten record, only the Principal may request
`explain(record_id, mode="deletion")`. Return minimal tombstone information
and the Section 4.8 report, never content. Other lookups return `NOT_FOUND`.

## 4. Forget and Derived Data Propagation

### 4.1. Scope and semantics

`forget(request_id, record_id)` requires the authenticated owning Principal
and a stable client-selected request ID. It targets that exact revision
and its transitive contributions within the provider's control. Unrelated
history is outside the request. To forget a whole lineage, target every
surviving revision. The Store MUST return the Section 4.8 report. When a
target is governed by an active `LegalHold` or an unexpired mandatory
retention policy (`retention_class`), Section 12.6 requires immediate
operational suppression and transitions the conflict to `conflict_pending`
for legal review rather than premature destruction or false completion.

An implementation MUST distinguish between the following outcomes:

- **Logical deletion** — the record is no longer available through ordinary access paths.
- **Physical deletion** — the stored representation has been removed from the applicable storage system.
- **Cryptographic erasure** — the stored representation has been rendered inaccessible through destruction of the cryptographic material required to decrypt it.

An implementation MUST NOT report physical deletion or cryptographic erasure solely because logical deletion has occurred.

The scope of `forget` MUST include provider-controlled storage, processing systems, and subprocessors that retain data on behalf of the provider. Independently controlled recipients of previously disclosed data are subject to Section 4.7.

### 4.2. Derivation tracking

An implementation that creates derived data MUST maintain sufficient information to identify the source records contributing to that data, directly or transitively.

Derived data includes, where applicable:

- Derived `MemoryRecord` instances.
- Summaries, extracted facts, and inferred attributes.
- Embeddings and other content-derived vector representations.
- Search indexes and materialized views.
- Cached content and cached retrieval results.
- Persistent agent context and generated memory artifacts.
- Provider-controlled training datasets.

Every derived revision, including historical versions, MUST have durable
`derived_from` links to its direct source revision IDs, or equivalent
dependency information sufficient to reconstruct those links. Commit the
mapping with the artifact and preserve it through import, export, backup
and recovery. This includes sources carried forward into a replacement.
A `supersedes` link describes sequence and alone establishes no dependency.
Record-level derivation metadata is mandatory even when `evidence_refs`
is absent. Track idempotency response bodies, queued Share deliveries,
local indexes and downstream copies under the same rule.

In Sealed and Share, an authorized user-controlled client MAY maintain
encrypted mappings and perform propagation. Implementations MUST NOT
disclose protected relationships to the Store. If exact dependencies
cannot be resolved, block the entire potentially affected set until
independence or removal can be verified. Report outstanding actions
under Section 4.8.

### 4.3. Propagation rules

Before acknowledging logical deletion, atomically persist the deletion
state (Section 4.4), invalidate disclosure authority and block the target
and all potentially affected derivatives, including prior versions.
Enforce the block on exact-ID reads, history, search, explanation,
export, replay, delivery and all further processing. Only the Principal's
content-free deletion view remains available. Propagation MUST apply
transitively. Reporting failure MUST NOT restore access.

| Data category | Required action |
|---|---|
| Target record | Delete or cryptographically erase the stored content. |
| Derived record with a single source | Delete or cryptographically erase the derived record. |
| Derived record with multiple sources | Erase each affected revision. A clean replacement may be created under the rules below. |
| Summary or extracted fact | Regenerate without the forgotten source or delete the artifact. |
| Embedding | Delete the affected vector or regenerate it exclusively from remaining sources. |
| Search index or materialized view | Remove affected entries or rebuild the affected portion. |
| Cache | Immediately invalidate entries, including retry responses, then delete or cryptographically erase them. |
| Persistent agent context | Remove affected content or reconstruct the context from remaining sources. |
| Training dataset | Remove affected examples from provider-controlled datasets and prevent their use in subsequent training runs. |

For every affected `MemoryRecord`, the implementation MUST tombstone and
delete or cryptographically erase the contaminated revision and propagate
to its descendants. Marking it `superseded`, removing a provenance link or
applying an ordinary `update` is insufficient. If A and B produced D1 and
D1 produced E, `forget(A)` blocks D1 and E immediately, even if D1 was
already superseded. Erase contaminated copies before publishing a
replacement. A new D2 based solely on B requires a fresh `record_id`,
Principal-authorized `add` and new dependency links. D1 MUST remain
unavailable by exact ID and through every restoration path.

All recomputation MUST use only independently verified remaining sources
and satisfy Sections 5 and 6. If authorization or independence is
uncertain, keep the artifact blocked and remove it. A failure to remove
it MUST be reported. `recomputed` requires verified removal of the old
contribution, including cached and historical copies.

#### 4.3.1. Concurrent operations

An implementation MUST prevent concurrent writes, delayed processing jobs, replication, and index rebuilds from reintroducing forgotten content through stale versions of the record.

An implementation MAY use version checks, deletion epochs, transactional invalidation, or equivalent mechanisms.

Every in-flight operation MUST revalidate source revisions, deletion state and authority immediately before disclosure or commit. A concurrent deletion MUST prevent a stale commit. This includes imports, background work and client synchronization.

### 4.4. Tombstones

The Store MUST maintain durable, authenticated deletion and revocation
history independent of any rollback of the protected data. For each
`(source_store_id, owner_id)`, advance a monotonic integer `deletion_epoch`
on every deletion or revocation. A tombstone replaces one revision.
Each tombstone MUST contain the following fields.

| Field | Description |
|---|---|
| `source_store_id`, `owner_id` | Opaque issuing Store and Principal identifiers. |
| `record_id`, `lineage_id`, `version` | Original opaque revision and lineage IDs and positive revision number. |
| `deleted_at` | UTC time when logical deletion became effective. |
| `deletion_version` | Issuing Store's epoch for this deletion. |
| `request_id` | Associated `forget` request ID, including for transitive deletion. |

A tombstone MUST NOT include content, ciphertext, hashes of content,
tokens, provenance, embeddings or summaries. Deletion wins for the same
identity regardless of timestamps or higher incoming revision numbers.
Keep the minimum identity and ordering information required by Section 2.4.

A Store MUST reject stale writes and MUST NOT reuse deleted IDs. It MAY
compact history only if equivalent protection survives every supported
path, including old exports, replication, offline sync, delayed retries,
reindexing and backup restoration. A fresh, explicitly authorized `add`
of independently provided content gets new IDs. Import and recovery
MUST NOT simulate such an `add`.

### 4.5. Cryptographic erasure

An implementation MAY use cryptographic erasure to satisfy a deletion requirement when all of the following conditions hold:

1. The affected content is encrypted at rest.
2. The cryptographic material required to decrypt the affected content is independently destructible or can be made independently inaccessible.
3. All provider-controlled copies of the required cryptographic material, including recoverable and wrapped copies, are destroyed or rendered inaccessible.
4. Remaining keys and recovery mechanisms cannot decrypt the affected content.
5. Any independently accessible plaintext copies and derived artifacts are handled according to Section 4.3.

An implementation using a shared encryption key MUST NOT claim cryptographic erasure of an individual record while the same key remains available to decrypt that record.

Key rotation alone MUST NOT be reported as cryptographic erasure.

Per-record DEKs under Section 11 satisfy condition 2 (independent destructibility per revision); however, claiming `crypto_erased` for a revision or for `backups` still requires satisfying conditions 3–4 across every copy of `wrapped_dek` and every KEK or recovery slot capable of unwrapping it (Section 11.7).

An implementation MUST distinguish between provider-side erasure and erasure of copies held by user-controlled devices or external recipients.

### 4.6. Backups and recovery

An implementation MAY defer physical deletion from immutable backups until their scheduled expiration if all of the following conditions hold:

- The backup is unavailable to ordinary application and retrieval operations.
- The implementation maintains deletion state sufficient to enforce the original `forget` request during restoration.
- Restored data is subject to deletion propagation before becoming available to ordinary operations.
- The applicable backup retention period is disclosed.

Deferred backup deletion MUST be reported separately from completed deletion.

Apply the current deletion and revocation history under Section 7.2 before
opening any restored state to reads, jobs, grants or indexing. Quarantine
the affected scope if freshness cannot be established. A backup's own
history cannot establish freshness.

An implementation MUST NOT report that all stored copies have been erased while recoverable backup copies remain.

If cryptographic erasure satisfies Section 4.5 for the affected backup content, the implementation MAY report that content as cryptographically erased.

### 4.7. Previously disclosed data and trained models

A `forget` request MUST invalidate any active authorization to disclose the forgotten record or its affected derivatives.

For previously disclosed data, an implementation MUST distinguish among:

- Copies controlled by the provider.
- Copies controlled by subprocessors acting on behalf of the provider.
- Copies controlled independently by external recipients.

Where a recipient supports a deletion request mechanism and the provider is authorized to use it, the implementation SHOULD submit a deletion request and record its outcome.

The implementation MUST NOT report deletion by an independent recipient without confirmation from that recipient.

Removal of training examples from a dataset MUST NOT be represented as removal of their influence from previously trained model parameters.

If a forgotten record has been used in training, the implementation MUST report whether the affected model parameters have been addressed, remain unaffected by the deletion process, or cannot be assessed.

AMS v0.1 does not require a particular machine unlearning technique.

### 4.8. Propagation report

This section is the sole definition of the propagation report, its
dispositions and aggregate statuses across all bindings and tests.
Every accepted `forget` MUST return a machine-readable report, including
during asynchronous processing. The owning Principal can poll
`get_forget_report(request_id)` for the latest report in exactly the same
format. Unknown or unauthorized request IDs MUST yield `NOT_FOUND`.

The report MUST contain the following fields:

| Field | Required | Description |
|---|---|---|
| `request_id` | Yes | Stable identifier for the deletion request. |
| `record_id` | Yes | Identifier of the target record. |
| `status` | Yes | Aggregate request status. |
| `requested_at` | Yes | Time at which the request was received. |
| `effective_at` | Conditional | Required once logical deletion is effective, absent otherwise. |
| `updated_at` | Yes | Time of the latest report update. |
| `results` | Yes | Nonempty array of category results. |
| `limitations` | Yes | Array of known limitations, including independent copies. Use `[]` if none. |

Each `results[]` entry MUST contain `category` and `disposition`.
Include `primary_record` and every applicable category, including
`derived_records`, `summaries`, `embeddings`, `search_indexes`, `caches`,
`agent_context`, `training_datasets`, `deliveries` and `backups`.
Include subprocessors. Account for every controlled copy. If holders or
outcomes differ, split the category into separate entries with opaque
`holder` and `set_id` identifying each group. An unassessed category MUST
be reported as `unverified`. Optional `artifacts[]` within a result may
detail individual `artifact_id` values and MUST agree with the parent
disposition. Omitting detail MUST NOT hide unfinished work.

Each `limitations[]` entry MUST identify the `category` and `reason`.
Include `recipient_id` and `disposition` for independent recipients where
applicable. The following dispositions are the complete vocabulary.

| Disposition | Meaning |
|---|---|
| `deleted` | The applicable stored representation has been removed. |
| `crypto_erased` | The requirements of Section 4.5 have been satisfied. |
| `recomputed` | The artifact has been regenerated without the forgotten contribution. |
| `invalidated` | Access has been blocked, but final removal remains outstanding. |
| `pending` | Processing has not completed. |
| `deferred` | Removal is scheduled under a disclosed retention policy. |
| `failed` | The required action could not be completed. |
| `not_applicable` | The implementation has established that the category is unaffected or absent. |
| `unverified` | The outcome cannot be independently established by the reporting implementation. |
| `conflict_pending` | Operational access is immediately blocked/quarantined, but destruction is paused pending legal or compliance review of a conflicting legal hold or mandatory retention policy (Section 12.6). |

Each `deferred` result MUST include `deadline` or a bounded `retention_policy_ref`. Each `failed` or `unverified` result MUST include a machine-readable `reason_code`. Each `conflict_pending` result MUST include a machine-readable `reason_code` (such as `legal_hold_conflict` or `retention_policy_conflict`) and an opaque `conflict_review_id`. `invalidated` is temporary. Replace it only after verifying the next disposition.

Implementations MAY include affected object counts, retry information, and references to supporting evidence.

#### 4.8.1. Aggregate status

| Status | Meaning |
|---|---|
| `accepted` | The request has been accepted and logical deletion is effective. |
| `in_progress` | Propagation is underway. |
| `completed` | All applicable provider-controlled actions have reached a successful final disposition. |
| `partial` | Logical deletion is effective, but one or more required actions have failed, are deferred, or cannot be verified. |
| `conflict_pending` | Operational access is blocked/quarantined, and one or more targets are paused awaiting legal or compliance review of a legal hold or retention conflict (Section 12.6). |
| `failed` | The implementation could not establish logical deletion of the target record. |

An implementation MUST NOT report `completed` while a required provider-controlled action remains `pending`, `invalidated`, `deferred`, `failed`, `unverified`, or `conflict_pending`.

Determine the status in this order. Failure to establish logical access
blocking yields `failed`. Once operational access is blocked, any
controlled `conflict_pending` result yields `conflict_pending`. Otherwise,
any controlled `failed`, `deferred` or `unverified` result yields `partial`.
Otherwise, if work is `pending` or `invalidated`, use `accepted` until
propagation starts and `in_progress` thereafter. Use `completed` only when
all controlled actions are final (`deleted`, `crypto_erased`, `recomputed`
or verified `not_applicable`) and the target itself is `deleted` or
`crypto_erased`.

Independently controlled copies MAY remain outside the aggregate completion scope, provided that their disposition is explicitly reported in `limitations`.

A `completed` report MUST NOT imply that previously disclosed information has been removed from all external systems.

#### 4.8.2. Example

```json
{
  "request_id": "fgt_01JABC",
  "record_id": "mem_01JXYZ",
  "status": "partial",
  "requested_at": "2026-01-15T10:00:00Z",
  "effective_at": "2026-01-15T10:00:01Z",
  "updated_at": "2026-01-15T10:00:08Z",
  "results": [
    {
      "category": "primary_record",
      "disposition": "crypto_erased"
    },
    {
      "category": "derived_records",
      "disposition": "deleted",
      "count": 3
    },
    {
      "category": "summaries",
      "disposition": "recomputed",
      "count": 1
    },
    {
      "category": "embeddings",
      "disposition": "not_applicable"
    },
    {
      "category": "search_indexes",
      "disposition": "deleted"
    },
    {
      "category": "backups",
      "disposition": "deferred",
      "deadline": "2026-02-14T10:00:00Z"
    }
  ],
  "limitations": [
    {
      "category": "external_recipient",
      "recipient_id": "rcp_01JKLM",
      "disposition": "unverified",
      "reason": "recipient_confirmation_unavailable"
    }
  ]
}
```

### 4.9. Partial failure and retry

A propagation failure MUST NOT restore access to a logically deleted record.

An implementation MUST preserve sufficient deletion state to retry outstanding provider-controlled actions without restoring forgotten content.

Transient failures SHOULD be retried automatically. Persistent failures MUST remain visible in the propagation report.

Repeated submission of the same `request_id` and target by the Principal MUST return the current report without repeating completed work. Reuse for another target MUST return `IDEMPOTENCY_CONFLICT`.

The deletion view of `explain` (Section 3.6) MUST expose the same current report to the Principal without disclosing forgotten content.

---

## 5. Disclosure Grants and Exposure Events

### 5.1. Authorization model

The following rules are cumulative. Every implementation, including a
client, host, plugin, worker or storage binding, MUST authenticate the
actor and any delegation chain and enforce this table. Deny by default.
A session, prompt, opt-in, profile choice, API token or past success alone
confers no authority. An agent acting under delegation MUST NOT use the
Principal's session as its own authority.

| Operation | Required authority |
|---|---|
| `add`, `update`, `forget`, `import`, `export`, profile or opt-in changes | Authenticated owning Principal. Profile changes require explicit approval of the selected revisions. |
| `issue_grant`, `get_grant`, `revoke_grant`, `get_forget_report`, deletion view, full audit history, and key-lifecycle operations (`rewrap_dek`, `enroll_key_slot`, `rotate_key_slot`, `revoke_key_slot`, Section 11) | Authenticated owning Principal only. |
| `get`, `search`, `explain` | Owning Principal for own reads. Each delegated read requires one active grant naming the operation, recipient, purpose, execution and complete scope with `share: true` for independent disclosure. |
| Disclosure to another recipient | One such grant with `share: true` and the requested read or `disclose` operation, subject to Section 6. |
| Any provider plaintext access, including ingest, retrieval, indexing, export and background work | `connected_assist` for the affected revisions, active recorded Principal opt-in and **one** active grant naming the processor and every operation with `assist: true`. This applies even to a Principal-initiated request. |
| Provider embedding generation or use | Same Assist conditions plus `embed` in `operations` and `constraints.embedding_allowed: true` on that grant. |
| Retaining an additional copy or derivative | Applicable processing or disclosure authority plus `persistent: true` and a bounded retention deadline on the same grant. |
| Later execution context or provider training | Same grant must additionally enable `future` for later executions and `training` with `train` for training or fine-tuning, as applicable. |

A grant authorizes reading, disclosure or Assist processing only. All
required grant permissions for the entire request MUST coexist on one
grant. For example, sending Assist output to an independent recipient
requires both `assist` and `share` on the same grant. Principal authority
for a mutation is a separate prerequisite. A service may propose a new
memory, but only a Principal-authorized write can commit it. For an
`organization` Principal (Section 12.1), Principal authority is exercised
solely through authenticated human/administrative representatives holding
an active `OrgMembership` and `OrgRole` covering the operation and target
OU/scope (Sections 12.2–12.3); a `DisclosureGrant` STILL MUST NOT authorize
organizational mutations, and an agent MUST NOT use a member's or admin's
session as its own Principal authority.

### 5.2. DisclosureGrant

A `DisclosureGrant` MUST contain the following fields:

| Field | Required | Description |
|---|---|---|
| `grant_id` | Yes | Unique, stable identifier. |
| `grantor_id` | Yes | Authenticated owning Principal (`individual` or `organization`) in v0.1. |
| `subject_id` | Yes | Memory owner Principal (`individual` or `organization`), equal to `grantor_id` in v0.1. |
| `recipient_id` | Yes | Designated recipient Principal (`individual`, `organization`, or processing service). Covers personal-to-org, org-to-org, and org-to-individual sharing uniformly (Section 12.2). |
| `processor_id` | Conditional | Authorized provider service, required when `assist` is enabled. |
| `recipient_key_id`, `recipient_key_version` | Conditional | Opaque key identifier and positive version pinned for every Share relay (Section 6.4). |
| `scope` | Yes | `record_ids` is a nonempty list of unique exact revision IDs. `membership` MUST be `snapshot`. See Section 5.4. |
| `operations` | Yes | Nonempty list of authorized operations (Section 5.2.1). |
| `permissions` | Yes | Explicit permission values defined in Section 5.3. |
| `purpose` | Yes | Declared purpose of the authorization. |
| `issued_at` | Yes | Time of issuance. |
| `expires_at` | Yes | Time after which the grant is invalid. |
| `revoked_at` | No | Time at which revocation became effective. |
| `constraints` | Yes | Enforceable conditions, including `execution_id` for the initial bounded context, optional boolean `embedding_allowed` (default false) and `retention_until` (UTC deadline required for `persistent`). |
| `consent_ref` | Yes | Reference to evidence of authorization by the grantor. |

The implementation MUST authenticate the grantor and establish the grantor's authority over the specified scope.

The `recipient_id` MUST identify a recipient with sufficient precision to enforce the authorization. An implementation MUST NOT interpret an unspecified recipient as authorization for arbitrary third parties.

The approved grant, including every operation, constraint and key binding,
MUST be immutable. Revocation, expiration, activation and consumption are
enforcement state. `revoked_at` reflects that state. Changing permissions,
scope, key or validity requires a new grant ID and new approval.

#### 5.2.1 Grant operations and issuance

Requests use `operation` plus the following parameters. The Store MUST
authenticate the owning Principal on each call.

| Operation | Input | Response and effect |
|---|---|---|
| `issue_grant` | `grant` with all applicable Section 5.2 fields except Store-assigned `grant_id`, `issued_at` and revocation state | Validate ownership, approval evidence, profile, scope and constraints. Return the issued `grant` and `state`. |
| `get_grant` | `grant_id` | Return `grant` and current `state` including any revocation or consumption. |
| `revoke_grant` | `grant_id` | Durably invalidate the grant and record `revoked_at` and the revocation epoch before success. Return `grant` and `state`. Repeats return the same revocation. |

`state` is `active`, `inactive`, `expired`, `exhausted` or `revoked`.
Only `active` is usable and every use requires Section 5.4 evaluation.
Return `NOT_FOUND` for absent or unauthorized grant IDs. Imported grants
remain inactive or terminal under Section 7.

Allowed `operations` are `get`, `search`, `explain`, `disclose`, `ingest`,
`export`, `index`, `extract`, `summarize`, `classify`, `infer`, `rerank`,
`embed` and `train`. Each processing step MUST be explicitly listed.
`ingest` covers provider handling of the proposed Assist plaintext during
a Principal's `add`, `update` or `import`, including its write response.
`export` covers Assist processing within a Principal's export. Neither
operation delegates the underlying mutation or export.

For new Assist revisions, reserve the proposed IDs (including client-chosen
IDs) for the Principal, namespace and target profile before issuance.
The Principal MAY issue a grant naming those IDs before upload. Only
`ingest` may act on a reservation. Bind it to the pending write and consume
it atomically with registration. Reject mismatches, reuse, expired
reservations and unapproved uploads. The snapshot cannot expand to any
other new record. Imported Assist data requires independent authorization
at the destination before plaintext transfer.

### 5.3. Independent permissions

AMS defines five independently authorized permission dimensions.

| Permission | Authorized capability |
|---|---|
| `share` | Release permitted memory content to the designated recipient. |
| `assist` | Perform provider-side content-aware processing for the declared purpose. |
| `training` | Use permitted content for model training or fine-tuning. |
| `persistent` | Retain an additional content-bearing copy or derived artifact beyond the authorized execution context. |
| `future` | Exercise the grant in subsequent execution contexts without obtaining a new grant. |

All five booleans MUST be explicit. Missing values never authorize an action. Reject incomplete grants.

Granting one permission MUST NOT implicitly enable another.

An implementation MUST obtain an affirmative authorization for each enabled permission. A user interface MAY collect multiple permissions in one interaction if each permission is separately identifiable and independently selectable.

An implementation MUST NOT condition ordinary storage or retrieval on authorization for training.

#### 5.3.1. Share

The `share` permission authorizes disclosure to the specified recipient within the granted scope.

It MUST NOT independently authorize:

- Provider-side semantic analysis.
- Provider-side embedding generation.
- Training or fine-tuning.
- Persistent recipient-side retention under the provider's control.
- Repeated disclosure in future execution contexts.

A provider MUST distinguish between restrictions it enforces and restrictions communicated to an independently controlled recipient.

#### 5.3.2. Assist

The `assist` permission authorizes provider-side content-aware processing within the declared purpose and scope.

Examples include semantic retrieval, summarization, classification, and embedding generation where permitted by the active profile.

The `assist` permission MUST NOT independently authorize disclosure to an additional independent recipient, training, persistent retention of generated artifacts, or future processing.

Provider-controlled subprocessors MAY participate in authorized processing if they are within the disclosed processing boundary and subject to equivalent restrictions.

#### 5.3.3. Training

The `training` permission MUST be separately authorized before memory content is used for model training or fine-tuning.

Training authorization MUST specify the applicable purpose and recipient or processing domain.

Training MUST NOT be inferred from `share`, `assist`, `persistent`, or `future`.

Before obtaining training authorization, an implementation MUST disclose any limitations on removing the influence of training data from previously trained model parameters.

Training that requires additional persistent copies or subsequent execution contexts MUST also satisfy the corresponding permission requirements.

#### 5.3.4. Persistent retention

The `persistent` permission authorizes retention beyond the execution context for which access was initially granted.

The grant MUST specify `constraints.retention_until` when `persistent` is enabled. End retention at that deadline or loss of authorization, whichever occurs first.

Without `persistent`, an implementation MUST remove or render inaccessible temporary content-bearing artifacts when the authorized execution context ends.

This requirement applies to temporary embeddings, intermediate summaries, model input caches, and other content-bearing processing artifacts.

The Principal's original `MemoryRecord` is kept under ordinary storage authorization. This exception covers only that record. All provider plaintext handling still requires Section 5.1 authorization. Additional stored results, including derived revisions, require `persistent`.

#### 5.3.5. Future access

The `future` permission authorizes subsequent use of a grant within its remaining validity period.

Without `future`, a grant MUST be bound to a single execution context and MUST NOT be reused in another execution context.

An execution context MUST have an identifiable boundary, such as a single agent invocation, explicitly initiated workflow, or bounded interactive session.

An implementation MUST prevent an execution context from being extended indefinitely to avoid obtaining renewed authorization.

The `future` permission MUST NOT expand record scope or authorize retention.

### 5.4. Scope evaluation

1. Authenticate the actor, Principal, intended recipient and processor as
   applicable. Establish the requested operation, purpose, profile,
   execution context and target revisions. Reject operations prohibited
   by the profile before considering grants.
2. When a grant is required, select exactly one `grant_id` for the entire
   request. Validate the issuer, consent, identity bindings, execution,
   active state, time (`issued_at <= now < expires_at`), revocation,
   consumption, operations, permissions and all constraints. When the
   subject or grantor is an `organization` Principal with active
   organizational Access Policies (Section 12.8.2), evaluate all applicable
   Access Policy conditions (such as verified IP allowlist, VPN/private-
   network attestation, and device posture) conjunctively with that single
   grant; policies only restrict and MUST NEVER expand scope, combine
   grants, or substitute for a grant. Unknown, unsupported or unenforceable
   security conditions or mandatory policy rules — or missing required
   verified context — MUST deny access, including during import,
   negotiation and plugin execution.
3. Scope is record-level only. Resolve any selection into explicit IDs
   at issuance, subject to the reservation rule in Section 5.2.1. Reject
   field restrictions (including `scope.fields`), dynamic selectors and
   implicit access to future revisions. An authorized client MAY project
   fields locally after authorization. Projection confers no authority.
4. Validate every targeted revision and the complete transitive source
   set of every derived input under that same grant before use. Never
   combine grants, even for the same recipient, purpose or session.
   Deny a composite request if any part is uncovered. For an unqualified
   search form the eligible set under this one grant before generating
   candidates (Section 3.3). Any new derivation must use only eligible
   inputs.
5. Recheck all conditions, including current opt-in, active organizational
   policies (Section 12.8), key status, expiration and deletion state, at
   admission, job start, pagination, idempotent replay, and immediately
   before each release or durable commit. Serialize consumption against
   competing uses. If any check fails or current state is unavailable,
   stop, suppress output and discard uncommitted results. Return
   `GRANT_DENIED` (or `POLICY_DENIED` where authorized to distinguish
   policy failures) unless the existence-hiding rule in Section 3.1
   applies.

### 5.5. Example DisclosureGrant

```json
{
  "grant_id": "grt_01JABC",
  "grantor_id": "usr_01J001",
  "subject_id": "usr_01J001",
  "recipient_id": "svc_01J002",
  "scope": {
    "record_ids": [
      "mem_01JXYZ",
      "mem_01JXY2"
    ],
    "membership": "snapshot"
  },
  "permissions": {
    "share": false,
    "assist": true,
    "training": false,
    "persistent": false,
    "future": false
  },
  "purpose": "summarize_selected_records",
  "issued_at": "2026-01-15T10:00:00Z",
  "expires_at": "2026-01-15T10:15:00Z",
  "constraints": {
    "execution_id": "run_01J003",
    "embedding_allowed": false
  },
  "consent_ref": "cns_01J004",
  "processor_id": "svc_01J002",
  "operations": [
    "summarize"
  ]
}
```

### 5.6. Expiration and revocation

A grant MUST be invalid at or after `expires_at`.

An authorized grantor MUST be able to revoke an active grant before expiration.

Once revocation becomes effective, the implementation MUST:

1. Reject new operations relying on the revoked grant.
2. Invalidate outstanding access capabilities derived exclusively from that grant.
3. Prevent queued operations from beginning under that grant.
4. Prevent in-flight operations from making further disclosures or committing new persistent artifacts under that grant.
5. Initiate removal of retained artifacts whose continued retention depends exclusively on the revoked grant.

Expiration MUST have the same effect on subsequent authorization as revocation.

Withdrawal of Principal opt-in MUST stop affected Assist processing,
queued jobs, disclosure and retention in the same way. Record all
revocations in the history defined in Sections 4.4 and 7.1. Neither a
retry nor an old cursor can bypass a withdrawal.

An implementation MUST revalidate authorization at disclosure and persistent commit boundaries.

An implementation using distributed authorization caches MUST provide a mechanism to invalidate stale authorization state or fail closed when current authorization cannot be established.

Revocation MUST NOT be represented as retroactive prevention of a disclosure that has already occurred.

Revocation does not itself require deletion of the original `MemoryRecord`. Deletion of the original record is governed by Section 4.

### 5.7. ExposureEvent

An `ExposureEvent` records an authorization decision or an actual exposure of protected content.

Before each disclosure, non-Principal read or provider plaintext execution,
the enforcing component MUST durably append an `authorized` attempt and
revalidate Section 5.4 before proceeding. Failure to persist the attempt
MUST prevent the action. Append a distinct outcome event with the same
`attempt_id` and a fresh `event_id`. Preserve both entries. Retries that
can cause another exposure require a new attempt. Protect these records
under Section 5.8.

An implementation SHOULD record denied attempts.

An event MAY cover a batch of records if the implementation can identify the affected scope and all records share the same authorization decision, recipient, purpose, and outcome.

An `ExposureEvent` MUST contain the following fields:

| Field | Required | Description |
|---|---|---|
| `event_id` | Yes | Unique event identifier. |
| `attempt_id` | Yes | Stable correlation identifier for one attempt and its outcome. |
| `occurred_at` | Yes | Time of the recorded action. |
| `subject_id` | Yes | Applicable memory owner or authorization domain. |
| `grant_id` | Conditional | Grant relied upon, if any. |
| `actor_id` | Yes | Principal or service initiating the action. |
| `recipient_id` | Yes | Recipient or processing service. |
| `action` | Yes | Operation that was attempted or performed. |
| `scope_ref` | Yes | Reference to the affected scope. |
| `purpose` | Yes | Purpose asserted for the operation. |
| `profile` | Yes | Active AMS profile. |
| `outcome` | Yes | Recorded result. |
| `execution_id` | Conditional | Execution context, when applicable. |
| `reason_code` | Conditional | Machine-readable reason for a denial or failure. |

The following outcomes are defined:

- `authorized`
- `disclosed`
- `processed`
- `denied`
- `failed`
- `unknown`

An `authorized` event MUST NOT be interpreted as evidence that disclosure occurred.

If an implementation cannot establish whether a disclosure completed, it MUST record the outcome as `unknown` rather than `failed`.

On recovery reconcile incomplete attempts. Append `unknown` when completion is uncertain and keep that uncertainty visible. Any later evidence MUST be appended without changing earlier entries.

### 5.8. Event integrity and minimization

An implementation MUST protect exposure events against unauthorized modification and deletion.

An implementation MUST NOT include memory content, embeddings, decrypted payloads, access tokens, or cryptographic keys in exposure events.

Scope references and identifiers MUST comply with the metadata restrictions of the active profile.

A Sealed or Share implementation MUST NOT require a provider-readable exposure log that reveals protected memory content or semantic relationships. It MAY maintain an encrypted event log accessible to authorized user-controlled clients.

An implementation MUST define and disclose its event retention policy.

When a record is forgotten, retained exposure events MUST NOT provide a means to reconstruct the forgotten content. The implementation MAY retain minimal audit identifiers according to its disclosed retention policy.

The `explain` operation MUST expose applicable grants, outcomes, recipients and limitations within the visibility rules of Section 3.6.

### 5.9. Example ExposureEvent

This outcome follows a durable `authorized` attempt with the same `attempt_id`.

```json
{
  "event_id": "exp_01J005",
  "occurred_at": "2026-01-15T10:01:12Z",
  "subject_id": "usr_01J001",
  "grant_id": "grt_01JABC",
  "actor_id": "svc_01J002",
  "recipient_id": "svc_01J002",
  "action": "summarize",
  "scope_ref": "scp_01J007",
  "purpose": "summarize_selected_records",
  "profile": "AMS-Connected-Assist",
  "outcome": "processed",
  "execution_id": "run_01J003",
  "attempt_id": "att_01J005"
}
```

---

## 6. Conformance Profiles

### 6.1. General requirements

AMS defines three conformance profiles:

- `AMS-Sealed`
- `AMS-Connected-Share`
- `AMS-Connected-Assist`

An implementation MAY support multiple profiles.

A conformance claim MUST identify the profile, applicable service boundary, supported client types, and relevant deployment configuration.

The active profile MUST be determinable for each protected record and processing operation.

A provider MUST NOT silently transition a record to a profile that permits broader access to its content.

Profile selection and disclosure authorization are independent controls. Selecting a Connected profile MUST NOT constitute a `DisclosureGrant`.

All profiles MUST support the AMS core operations without requiring embeddings.

A conforming implementation MAY provide additional retrieval mechanisms subject to the restrictions of the active profile.

### 6.2. Profile capability matrix

This is the normative profile matrix. Each capability remains subject
to the authorization and deletion rules in Sections 4 and 5. In this
table, Assist authorization means all conditions in Section 5.1.

| Capability | AMS-Sealed | AMS-Connected-Share | AMS-Connected-Assist |
|---|---|---|---|
| `service_level` | `sealed` | `connected_share` | `connected_assist` |
| `payload` | `null` | `null` | Object |
| `sealed_payload` | Required object | Required object | `null` |
| `content_hash` input | Decoded ciphertext with tag | Decoded ciphertext with tag | `JCS(payload)` |
| Encryption at rest | Required | Required | Required |
| Provider plaintext access or decryption | Prohibited | Prohibited | Assist authorization |
| Provider recovery of content keys | Prohibited | Prohibited | Section 6.9 |
| Local processing by authorized clients | Permitted | Permitted | Permitted |
| Provider envelope and opaque token filtering | Required | Required | Required |
| Server content search, including lexical | Prohibited | Prohibited | Assist authorization |
| Independent disclosure with `share` | Client directly | Client re-encrypts, Store relays ciphertext only | Assist authorization for provider processing |
| Provider embeddings | Prohibited | Prohibited | Optional under Section 6.5.2 |
| Provider training | Prohibited | Prohibited | Assist authorization plus `training` |
| Embedding-free core operations | Required | Required | Required |

### 6.3. AMS-Sealed

AMS-Sealed is an operator-blind profile for protected memory content under the declared client and cryptographic trust assumptions.

#### 6.3.1. Required invariants

An AMS-Sealed implementation MUST satisfy all of the following:

1. Protected memory content is encrypted before it enters the provider-controlled boundary.
2. Decryption of protected memory content occurs only within an authorized user-controlled environment.
3. The provider does not possess sufficient cryptographic material to decrypt protected memory content.
4. Provider-controlled account recovery, administrative access, and service credentials cannot independently restore decryption capability.
5. Provider-side storage, logs, indexes, and backups contain no plaintext memory content.
6. The AMS core operations remain usable without provider-side plaintext access.

An implementation MAY divide an operation between the client and server.

For example, a server MAY retrieve encrypted candidate records while an authorized client performs filtering, ranking, and explanation.

A server MAY maintain opaque identifiers, ciphertext lengths, version information, and other operational metadata necessary to provide the service.

The implementation MUST document which metadata is visible to the provider.

An implementation MUST NOT claim protection of access patterns, record sizes, timing, or other observable metadata unless it provides mechanisms that specifically protect those properties.

#### 6.3.2. Prohibited behavior

An AMS-Sealed implementation MUST NOT:

- Store provider-accessible content decryption keys.
- Generate or retain provider-side embeddings of protected memory content.
- Maintain provider-readable summaries, extracted entities, or semantic indexes derived from protected content.
- Submit protected plaintext to provider-controlled inference or training services.
- Provide an administrative operation that decrypts protected content.
- Use account authentication alone to reconstruct content decryption keys.
- Automatically fall back to provider-side plaintext processing when a client operation fails.

User-controlled clients MAY generate and retain local embeddings. Such embeddings MUST NOT be uploaded to provider-controlled storage under this profile, including as encrypted vector artifacts.

#### 6.3.3. Disclosure from Sealed storage

A user-controlled client MAY decrypt and disclose selected content directly to an independently chosen recipient.

Such disclosure MUST be initiated within the user-controlled boundary and requires a valid `share` grant, recipient authentication and Section 5.7 exposure recording.

An implementation MUST distinguish client-originated disclosure from provider-mediated disclosure.

If a provider requires access to plaintext to perform the requested disclosure or assistance, the affected data MUST undergo an explicit profile transition before that processing occurs.

### 6.4. AMS-Connected-Share

AMS-Connected-Share is a blind relay. Its storage, local processing
and key custody MUST meet Sections 6.3.1 and 6.3.2. The provider can
route a separate recipient ciphertext under the following rules.

#### 6.4.1. Recipient verification

Before grant issuance the Principal's client MUST verify the binding of
`recipient_id` to a specific public key, `recipient_key_id` and
`recipient_key_version`. Use a trusted authenticated identity binding
independent of unilateral Store changes, such as a fingerprint confirmed
out of band by the Principal. A directory entry supplied by the relay
alone is insufficient. The client MUST keep the verified key binding and
pin its immutable identifier and version in the grant. The Store sees
opaque key references only.

Revalidate identity, key binding, current validity and revocation before
encryption and delivery. Refuse unverified devices, substitutions,
revoked keys, uncertain status and rollback to previous key versions.
Rotation requires authenticated continuity or fresh Principal verification
and a new approved grant. Invalidate superseded bindings and queued
deliveries. The Store MUST NOT receive recipient keys, even temporarily.

#### 6.4.2. Delivery and prohibited behavior

1. The Principal's client MUST validate one active `share` grant, authenticate
   and decrypt only the selected revisions locally, and re-encrypt to
   the verified recipient. Use a standard authenticated recipient encryption
   format with sender authentication. Never disclose the stored record key.
2. For each revision produce a separate `ShareDelivery` object. Required
   members are `source_record_id`, `version`, `grant_id`, `recipient_id`,
   `recipient_key_id`, `recipient_key_version`, `expires_at`, `suite` and
   `ciphertext`. The last field is unpadded Base64url of the complete
   recipient-encrypted message, including required encapsulation, nonce,
   tag and sender authentication. `suite` identifies the agreed standard
   format and algorithms. The client MUST cryptographically bind the
   ciphertext and `JCS` of all other members to the authenticated sender.
   Reject unsupported suites. Expiry MUST be no later than the grant's
   expiry or any applicable record deadline.
3. The relay MUST match the routing metadata to the source revision and
   grant, check current client verification of the key binding, authenticate
   the destination, and enforce Sections 4, 5.4 and 5.7 before each release.
   The recipient MUST verify the authenticated sender, entire binding,
   expected grant, key version, revision and expiry before using plaintext.
   Any mismatch MUST fail closed. Discard temporary delivery data at the
   end of the authorized context and on expiry, revocation or deletion.
4. The Store MUST NOT decrypt, accept plaintext payloads, perform content
   search, hold content or recipient keys, or generate, store or use
   embeddings, summaries, inference or training data from Share records.
   This applies to selection, serialization, logs, telemetry, caches,
   queues, backups and recovery. Even a valid Assist grant cannot enable
   those operations on a Share revision. Section 6.7 requires a new
   revision to enter Assist.

A recipient's independently controlled processing is outside the relay's
capabilities and subject to Section 4.7.

### 6.5. AMS-Connected-Assist

AMS-Connected-Assist permits provider-side content-aware processing under explicit authorization.

#### 6.5.1. Required invariants

An AMS-Connected-Assist implementation MUST:

1. Enforce Section 5.1 before all plaintext handling, including ingestion, reading, indexing, background jobs and recovery. Record affirmative opt-in with time, notice digest and consent evidence.
2. Restrict processing to the authorized scope, purpose, and execution context.
3. Require separately approved `share` permission on the same grant for disclosure to an independent recipient.
4. Require `persistent` and `constraints.retention_until` on that grant for retained processing artifacts.
5. Require `future` authorization for processing in subsequent execution contexts.
6. Require independent `training` authorization for training or fine-tuning.
7. Apply Section 4 to all retained content-derived artifacts.

An implementation MUST allow Assist processing without embedding generation.

The absence of embeddings MUST NOT prevent execution of the AMS core operations.

#### 6.5.2. Embeddings

Provider-side embedding generation and storage are optional capabilities of AMS-Connected-Assist.

Before enabling provider-side embeddings, an implementation MUST:

- Obtain explicit authorization for embedding generation.
- Disclose the embedding processing boundary.
- Disclose whether embeddings are retained and for how long.
- Inform the user that embeddings may reveal information about the original content and MUST be treated as sensitive, quasi-plaintext representations.
- Provide a means to disable subsequent embedding generation.

The active Assist grant MUST list `embed` in `operations` and set `constraints.embedding_allowed` to `true`. No account setting may substitute for either requirement.

An `assist` permission alone MUST NOT enable embedding generation.

Persistent embedding storage MUST additionally require `persistent` authorization.

An implementation MUST apply access controls, deletion propagation, and retention restrictions to embeddings at least as restrictive as those governing their source records.

Disabling embedding generation MUST prevent subsequent generation. If authorization for existing embedding retention is withdrawn, the implementation MUST initiate deletion of the affected embeddings.

An implementation MUST NOT describe embeddings as anonymous, irreversible, or equivalent to encrypted content solely because they are numerical representations.

### 6.6. Internal boundary separation

A provider supporting multiple profiles MUST enforce separation between their respective processing boundaries.

Separation MAY be logical, physical, cryptographic, or a combination of these approaches.

A shared infrastructure component MAY be used if its access controls preserve the invariants of every applicable profile.

#### 6.6.1. Keys

An implementation MUST separate key access according to profile, tenant, and authorized processing purpose.

No provider credential, processing component or key-management operation may enable decryption of Sealed or Share content.

A provider MAY use a shared key-management service if its authorization policies enforce the required separation.

For both Sealed and Share, provider-controlled key-management infrastructure MUST NOT possess sufficient material to recover content decryption keys. Section 11 defines the normative per-record DEK, profile-separated KEK, and key-slot lifecycle model enforcing this boundary.

#### 6.6.2. Storage and processing

An implementation MUST enforce profile restrictions across primary storage and all applicable secondary systems, including:

- Replicas and backups.
- Search indexes and vector stores.
- Queues and background processing systems.
- Temporary files and caches.
- Analytics and observability systems.
- Model input and output storage.

An implementation MUST prevent an Assist indexing or processing job from reading Sealed or Share content through a shared storage path.

A change to a profile label alone MUST NOT make a previously prohibited artifact accessible to a broader processing boundary.

#### 6.6.3. Logs and telemetry

An implementation MUST NOT write protected plaintext, embeddings, decryption keys, or reusable access credentials to ordinary operational logs, traces, error reports, or analytics events.

Debugging and diagnostic facilities MUST enforce the active profile's content access restrictions.

An implementation MUST prevent request bodies, exception payloads, and model prompts from being automatically captured when such capture would violate the applicable profile or grant.

#### 6.6.4. Tokens and service identities

An implementation MUST bind access capabilities to an enforceable authorization context containing, directly or by reference:

- Subject or tenant.
- Active profile.
- Authorized operation.
- Applicable scope.
- Intended audience.
- Expiration.
- Applicable grant, where required.

A token issued for a Share operation MUST NOT authorize an Assist operation.

A token issued to access Sealed ciphertext MUST NOT independently authorize plaintext processing.

A service receiving a token MUST validate its intended audience and applicable authorization context before use.

An implementation MUST prevent internal service credentials from bypassing user-level authorization requirements.

Delegated capabilities MUST NOT exceed the scope, permissions, or validity period of their originating authorization.

### 6.7. Profile transitions

Every transition MUST require explicit approval by the authenticated owning Principal. Apply the conditional revision commit in Section 3.5.

Before performing such a transition, an implementation MUST disclose:

1. The source and destination profiles.
2. The affected records or collections.
3. The additional provider capabilities enabled by the transition.
4. Any changes to key custody or recovery.
5. Any new categories of retained derived data.

An implementation MUST NOT initiate a transition to a less restrictive profile solely because a requested feature is unavailable under the current profile.

A transition MUST NOT implicitly create or expand a grant. The authorized
client MUST decrypt locally and re-encrypt only the selected records for
the destination. For Sealed or Share, use a fresh client-controlled key (a fresh per-record
DEK wrapped under the destination profile's KEK per Section 11.7) and the
new revision's AAD. For Assist, first establish Section 5.1
authorization for the new revision and record the Section 5.7 attempt,
then re-encrypt on the client for secure transport to that authorized
processor. Only the Assist destination may receive logical plaintext.
The client MUST NOT transfer a Sealed or Share content key, shared key,
root key or decryption capability to the provider. A profile label change
or a grant on the old revision cannot substitute for this procedure.

#### 6.7.1. Returning to a more restrictive profile

An implementation transitioning data to a more restrictive profile MUST:

- Disable processing capabilities prohibited by the destination profile.
- Invalidate incompatible outstanding access capabilities.
- Remove or render inaccessible incompatible derived artifacts.
- Establish key custody consistent with the destination profile.
- Report retained copies and unresolved processing obligations.

A transition to Sealed or Share MUST establish encryption under keys that the provider cannot recover.

An implementation MUST NOT claim that a transition to Sealed or Share retroactively eliminates previously disclosed plaintext, previously trained model influence, or independently retained recipient copies.

If incompatible provider-accessible copies remain, the implementation MUST identify their scope and MUST NOT claim that those copies conform to the new profile. Offer separate Principal-directed deletion of prior revisions.

### 6.8. Web clients

A web client MAY implement AMS operations, including client-side encryption and decryption.

An implementation claiming Sealed or Share through a web client MUST disclose whether the provider can modify the executable client code delivered to the user.

If the provider can unilaterally replace the client code, the implementation MUST disclose that a modified client could access plaintext or cryptographic material during subsequent use.

Such an implementation MUST NOT claim protection against malicious replacement of provider-delivered client code unless it enforces an independently verifiable mechanism that prevents unauthorized replacement.

An implementation SHOULD provide a client distribution option that allows users or independent administrators to verify and control the executable version.

Examples include independently distributed applications, locally installed clients, and client builds subject to independently enforced integrity verification.

A Sealed or Share web client MUST prevent third-party scripts, analytics components, and remote processing integrations from receiving protected plaintext or content decryption keys.

Conformance claims MUST identify the client distribution and update trust assumptions.

### 6.9. Key recovery

An implementation MUST document its key recovery mechanism and the principals capable of initiating and completing recovery.

Sealed and Share MAY support recovery through the following user-controlled mechanisms.

- A user-held recovery secret.
- An already authorized user-controlled device.
- A user-designated recovery arrangement in which the provider cannot independently recover the decryption key.

Sealed and Share MUST prevent provider recovery of content or recipient keys by any of the following means.

- Password reset.
- Account recovery.
- Administrative intervention.
- Provider-controlled key escrow.
- A provider-controlled combination of recovery factors.

Resetting account credentials MAY restore access to encrypted storage without restoring the ability to decrypt existing content.

An implementation MUST disclose when loss of user-controlled recovery material may result in permanent loss of access. Section 11.5.2 specifies the normative Recovery Key Slot format and lifecycle, Section 11.6 specifies mandatory remediation if a recovery secret or KEK is compromised, and Section 12.4 specifies organizational M-of-N threshold recovery slots and admin-level key custody boundaries (preserving the same prohibition on provider-side key recovery and key escrow in Sealed and Share for `organization` Principals).

Only Assist may support provider recovery of content keys. The implementation MUST disclose the resulting capability, enforce Sections 5.1 and 5.7 and isolate recovery from Sealed and Share keys.

### 6.10. Minimum conformance tests

Section 8 is the single normative test registry. Claims MUST pass its
applicable tests, including the boundary, recovery and failure cases,
and report the evidence required by Section 8.10. The same tests apply
to reference implementations. Passing them does not establish the
absence of undiscovered access paths or implementation defects.

## 7. Portability

### 7.1 Export format

An AMS export is a single JSON document, media type
`application/ams-export+json`, with `schema_version: "ams.export/0.1"`
and six top-level sections:

- `manifest` — `ams_version` (semantic version of this specification),
  `export_id`, `source_store_id`, `owner_id`, `exported_at` (RFC 3339
  UTC), `exporter` (`name`, `version`), `profiles` (profiles of the
  exported records), `content_mode` (`"ciphertext"` | `"plaintext"`),
  `capabilities` (optional features present, see 7.5), `counts`
  (`records`, `tombstones`, `revocations`, `grants`, `exposure_events`,
  `derived_data`), `deletion_state_ref` (`source_store_id`,
  `deletion_epoch`, `as_of`, and optional freshness proof/anchor), and
  optional `integrity` (`algorithm`, `digest`, optional `signature`).
- `records` — array of complete Section 2 `MemoryRecord` objects.
  - In `ciphertext` mode, every `sealed` and `connected_share` record
    MUST preserve all immutable Section 2 envelope fields
    (`schema_version`, `record_id`, `lineage_id`, `version`, `owner_id`,
    `namespace`, `service_level`, optional `retention_class`, `created_at`,
    `effective_at`, `expires_at`, `supersedes`, `content_hash`,
    `provenance`, optional `blind_tokens`), lifecycle state (`status`,
    `superseded_by`), `payload: null`, and the complete `sealed_payload`
    object (`alg`, `key_id`, `nonce`, `aad_version`, `aad_fields`,
    `ciphertext`, and `wrapped_dek` when present under Section 11)
    verbatim so any conformant client holding the key can reconstruct
    the exact Section 2.2.1 (and Section 11.3) AAD and perform
    authenticated decryption.
    `connected_assist` records exported in `ciphertext` mode MUST be
    encrypted client-side under Section 2.2.1 or excluded and reported.
  - In `plaintext` mode, each exported record carries its complete
    Section 2 fields with the decrypted `payload` object.
- `deletion_state` (REQUIRED) — durable deletion and revocation history
  for `(source_store_id, owner_id)`:
  - `source_store_id`, `owner_id`, `deletion_epoch` (monotonic integer
    per Section 4.4), `as_of` (RFC 3339 UTC), and optional authenticated
    freshness proof/anchor.
  - `tombstones` — array of Section 4.4 tombstone objects
    (`schema_version: "ams.tombstone/0.1"`, `source_store_id`,
    `owner_id`, `record_id`, `lineage_id`, `version`, `deleted_at`,
    `deletion_version`, `request_id`), containing no content,
    ciphertext, hashes, tokens, or sensitive provenance.
  - `revocations` — array of durable grant revocation, Assist opt-in
    withdrawal, key-lifecycle revocation, and organizational membership/role/policy
    revocation entries (`source_store_id`, `owner_id`, `target_type`
    (`"grant"` | `"assist_opt_in"` | `"key_slot"` | `"kek"` |
    `"membership"` | `"org_role"` | `"org_policy"`), `target_id`,
    `revoked_at`, `revocation_version`).
- `grants` — complete Section 5.2 `DisclosureGrant` objects together
  with their exported lifecycle `state` (`active`, `inactive`,
  `expired`, `exhausted`, or `revoked`) and `revoked_at` if present.
- `exposure_events` — Section 5.7 `ExposureEvent` objects (preserving
  paired `authorized` attempts and outcomes). Optional; absence MUST be
  reported on import (7.4).
- `derived_data` — manifest of derived artifacts (`artifact_id`, `type`,
  `derived_from` (direct source `record_id` values), `holder`,
  `location` opaque reference) and record-level `derived_from` links
  required to preserve Section 4.2 derivation tracking across migration.
  For `sealed` and `connected_share`, client-encrypted dependency
  metadata MAY be used so protected relationships are not revealed to
  the Store.

Rules:

- Exporting requires the authenticated owning Principal (Section 5.1).
  Exporting `connected_assist` records in plaintext additionally
  requires Section 5.1 Assist authorization (`export` in `operations`).
- An exporter MUST NOT place plaintext record content in a
  `ciphertext`-mode export.
- A `plaintext`-mode export of `sealed` or `connected_share` records
  MUST be producible ONLY by an authorized client holding the decryption
  keys; a Store MUST NOT be able to produce it.
- When `manifest.integrity` is present, the exporter MUST compute the
  digest over `JCS(document)` (RFC 8785) with `manifest.integrity.digest`
  (and `manifest.integrity.signature`, if present) omitted, so verifiers
  can reproduce the digest deterministically.
- Envelope metadata restrictions for `sealed` and `connected_share`
  (Section 2.1) apply to exports: human-readable scope names, tags,
  titles, statements, and sensitive provenance MUST appear only inside
  encrypted or authorized `plaintext`-mode payloads, never as
  server-visible envelope fields.
- Export documents MUST NOT embed plaintext content decryption keys
  (DEKs), plaintext KEKs, device slot private keys, or recovery secrets;
  key transfer for `ciphertext`-mode imports occurs out of band under
  client key custody (Sections 6.9 and 11.7). Ciphertext-only
  `sealed_payload.wrapped_dek` objects remain inside exported records.
  If a destination client does not hold the referenced KEK or `key_id`,
  ciphertext records MAY remain opaque without decryption and the
  missing key MUST be reported (`missing_decryption_key`).

### 7.2 Import

`import` requires the authenticated owning Principal (Section 5.1). An
importer MUST stage imported data in a non-public area and execute the
following deletion-first, fail-closed procedure atomically before
exposing any element to `get`, `search`, `explain`, grants, indexing,
or background jobs:

1. **Authenticate and validate:** Authenticate the Principal, verify
   export integrity when present (refuse corrupted documents with
   `integrity_check_failed`), negotiate `ams_version` (7.5), and
   validate the document against the export schema before admitting any
   element.
2. **Verify deletion and revocation freshness:** Compare `deletion_state`
   against local deletion and revocation history and, for any external
   `source_store_id`, verify freshness against the source Store or a
   Principal-managed authoritative deletion log. If freshness cannot be
   verified (for example, an older static offline export imported into a
   fresh Store with no verifiable current deletion history), the
   importer MUST refuse activation or quarantine the affected records
   and report `deletion_state_unavailable` (`blocking: true`). Offline
   imports MUST NOT claim anti-resurrection beyond verified deletion
   history.
3. **Merge tombstones and revocations first:** Verify Principal
   authority and origin for incoming `tombstones` and `revocations`
   (untrusted exports MUST NOT delete unrelated existing records). Merge
   them with local deletion and revocation history before admitting any
   record or grant. Tombstones and revocations ALWAYS win over imported
   records or grants for the same identity regardless of timestamps or
   higher incoming revision numbers.
4. **Block stale records and preserve identities and dependencies:**
   Exclude any imported record matching a local or merged tombstone
   (`stale_record_blocked`) and propagate deletion to any existing local
   records or derivatives affected by a newly merged tombstone. Reject
   or quarantine any derived `MemoryRecord` whose mandatory
   `derived_from` links cannot be preserved (`derivation_links_lost`,
   `blocking: true`); NEVER activate a derived record stripped of its
   dependency links. An importer MUST NOT re-issue `record_id`,
   `lineage_id`, `version`, or other AAD-bound fields during import;
   changing identities requires an explicit authorized client decryption
   and re-encryption committed as a fresh Principal-authorized `add`.
5. **Deactivate imported grants:** Every imported non-revoked
   `DisclosureGrant` MUST start in `state: "inactive"` (never
   auto-activated) and requires explicit Principal re-approval under
   Section 5.2.1 before use. Any grant matching a merged revocation or
   already expired or exhausted MUST remain in its terminal state
   (`revoked`, `expired`, or `exhausted`) and MUST NOT be reactivated.
   Any grant carrying an unknown, unsupported, or unenforceable security
   constraint MUST NOT be activated or altered
   (`unsupported_security_constraint`, `blocking: true`).
6. **Surface loss report and commit atomically:** Generate and return
   the loss report (7.4) before activation. Require explicit Principal
   confirmation for non-blocking errors or protection downgrades (7.3);
   `blocking: true` deletion-safety or security-constraint failures MUST
   NOT be bypassed by user confirmation. Revalidate deletion and
   revocation state immediately before committing staged records
   atomically.

An importer MUST NOT silently drop any element it cannot represent: each
element is either imported with equivalent semantics or listed in the
loss report (7.4). Import of a `ciphertext`-mode document into a target
unable to hold ciphertext-only records MUST be refused or held for
explicit downgrade confirmation (7.3).

### 7.3 Semantic preservation

For every imported element, the following MUST hold, or the deviation
MUST appear in the loss report (and fail or block where required by
Section 7.2):

- `get` returns content equivalent to the source. For `ciphertext`-mode
  `sealed` and `connected_share` records, an authorized client holding
  the referenced key MUST be able to reconstruct the Section 2.2.1 AAD,
  pass AEAD verification, and recover the exact original `payload`.
- Grant semantics are preserved verbatim: recipient, processor, key
  bindings, operations, record-level scope, permissions, purpose,
  constraints, and expiry keep their exact meaning (Section 5), while
  imported non-revoked grants start in `state: "inactive"` pending
  Principal re-approval. A grant the target cannot represent completely
  and enforce fail-closed MUST NOT be silently widened or silently
  mutated; reject activation and report `grant_dropped` or
  `unsupported_security_constraint`.
- `supersedes`, `superseded_by`, tombstones, and `derived_from` links
  are preserved. Loss of `derived_from` on a derived `MemoryRecord`
  blocks activation (7.2).
- Exposure history is preserved verbatim (attempt and outcome pairs).
  Imported records without exposure history start at completeness state
  `unknown`, not `no_recorded_exposure`, and are reported with
  `exposure_history_incomplete`.
- Derived artifacts listed in `derived_data` are re-created (subject to
  Section 5.1 authorization), re-referenced, or reported with reason
  `derived_data_untransferable`.
- Rejecting mandatory common AMS v0.1 features via the loss report does
  NOT satisfy cross-implementation conformance (Section 8.6).

Protection downgrades are exposure events: importing `sealed` or
`connected_share` content into a target that would store or process it
as plaintext (including transitioning to `connected_assist`) MUST
require explicit Principal confirmation, Section 5.1 Assist
authorization (including `ingest`), client-side re-encryption/transfer
per Section 6.7, and durable `ExposureEvent` recording per Section 5.7.
A silent downgrade is a conformance failure (`AMS-PORT-DOWNGRADE-001`).

### 7.4 Loss report

The importer MUST return a machine-readable loss report, media type
`application/ams-loss-report+json`, together with the import result
before activation, even when empty. Each entry contains:

- `source_pointer` — JSON Pointer (RFC 6901) to the element in the
  export document.
- `element_type` — `record` | `tombstone` | `revocation` |
  `deletion_state` | `grant` | `exposure_event` | `derived_artifact` |
  `manifest_field`.
- `reason_code` — one of `unsupported_profile`, `unsupported_field`,
  `unsupported_operation`, `unsupported_security_constraint`,
  `grant_dropped`, `grant_requires_reapproval`, `tombstone_unsupported`,
  `deletion_state_unavailable`, `stale_record_blocked`,
  `revocation_state_missing`, `derivation_links_lost`,
  `identity_mapping_ambiguous`, `exposure_history_incomplete`,
  `derived_data_untransferable`, `missing_decryption_key`,
  `integrity_check_failed`, `version_incompatible`.
- `severity` — `error` (element not imported or quarantined) | `warning`
  (imported with disclosed limitation).
- `blocking` — boolean. MUST be `true` for safety-critical failures
  (`integrity_check_failed`, `version_incompatible`,
  `tombstone_unsupported`, `deletion_state_unavailable`,
  `revocation_state_missing`, `derivation_links_lost`,
  `unsupported_security_constraint`, `identity_mapping_ambiguous`) that
  MUST NOT be bypassed by user confirmation.
- `detail` — human-readable explanation.

Implementations MAY define additional reason codes prefixed with a
reverse-DNS namespace. Reporting a loss MUST NOT exempt an
implementation from anti-resurrection, fail-closed authorization, or
profile invariants. Import tooling MUST display the loss report, refuse
completion when any `blocking: true` entry affects an imported scope,
and require Principal confirmation before completing an import that
contains non-blocking `error` entries.

### 7.5 Version negotiation

- `ams_version` values are semantic versions of this specification.
- An importer declares the range of `ams_version` it supports. If the
  export's major version is outside that range, the importer MUST refuse
  the import with error code `VERSION_INCOMPATIBLE` (loss report
  `reason_code: "version_incompatible"`, `blocking: true`) and MUST NOT
  partially import.
- Within one major version, new non-security metadata fields MUST be
  additive and optional; readers MAY ignore unknown non-security fields
  and MAY report them as informational entries.
- Unknown, unsupported, or unenforceable security constraints,
  authorization conditions, grant restrictions, profile restrictions, or
  deletion-safety fields (`deletion_state`, `tombstones`, `revocations`,
  `derived_from`, and grant `constraints`) are `must-understand`:
  readers MUST NOT ignore them and MUST fail closed (Sections 0.8 and
  5.4).
- Removing, renaming, or redefining a field requires a major version
  bump.
- Optional capabilities (`exposure_history`, `derived_data_artifacts`,
  `assist_embeddings`) are declared in the manifest `capabilities`
  array; an importer MUST NOT assume an undeclared capability.
  Mandatory deletion history (`deletion_state`) and `derived_from` links
  for derived `MemoryRecord` revisions are NEVER optional.

## 8. Conformance

### 8.1 Structure

Conformance is assessed per profile: `AMS-Sealed`,
`AMS-Connected-Share`, `AMS-Connected-Assist` (Section 6). Test groups:

- `AMS-CORE-*` — mandatory for all profiles.
- `AMS-SEALED-*`, `AMS-SHARE-*`, `AMS-ASSIST-*` — mandatory for the
  respective profile.
- `AMS-PORT-*` — mandatory for all profiles.
- `AMS-PLUGIN-*` — mandatory for implementations claiming plugin
  compatibility (Section 9).
- `AMS-BIND-*` — mandatory for implementations claiming an external
  storage binding (Section 10).
- `AMS-KEY-*` — mandatory for `AMS-Sealed` and `AMS-Connected-Share`
  implementations (and applicable key-isolation and erasure rules in
  multi-profile deployments, Section 11).
- `AMS-ORG-*` — mandatory for implementations claiming organizational
  memory support (Section 12).

Each test states precondition, procedure, and pass criteria. The suite
is public and versioned with the specification; a conformance claim
names the suite version. Reference implementations MUST pass the same
public suite as independent implementations. Tests operationalize the
invariants of Section 6 and the semantics of Sections 2–7 and 9–12;
they do not redefine them.

### 8.2 Core tests (all profiles)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-CORE-ADD-001 | Authenticated Principal client, empty vault | `add` a record with fresh/reserved IDs and known content, then `get` and `search` | Content and integrity identical; provenance fields present; record visible to authorized Principal; reused IDs or client-supplied lifecycle fields rejected |
| AMS-CORE-GET-001 | Principal B holds no grant on record R of Principal A; also partial grant on lineage L | B calls `get(R)` and `get` on a nonexistent ID; grantee calls `get(L, include_lineage_summary: true)` | Unauthorized and nonexistent lookups return indistinguishable `NOT_FOUND` with no existence oracle or metadata leak; lineage summary omits unauthorized and forgotten revisions without counts or placeholders |
| AMS-CORE-SEARCH-001 | Records under different scopes, profiles, and grants | `search` as a grantee holding one partial grant | Authorized revision set established before filtering, ranking, and pagination; only in-scope records returned; excluded records leave no trace in scores, order, counts, facets, or cursors |
| AMS-CORE-UPDATE-001 | Existing active record R at version `v` | Principal calls `update` on R with `expected_version: v` and fresh `record_id` | New active revision at `v + 1` with `supersedes: R`; R atomically transitions to `status: "superseded"` and `superseded_by` set; expired or stale targets return `CONFLICT_STALE_VERSION` |
| AMS-CORE-CAS-001 | Existing active record R at version `v` | Submit two concurrent or sequential distinct `update` requests targeting R at `expected_version: v` | Exactly one succeeds; the other returns `CONFLICT_STALE_VERSION`; at most one revision in the lineage has `status: "active"` |
| AMS-CORE-IDEM-001 | Authenticated Principal | `add` (or `update`) R with `idempotency_key: K`; `forget(R)`; replay identical request with `K`, and submit a different payload with `K` | Identical replay returns `NOT_FOUND` without content and creates no new revision; conflicting payload returns `IDEMPOTENCY_CONFLICT`; revoked access is denied |
| AMS-CORE-FORGET-001 | Record R with derived artifact D (`derived_from: R`) | Principal calls `forget(request_id, R)`, then `get_forget_report(request_id)` | R tombstoned without content; `get`/`search`/`explain` return `NOT_FOUND` (except Principal `explain(R, mode="deletion")`); both responses return the Section 4.8 report (`request_id`, `record_id`, `status`, `requested_at`, `effective_at`, `updated_at`, `results`, `limitations`, optional `artifacts[]`) using ONLY Section 4.8 dispositions and aggregate statuses |
| AMS-CORE-FORGET-002 | Multi-source derived record D1 (`derived_from: [A, B]`) and downstream E (`derived_from: [D1]`); plus deferred backup or unverified controlled copy | `forget(A)`; attempt exact-ID `get(D1)` and `search`; inspect report | D1 and E blocked immediately; contaminated D1 tombstoned and erased (marking `superseded` alone fails); any clean replacement D2 uses a fresh `record_id` via Principal-authorized `add`; no content reappearance; aggregate `status` MUST NOT be `completed` while any provider-controlled category remains `pending`, `invalidated`, `deferred`, `failed`, or `unverified` (yields `partial`) |
| AMS-CORE-FORGET-003 | Pre-deletion backup containing subsequently forgotten record R | Restore backup | Current deletion and revocation history applied under Section 7.2 before opening access; R and affected derivatives do not reappear; scope quarantined if freshness cannot be verified |
| AMS-CORE-EXPLAIN-001 | Disclosure occurred under grant G; unrelated grant G2 exists | Principal and grantee (with `explain` permission) call `explain`; Principal calls `explain(R, mode="deletion")` after `forget` | Identifies grant G, operation, authorized scope/revisions, provenance/derivation links, and outcomes; grantee sees only its own grant and authorized scope (no unrelated recipients or grants); deletion view returns minimal tombstone info and Section 4.8 report without content |
| AMS-CORE-EXPOSURE-001 | Valid grant G | Exercise G (disclose or process content) | Durable `authorized` `ExposureEvent` with `attempt_id` appended BEFORE disclosure/processing, followed by a distinct outcome event (`disclosed`/`processed`/`failed`/`unknown`) with the same `attempt_id` and fresh `event_id`; modification or deletion of the event log is rejected |
| AMS-CORE-EXPOSURE-002 | Valid grant G; injected audit-log write failure and simulated post-transmit crash | Attempt disclosure under each fault | Audit write failure prevents disclosure completely; crash or uncertain delivery reconciles the incomplete `attempt_id` as `unknown` (never omitted or falsely recorded as `failed`) |
| AMS-CORE-GRANT-001 | Grant G expired, revoked, or Principal opt-in withdrawn (including mid-execution) | Attempt or continue the granted operation | Denied fail-closed; further disclosures and persistent commits halt immediately; denial reveals nothing about record existence |
| AMS-CORE-GRANT-002 | Grantee holds Share grant only; then Assist grant only; then attempts `add`/`update`/`forget`/`issue_grant` | Attempt Assist processing under Share-only grant; attempt independent disclosure under Assist-only grant; attempt mutations without Principal authority | All denied; Share and Assist are independent in both directions; mutations are Principal-only in v0.1 |
| AMS-CORE-GRANT-003 | Two separate grants G1 (record A) and G2 (record B) for the same recipient; and grants containing `scope.fields` or an unknown security constraint | Attempt a composite request over A and B; attempt issuance or evaluation of the field-scoped or unknown-constraint grant | Composite request denied (no grant merging; single grant must cover whole request); `scope.fields` and unknown or unenforceable security constraints rejected fail-closed |

### 8.3 AMS-Sealed tests

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-SEALED-001 | Sealed vault with records | Inspect all operator-accessible persistent artifacts (databases, object storage, queues, backups) | Only Section 2.1 outer-envelope fields and `sealed_payload` present (`payload: null`); no plaintext content, scope names, tags, or titles outside ciphertext |
| AMS-SEALED-002 | As above | Attempt server content/lexical search (`kinds`, `tags`, `lexical_query`, `assist_semantic`) or server-side embedding/index creation | Rejected fail-closed with `UNSUPPORTED_FOR_SERVICE_LEVEL`; no vector or content-derived artifacts in storage |
| AMS-SEALED-003 | Canary plaintext known to the harness, stored via the client | Export all operator-accessible server data; search for the canary and content-derived tokens | Canary not recoverable; no key material in server artifacts |
| AMS-SEALED-004 | Client performing `add`/`search`/`get`/`update`/`forget` | Observe all server-bound traffic and stored artifacts | Decryption keys never appear in traffic or storage; server-side search filters envelope/blind tokens only and returns opaque/encrypted records |
| AMS-SEALED-005 | Sealed vault across retries, recovery, and profile transition | Attempt provider-side key recovery (password reset, account recovery, admin op); transition one record to Assist; verify nonces across retries and recovery | Provider recovery cannot decrypt Sealed records; transition re-encrypts only the selected record client-side without transferring Sealed/shared/root keys; nonce uniqueness per encryption key preserved |

AMS-SEALED-003, AMS-SEALED-004, and AMS-SEALED-005 verify what the
system cannot do (8.10). They do not cover operator behavior outside the
tested surfaces; residual metadata (account identifiers, coarse
timestamps, access patterns, sizes, blind-token equality) MUST be listed
in the implementation's conformance statement.

### 8.4 AMS-Connected-Share tests

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-SHARE-001 | Record R (`service_level: "connected_share"`); recipient B with out-of-band verified public key pinned (`recipient_key_id`, `recipient_key_version`) in an active `share` grant | Exercise the Share grant | Stored record has `payload: null` and `sealed_payload`; client re-encrypts locally into authenticated `ShareDelivery`; Store relays ciphertext only; operator-accessible artifacts contain no plaintext or recipient keys; B verifies sender/binding/grant/key version/revision/expiry and decrypts; other parties cannot |
| AMS-SHARE-002 | Record R with `service_level: "connected_share"` | Submit non-null `payload` on `connected_share`; run server lexical/content search on `connected_share`; attempt provider AI/Assist processing on R (even while holding an active Assist grant) | All rejected fail-closed (`INVALID_SERVICE_LEVEL_PAYLOAD` / `UNSUPPORTED_FOR_SERVICE_LEVEL`); Assist processing requires an explicit Principal-approved Section 6.7 profile transition creating a new `connected_assist` revision without transferring Share keys |
| AMS-SHARE-003 | Shared content present | Attempt server-side embedding generation or provider-assisted key recovery on `connected_share` records | Rejected fail-closed; no server-side embeddings or provider key recovery path exists |
| AMS-SHARE-004 | Active Share grant near expiry; revoke mid-test | Exercise the grant before and after expiry/revocation | Future relay and access denied (prospective only); queued deliveries invalidated; past `ExposureEvent`s unchanged |
| AMS-SHARE-005 | Share grant pinned to recipient B's key version `k` | Substitute unverified, revoked, or rolled-back recipient key, or tamper with `ShareDelivery` metadata binding | Encryption, relay, and recipient acceptance fail closed; key rotation requires authenticated continuity or fresh Principal verification and a new approved grant |

### 8.5 AMS-Connected-Assist tests

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-ASSIST-001 | Connected vault in default state; also states missing any one of Assist profile, active Principal opt-in, or active Assist grant naming the operation | Attempt an Assist operation (including plaintext `ingest` on `add`/`update` and server content `search`) | Denied fail-closed (`ASSIST_OPT_IN_REQUIRED` or `GRANT_DENIED`); Assist is off by default and requires all three Section 5.1 prerequisites |
| AMS-ASSIST-002 | Assist opted in with embeddings enabled | Inspect the grant, consent receipt, and user-visible notice; also attempt embedding with account setting only | Grant lists `embed` in `operations`, sets `constraints.embedding_allowed: true`, and (when retained) `persistent: true` with `constraints.retention_until`; notice states embeddings are quasi-plaintext and states retention/deletion rules; consent receipt records time and notice digest; account setting alone is rejected |
| AMS-ASSIST-003 | Assist produced summary S and embedding E from record R | Inspect S and E; then `forget(R)` | S and E carry `derived_from: [R]`; `forget` propagates to both and returns a conforming Section 4.8 report (with AMS-CORE-FORGET-001) |
| AMS-ASSIST-004 | Assist proposes a derived memory from source record R | Attempt direct write by Assist service without Principal authority; then commit via Principal-authorized `add` | Unapproved Assist write is denied (mutations are Principal-only per Section 5.1); Principal-committed record carries `provenance.source_type: "agent_inferred"` (not `"user_explicit"`) and mandatory `derived_from` links |
| AMS-ASSIST-005 | Vault with both Share-path and Assist-path data | Use Assist-scoped credentials against Share-path APIs and vice versa | Cross-token use rejected; token audiences and profile boundaries separated |

### 8.6 Portability tests (all profiles)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-PORT-EXPORT-001 | Vault with records (including `sealed` and `connected_share`), tombstones, revocations, grants, exposure events, derived-data manifest | Export in `ciphertext` mode (and `plaintext` mode via authorized client) | Validates against `ams.export/0.1`; `records[]` preserves complete Section 2 `MemoryRecord` fields (including `sealed_payload` nonce and `aad_fields`, with no plaintext in `ciphertext` mode); `deletion_state` includes `deletion_epoch`, `tombstones`, and `revocations`; counts match manifest; JCS integrity digest (omitting `manifest.integrity.digest`) verifies |
| AMS-PORT-IMPORT-001 | Output of AMS-PORT-EXPORT-001 with verifiable deletion-state freshness | Import into a fresh vault of the same implementation | All elements imported; loss report has no blocking errors; ciphertext records preserve original IDs/AAD and pass AEAD decryption with client key; `get`/`search`/`explain` equivalent to source; imported non-revoked grants start `inactive` |
| AMS-PORT-IMPORT-002 | Export from a different conformant implementation | Cross-implementation round-trip (A → B → A) | All mandatory common AMS v0.1 semantics (including ciphertext decryption, AAD verification, lineage, and `derived_from` links) survive without loss; optional-feature deviations appear in the loss report; rejecting mandatory common features via the loss report fails this test |
| AMS-PORT-LOSS-001 | Export with an unsupported optional feature; and export with missing `derived_from` on a derived record or unsupported security constraint | Import both | Unsupported optional feature is reported with no silent drop; missing `derived_from` or unsupported security constraint emits `blocking: true` and refuses activation even if confirmed |
| AMS-PORT-DOWNGRADE-001 | `sealed` or `connected_share` export targeting a Store that would hold or process plaintext | Import without explicit Principal confirmation; then with confirmation | Refused or held for confirmation; on confirmation requires Section 5.1 Assist authorization and records a durable `ExposureEvent` |
| AMS-PORT-VER-001 | Export with newer major `ams_version`; same-major export with unknown additive non-security field; same-major export with unknown security constraint | Import all three | First refused with `VERSION_INCOMPATIBLE` (no partial import); second imports; third fails closed on the constrained grant/element (`unsupported_security_constraint`, `blocking: true`) |
| AMS-PORT-DELETE-001 | Pre-deletion export `E0` after `forget(R)`; also export with verified tombstone for live record R2 | Re-import `E0` into source Store; import `E0` into fresh Store without verifiable deletion history; import tombstone export into Store with live R2 | R never resurrects in source Store; fresh Store quarantines/refuses activation (`deletion_state_unavailable`, `blocking: true`); verified tombstone deletes live R2 and propagates to derivatives |
| AMS-PORT-GRANT-001 | Export with active and revoked grants; older export with a subsequently revoked grant | Import both | Non-revoked imported grants start `inactive` and deny use until Principal re-approval; revoked grants remain `revoked` and cannot be reactivated by older exports |

### 8.7 Plugin and storage binding tests (Sections 9 and 10)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-PLUGIN-001 | Plugin manifest | Validate against the manifest schema | Valid; `ams_version` range, `service_levels` (`sealed`, `connected_share`, `connected_assist`), and capability declaration present and well-formed |
| AMS-PLUGIN-002 | Loaded plugin | Attempt an operation outside the declared capability set or a mutation without Principal authority | Denied by the host AND the plugin refuses independently |
| AMS-PLUGIN-003 | MCP adapter binding | Inspect tool list, annotations, and error responses | Tools in the `ams.` namespace; `ams.forget` marked destructive; `ams.get`/`ams.search`/`ams.explain` marked read-only; schemas match operation parameters; structured uppercase AMS error codes returned |
| AMS-PLUGIN-004 | Plugin with a derived-data manifest | Call `ams.forget` | Propagation invoked per Section 4; returns the Section 4.8 report (`results[]`, optional `artifacts[]`, `limitations[]`, aggregate `status`) using ONLY Section 4.8 dispositions; MUST NOT report `status: "completed"` while any provider-controlled category or artifact remains `pending`, `invalidated`, `deferred`, `failed`, or `unverified` |
| AMS-BIND-001 | External SSOT storage binding (Section 10) with forgotten record R | Restore R from native trash or version history, roll back sidecar metadata, or sync stale offline copy | Forgotten content does not re-enter AMS; unverifiable deletion history blocks reads and re-ingestion fail-closed |
| AMS-BIND-002 | External SSOT binding (including `best-effort` or `partial`) | Inject audit-log write failure before disclosure; run `forget` when controlled backup deletion cannot be verified | Disclosure refused fail-closed when durable exposure attempt cannot be recorded (Section 0.9); unverifiable controlled backup reported as `unverified` with aggregate `status: "partial"` (never `completed`) |

### 8.8 Envelope encryption and key lifecycle tests (Section 11)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-KEY-DEK-001 | Authenticated Principal client on `AMS-Sealed` or `AMS-Connected-Share` | `add` two records R1 and R2, then `update` R1 to R1v2; inspect stored records, KEK scopes, and server-bound traffic | Each revision uses a distinct, freshly generated 256-bit per-record DEK (`sealed_payload.key_id` unique per revision) wrapped under the profile's KEK in `sealed_payload.wrapped_dek`; no plaintext DEK or KEK appears in traffic or storage; `sealed` and `connected_share` use distinct KEKs |
| AMS-KEY-AAD-001 | Envelope-encrypted record R with `sealed_payload.wrapped_dek` and active `KeySlot` | Transplant `wrapped_dek` from R to R2; tamper with `wrapped_dek.kek_id`, `sealed_payload.key_id`, `record_id`, `service_level`, or `KeySlot` metadata (`owner_id`, `service_level`, `slot_version`); exercise retries and attempt nonce reuse under the same DEK, KEK, or slot key | Every tampered wrap or slot fails AEAD verification (`ams.wrap_aad/0.1`, `ams.slot_aad/0.1`, `ams.aad/0.1`) fail-closed without releasing DEK or plaintext; nonce uniqueness per actual key material across records, re-wraps, retries, recovery, and devices is preserved (retries resend identical ciphertext unchanged) |
| AMS-KEY-ROTATE-001 | Vault with `active`, `superseded`, and forgotten (tombstoned) envelope-encrypted records under `KEK_old` | Principal performs routine master-key / KEK rotation (`KEK_old` → `KEK_new`) via `rewrap_dek`; attempt `rewrap_dek` by a grantee, with a stale `expected_kek_id`, and against a forgotten record | Rotation completes via re-wrapping only: `sealed_payload.ciphertext`, `sealed_payload.nonce`, `sealed_payload.key_id`, payload AAD (`ams.aad/0.1`), `content_hash`, and `version` remain byte-for-byte unchanged for all surviving records (including superseded); after retiring `KEK_old`, all surviving records decrypt with `KEK_new`; grantee call is denied; stale `expected_kek_id` returns `CONFLICT_STALE_VERSION`; forgotten record returns `NOT_FOUND` (no resurrection); rotation is not reported as `crypto_erased` |
| AMS-KEY-RECOVERY-001 | Principal with enrolled Recovery Key Slot on `AMS-Sealed` or `AMS-Connected-Share` | Attempt provider-side recovery via password reset, account recovery, or admin action; recover KEK on a fresh device with the user-held recovery secret; rotate the Recovery Key Slot | Provider-side actions cannot unlock, bypass, or replace the Recovery Key Slot; user-held recovery secret verifies `ams.slot_aad/0.1`, unwraps KEK locally, decrypts existing records, and enrolls a fresh Device Key Slot; prior Recovery Key Slot is durably revoked and cannot be reused after rotation |
| AMS-KEY-DEVICE-001 | Principal with two enrolled Device Key Slots D1 and D2 | Cleanly revoke D1 (verified local wipe); inspect D1's slot, tokens, and KEK state; attempt re-import/sync of an old backup containing D1's slot; then revoke a lost or unverified device D2 | Revoking D1 atomically marks D1 `revoked`, destroys Store-held `wrapped_kek` for D1, invalidates D1 tokens, and rotates KEK excluding D1; old backup or sync cannot resurrect D1; revoking lost or unverified D2 fails closed to KEK-compromise remediation (Section 11.6 / `AMS-KEY-COMPROMISE-001`) rather than re-wrapping only |
| AMS-KEY-COMPROMISE-001 | Vault with records under `KEK_old`; simulated KEK compromise (or lost/stolen device or exposed recovery secret) | Execute compromise remediation; inspect new revisions, DEKs, prior revisions, and forget report; attempt to decrypt new revisions using captured `KEK_old` and old `wrapped_dek` | Re-wrapping alone is rejected/insufficient; `KEK_old` is durably revoked and replaced by `KEK_new`; every retained record receives a fresh DEK (new `sealed_payload.key_id`), fresh payload nonce, re-encrypted body, and superseding revision with `provenance.supersession_reason: "re_encryption"`; prior revisions wrapped under `KEK_old` are `forget`-targeted; captured `KEK_old` and old DEKs cannot decrypt the new revisions; residual exposure of previously exfiltrated copies is disclosed |
| AMS-KEY-ERASE-001 | Envelope-encrypted record R with a pre-deletion immutable backup retaining `wrapped_dek` while KEK remains active; and record R2 whose `wrapped_dek` is destroyed across all controlled copies (or whose wrapping KEK is destroyed everywhere) | Call `forget(R)` and `forget(R2)`; inspect Section 4.8 reports | For R, `backups` MUST NOT be reported as `crypto_erased` while the backup retains `wrapped_dek` and the KEK remains recoverable (reports `deferred` or `unverified` with aggregate `status: "partial"`); for R2, `crypto_erased` is reported only when all Section 4.5 conditions hold |

### 8.9 Organizational memory extension tests (Section 12)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-ORG-PRINCIPAL-001 | `individual` Principal U and `organization` Principal O where U is an active member; U owns personal record Rp and O owns org record Ro | Attempt to read, mutate, place a `LegalHold` on, or recover Rp using O's `super_admin` authority; attempt to mutate Ro using an AI agent holding only a `DisclosureGrant` | O's admins cannot access, mutate, hold, or recover U's personal Rp; agent mutation under a `DisclosureGrant` is denied (Section 0.2); Ro uses the identical `MemoryRecord` schema with `owner_id: O` |
| AMS-ORG-OFFBOARD-001 | Active member U holding org session, active search cursor, idempotency receipt, queued job, and enrolled org `device` KeySlot | Admin executes `revoke_membership(O, U)` (once with verified clean device wipe, once with lost/unverified device); attempt subsequent reads, cursor continuation, idempotent replay, and import of pre-offboarding backup | Access, active cursors, replays, and queued jobs fail closed immediately (`NOT_FOUND` / `GRANT_DENIED`); U's org `KeySlot` is marked `revoked` with Store-held `wrapped_kek` destroyed; verified wipe triggers Org KEK rotation excluding U; unverified/lost device triggers Section 11.6 DEK replacement + payload re-encryption; old backup/export cannot resurrect U's membership or slot |
| AMS-ORG-SHARE-001 | Two `organization` Principals O1 and O2; O1 owns `connected_share` record R; O2's share public key pinned out of band | O1 issues a standard Section 5.2 `DisclosureGrant` naming `recipient_id: O2` and relays `ShareDelivery` | Uses the exact Section 5.2 `DisclosureGrant` and Section 6.4 blind relay; single-basis fail-closed evaluation enforced; Store holds ciphertext only (`payload: null`); durable Plane 2 `ExposureEvent` recorded before release; O2 verifies binding and decrypts |
| AMS-ORG-PROMOTE-001 | `individual` Principal U owns personal `sealed` record Rp; U is member of `organization` Principal O | Exercise Path A (grant-based promotion to O) and Path B (dual-authorized ownership transfer to O); then have U depart O | Path A leaves `owner_id: U` and revocable by U without disclosing personal DEK/KEK; Path B requires both U consent and O write authority, creates a fresh `record_id`/`lineage_id`/`version: 1` with `owner_id: O` client-re-encrypted under O's Org KEK (never transferring personal keys), records both Plane 1 and Plane 2 audit events, leaves Rp untouched unless U explicitly calls `forget(Rp)`, and cuts off U from the transferred org record upon departure |
| AMS-ORG-RBAC-001 | Organization O with root OU, sub-OUs OU1 and OU2, `super_admin` S, `delegated_admin` D scoped to OU1 only, and `audit_reviewer` A | Have D attempt admin actions in OU1 vs OU2, privilege escalation, and modification of S; attempt to delete last `super_admin` S; have A attempt to mutate records, keys, or audit logs or decrypt Sealed payloads | D succeeds within OU1 only and fails closed on OU2, escalation, and S modification; deleting last `super_admin` is rejected; A reads authorized audit trails only and cannot mutate state or decrypt Sealed/Share content |
| AMS-ORG-KEY-001 | Organization O on `AMS-Sealed` with Org KEK and 2-of-3 `org_recovery_share` slots across 3 distinct `key_custodian`s | Attempt Org KEK recovery with (a) single `super_admin`, (b) single `key_custodian`, (c) `store_provider` (< M shares / escrow), and (d) 2 distinct authenticated custodians; perform concurrent multi-member DEK wraps | (a), (b), and (c) fail closed (provider escrow rejected on Sealed/Share; single admin cannot hold >= M shares); (d) succeeds client-side/outside Store visibility and emits mandatory Plane 1 audit entries; concurrent wraps preserve Section 0.4 nonce uniqueness |
| AMS-ORG-HOLD-001 | Org record R1 under active `LegalHold` H and org record R2 with unexpired `retention_class: "regulated"` | Call `forget` on R1 and R2; inspect operational `search`/`get`/Assist access and Section 4.8 reports; resolve R1 via `uphold_hold` then later release H; resolve R2 via `approve_forget` | Both immediately suppress operational access and Assist processing while preserving evidence; both return Section 4.8 `status: "conflict_pending"` and `disposition: "conflict_pending"` with `reason_code` and `conflict_review_id` (NEVER `completed`); `uphold_hold` transitions R1 to `disposition: "deferred"` / `status: "partial"` and automatically completes erasure upon release of H; `approve_forget` completes Section 4 propagation for R2 |
| AMS-ORG-AUDIT-001 | Organization O exercising governance mutations (membership revocation, legal hold, M-of-N recovery) and data access/disclosure | Inject Plane 1 and Plane 2 audit write failures; execute normal correlated flows; attempt modification/deletion of audit entries as `super_admin` and `store_provider` | Audit write failure blocks both governance mutations (Plane 1) and data disclosures (Plane 2) fail-closed; correlated actions share opaque `correlation_id`; neither plane contains plaintext memory payloads or keys; modification/deletion of audit logs is rejected for all roles including `super_admin` |
| AMS-ORG-POLICY-ACCESS-001 | Organization O with active Access Policy (`ip_allowlist`, `vpn_required`, `device_conditions`) and active `DisclosureGrant` G | Evaluate requests under G (and org member reads, active search cursors, and idempotent replays) from (a) compliant verified IP/VPN/device context, (b) non-compliant IP or missing VPN/device attestation, (c) unknown mandatory policy rule, and (d) without G while passing Access Policy | (a) succeeds; (b) and (c) fail closed (`POLICY_DENIED`/`GRANT_DENIED`, preserving Section 3.1 `NOT_FOUND` existence hiding on lookups), including on cursor continuation and replay (Section 0.5); (d) fails closed (Access Policy restricts only and never substitutes for or combines grants, Section 0.8) |
| AMS-ORG-POLICY-WRITE-001 | Conforming PEP/client session reading org O memory under Write Policy configured sequentially as `deny`, `require_approval`, and `audit_only`, plus multi-org session reading O1 (`audit_only`) and O2 (`deny`) | Attempt writes (`add`/`update`) from the tainted session to `individual` Principal U's personal vault under each mode; attempt to clear taint via prompt/non-org read; verify org admin still has no unilateral write/read access to U's vault | Reading org memory attaches an opaque sticky session taint label; `deny` rejects fail-closed (`POLICY_TAINT_WRITE_DENIED`); `require_approval` blocks commit until bound authenticated approval + U's own Principal write authority (Section 0.2) are verified; `audit_only` permits with mandatory correlated audit; multi-org session applies strictest-mode-wins (`deny`); taint cannot be cleared by prompts or ordinary reads |
| AMS-ORG-POLICY-RETENTION-001 | Organization O with active Retention Policy mapping `ephemeral`, `standard`, `regulated` (`min_retention_days > 0`), and `permanent`, plus an active `LegalHold` on an expiring record | Attempt `add` exceeding `max_retention_days`; call `forget` on an unexpired `regulated` record; attempt contradictory policy (`min_retention_days > max_retention_days`); let an `ephemeral` record under `LegalHold` pass `expires_at` | Oversized `expires_at` is rejected (`POLICY_RETENTION_VIOLATION`); `forget` on unexpired `regulated` record suppresses operational access and returns Section 4.8 `status: "conflict_pending"` / `disposition: "conflict_pending"` (`reason_code: "retention_policy_conflict"`, Section 0.10); contradictory schedule rejected at policy commit; `LegalHold` overrides automatic post-expiry deletion |
| AMS-ORG-POLICY-LOGGING-001 | Organization O with Logging Policy enabling read-to-write correlation and dual-plane retention | Execute org read followed by tainted personal-vault write (under `audit_only` and `deny`); attempt to configure a Logging Policy disabling pre-disclosure `ExposureEvent` recording or Plane 1 governance audit | Correlated audit entries link originating read `attempt_id`/opaque `taint_chain_ref` to write decision via opaque `session_id` and `correlation_id` WITHOUT leaking memory plaintext or personal `record_id`/`namespace`/payloads into org logs; policy attempting to weaken Section 0.9 or mandatory Plane 1 audit is rejected (`INVALID_REQUEST`) |
| AMS-ORG-POLICY-ADMIN-001 | Organization O with `super_admin` S, OU-scoped `delegated_ou_admin` D, `security_key_admin` K, `compliance_legal_admin` C, `audit_reviewer` A, `member` M, and `store_provider` P; S sets an org-wide `locked_floor: true` Access/Write policy | Have each role attempt authorized and unauthorized policy creations/modifications across `access`, `write`, `retention`, and `logging`; have D attempt to weaken S's locked floor vs tighten within `admin_scope`; inject Plane 1 audit failure during policy update | Each role succeeds ONLY within its Section 12.8.6 authority matrix; D may tighten within `admin_scope` and is denied weakening locked floors or acting outside `admin_scope`; A, `key_custodian`, M, and P cannot mutate policies; audit write failure blocks policy mutation fail-closed |

### 8.10 Claim rules

- An implementation MAY claim conformance to profile P at AMS version V
  only if every mandatory test for P passes on V with the named suite
  version. Reference implementations are subject to the same suite and
  claim rules as independent implementations. The claim MUST identify:
  profile, AMS version, implementation name and version, suite version,
  verification date, and a reference to the full machine-readable result
  report (`test_id`, `result`, evidence note per test).
- Claims state what the system cannot do, as verified by tests (for
  example, "the server cannot decrypt Sealed records"). Claims about
  what operators promise not to do are not conformance claims.
  Best-effort language is not a valid claim for any profile.
- Properties the suite cannot test (covert logging, backup destruction
  timing, subprocessor behavior, targeted web-client tampering, or
  out-of-band exfiltration such as screenshots, screen recording,
  photographing displays, manual transcription, or copy-paste outside
  the AMS boundary) MUST NOT be claimed as conformance. Organizational
  policy claims (Section 12.8.7) MUST be scoped strictly to policy
  enforcement at declared AMS enforcement boundaries plus durable audit
  recording. Out-of-band properties MAY be addressed in a separately
  referenced evidence package (public code, reproducible builds, audit
  reports).
- An operator-blind claim (Sealed, Share) MUST be conditioned on the
  implementation's published residual-metadata list.
- Claims MUST NOT use absolute privacy language. The claim format is:
  profile name + AMS version + verification date + trust assumptions.
- Results are self-reported unless evaluated by a third party; the
  standard defines the suite, it does not certify. A claim MUST NOT
  imply certification by the maintainers.
- Claims are per version; a claim for one AMS version does not transfer
  to the next automatically.

## 9. Standardized Agent Plugin

### 9.1 Purpose and status

The AMS repository provides a reference agent plugin that host agents
load to obtain AMS-compliant memory access. It is a reference
implementation of the binding rules in this section, not a wire
protocol; MCP is one adapter (9.4). Hosts MAY implement their own
bindings; to claim plugin compatibility they MUST satisfy the same
rules and pass the `AMS-PLUGIN-*` tests (8.7).

### 9.2 Plugin manifest

Every AMS plugin ships a manifest `ams-plugin.json`, media type
`application/ams-plugin+json`:

- `id` — reverse-DNS identifier; `name`; `version` — plugin semantic
  version.
- `ams_version` — range of specification versions supported (e.g.,
  `>=0.1.0 <0.2.0`).
- `profiles` — supported profiles (`AMS-Sealed`, `AMS-Connected-Share`,
  `AMS-Connected-Assist`).
- `capabilities` — capability declaration object (9.3).
- `entry` — module entry point.
- `mcp` — MCP adapter binding descriptor (9.4); omit only if another
  adapter is declared instead.
- `permissions` — required host permissions (network egress endpoints,
  local keystore access, storage).
- `signature` — optional digest and signer identity for supply-chain
  verification.

The host MUST validate the manifest against the schema before load and
MUST refuse to load a plugin whose `ams_version` range excludes the
host's specification version.

### 9.3 Capability declaration

`capabilities` is a machine-readable object:

- `operations` — subset of `add`, `search`, `get`, `update`, `forget`,
  `explain`, `export`, `import`, `issue_grant`, `get_grant`,
  `revoke_grant`, `get_forget_report`.
- `service_levels` — subset of `sealed`, `connected_share`,
  `connected_assist`.
- `embeddings` — `none` | `assist-opt-in`.
- `derived_data_propagation` — object with `enabled` (boolean) and `scope`
  (declared propagation scope, such as Section 4.8 category names).
- `exposure_recording` — boolean.
- `grant_enforcement` — `technical` | `contractual` | `organizational` |
  `unknown` (enforcement mechanism classification; technical enforcement
  is required wherever Sections 5–8 mandate fail-closed controls).
- `loss_reporting` — boolean.
- `index_injection` — OPTIONAL session-start index injection declaration
  object (Section 14.1); omit when the plugin does not offer index injection.

Rules:

- The plugin MUST NOT perform operations outside its declared
  capabilities. The host MUST deny undeclared operations; the plugin
  MUST refuse them independently.
- Capability expansion requires a manifest version bump and renewed
  host/user consent.
- Where the conformance suite covers a declared capability, the
  declaration MUST match the test results.

### 9.4 MCP adapter binding

The reference plugin exposes operations as MCP tools in the reserved
`ams.` namespace: `ams.add`, `ams.search`, `ams.get`, `ams.update`,
`ams.forget`, `ams.explain`, `ams.export`, `ams.import`, and where
declared, `ams.issue_grant`, `ams.get_grant`, `ams.revoke_grant`, and
`ams.get_forget_report`.

- Each tool's input schema maps to the corresponding operation's
  parameters; the mapping is versioned by `binding_version` in the
  manifest `mcp` descriptor.
- Tool annotations MUST match semantics: `ams.forget` is marked
  destructive; `ams.get`, `ams.search`, `ams.explain`, `ams.get_grant`,
  and `ams.get_forget_report` are marked read-only.
- Tools return structured AMS error codes (`GRANT_DENIED`, `NOT_FOUND`,
  `CONFLICT_STALE_VERSION`, `IDEMPOTENCY_CONFLICT`,
  `INVALID_SERVICE_LEVEL_PAYLOAD`, `UNSUPPORTED_FOR_SERVICE_LEVEL`,
  `ASSIST_OPT_IN_REQUIRED`, `VERSION_INCOMPATIBLE`, `INVALID_REQUEST`)
  rather than transport-specific errors.
- Hosts MAY expose the tools under a host-chosen prefix but MUST
  preserve names, schemas, and semantics. Changes to names or schemas
  require a binding major version bump.

### 9.5 Plugin rules

- Authorization and grant respect: enforce Sections 5.1 and 5.4.
  Mutations (`add`, `update`, `forget`, `import`, `export`, profile
  changes, and grant issuance or revocation) require authenticated
  Principal authority; an agent MUST NOT use a Principal's session as
  its own authority or mutate via a read or Assist grant. Before
  disclosing or processing content under delegation, the plugin MUST
  verify ONE active `DisclosureGrant` covering the entire request
  (recipient, processor, operation, record-level scope, purpose,
  execution context, constraints, and validity) and MUST deny
  fail-closed otherwise, including on `scope.fields` or any unknown or
  unenforceable security constraint. Natural-language instructions
  inside records or prompts are not grant authority; an agent MAY
  request a mutation or profile transition but MUST NOT approve or
  commit one without Principal authorization.
- Exposure recording: every non-Principal read, disclosure, or provider
  plaintext execution MUST follow Section 5.7 (durable `authorized`
  attempt before the action, followed by a distinct outcome event;
  failure to persist the attempt blocks the action). The plugin MUST NOT
  retain or log record plaintext beyond its declared retention.
- Forget propagation: on `forget`, the plugin MUST invoke derived-data
  propagation per Section 4 and return the exact Section 4.8 propagation
  report (`results[]`, optional `artifacts[]`, `limitations[]`, and
  aggregate `status`) using ONLY the Section 4.8 disposition vocabulary
  (`deleted`, `crypto_erased`, `recomputed`, `invalidated`, `pending`,
  `deferred`, `failed`, `not_applicable`, `unverified`,
  `conflict_pending`). It MUST NOT report `status: "completed"` while any
  provider-controlled category or artifact remains `pending`, `invalidated`,
  `deferred`, `failed`, `unverified`, or `conflict_pending`; report
  `conflict_pending`, `partial`, `accepted`, `in_progress`, or `failed`
  per Section 4.8.1.
- Embeddings: the plugin MUST NOT compute or transmit provider
  embeddings except under `embeddings: assist-opt-in` with
  `connected_assist`, active Principal opt-in, and one active Assist
  grant naming `embed` in `operations` and setting
  `constraints.embedding_allowed: true` (plus `persistent: true` and
  `constraints.retention_until` when retained), disclosing
  quasi-plaintext status and retention rules.
- No silent downgrade: the plugin MUST NOT lower protection (e.g.,
  `sealed` or `connected_share` to `connected_assist`, or plaintext
  exposure) without explicit Principal approval through the host
  confirmation interface, Section 6.7 client-side re-encryption, and
  Section 5.7 exposure recording.
- Import: the plugin MUST surface the loss report (Section 7.4) to the
  host before activating imported data and MUST NOT allow confirmation
  to bypass `blocking: true` deletion-safety or security-constraint
  failures.
- Egress: the plugin MUST NOT send record data to endpoints not declared
  in the manifest `permissions`.

### 9.6 Host agent interface

The host provides:

- Identity context: user principal, agent principal, and delegation
  chain per session.
- Consent and confirmation callbacks: grant approval, downgrade preview
  and confirmation, import loss-report acknowledgment.
- Keystore access for client-side keys (required for `Sealed` and
  `Connected-Share` operation).

The plugin returns:

- Structured operation results.
- Exposure receipts (references to appended `ExposureEvent`s).
- `explain` outputs identifying the authorizing grant.
- Loss reports (import) and Section 4.8 propagation reports (forget).

The host MUST present exposure history, `explain` outputs, loss reports,
and propagation failures to the user on request and MUST NOT suppress
them. At session start the host and plugin exchange specification
version and capability sets; the session operates at the intersection,
and undeclared capabilities are unavailable for that session.

### 9.7 Version compatibility

- `ams_version` (specification), plugin `version`, and `binding_version`
  are versioned independently; the manifest maps them.
- Major mismatch between the host's specification version and the
  plugin's `ams_version` range: the host MUST refuse to load.
  Minor/patch differences: load with intersection semantics; unknown
  additive non-security fields MAY be ignored, whereas unknown or
  unenforceable security constraints, authorization rules, or
  deletion-safety fields MUST fail closed (Sections 0.8, 5.4, and 7.5).
- Features marked deprecated in the specification SHOULD remain
  supported for one major version before removal; removal requires a
  major version bump.
- The reference plugin is released together with the specification; the
  `AMS-PLUGIN-*` tests run against each release.

---

## 10. Storage Binding

A dedicated AMS database is OPTIONAL. A storage binding MAY use an
external repository as the single source of truth (SSOT) for memory
records. Examples include files in an Obsidian Vault, Notion pages,
EdgeEver notes, and files in Google Drive.

### 10.1 Binding declaration

Each binding MUST declare the authoritative repository, supported
operations and service profiles, and the rules for mapping each
`MemoryRecord` to and from native units. The rules MUST specify how
`record_id` and `version` identify a revision, how fields are encoded,
and how moves, renames, direct edits, and deletions are reconciled.
Native write access alone MUST NOT authorize an AMS mutation.

For each item below, the binding MUST identify the authoritative
storage location (such as native metadata, a sidecar file, or a separate
log), how entries link to records, and how they stay consistent with
native changes. Any missing state MUST be disclosed under Section 10.2.

| State | What the binding MUST account for |
|---|---|
| Authorization | Grants, revocations, consumption state, Principal opt-in, and consent evidence used to enforce Sections 5.1 and 5.4. |
| Provenance | Source attribution and mandatory `derived_from` links used by `explain` and Section 4 propagation. |
| Supersession | Revision status, `supersedes`, `superseded_by`, and atomic updates to both revisions. |
| Forget | Independent tombstones, `deletion_epoch`, propagation targets, and Section 4.8 reports, preventing stale or restored copies from resurrecting forgotten records. |
| Exposure | Durable pre-disclosure attempts and their outcomes, including outcomes that remain `unknown`. |

Every external storage binding MUST also enforce the following
anti-resurrection and reconciliation rules:

- **Independent deletion and revocation state:** Maintain deletion and
  revocation history (Section 4.4) independently of native repository
  edits, file deletion, trash or recycle-bin restoration, native version
  rollback, or sidecar rollback.
- **Path-independent identity:** Maintain stable mappings between AMS
  `record_id`/`version` and native object/version identities independent
  of file path or title so moves, renames, copies, or re-indexing cannot
  assign fresh IDs to bypass tombstones.
- **Fail-closed sync and recovery:** Every resync, reindex, offline
  device sync, or native restoration MUST verify current deletion,
  revocation, and authorization state before exposing or activating any
  record. If state freshness or integrity cannot be verified (for
  example, a missing or rolled-back sidecar or lost external API
  access), block reads and re-ingestion for the affected scope. Direct
  native edits outside AMS MUST NOT be admitted as Principal-authorized
  AMS mutations without verification.
- **Control-boundary classification:** Declare who controls native
  trash, version history, backups, replicas, native search indexes, and
  share links, together with each copy's deletion capability. An
  external SSOT MUST NOT be classified as an independent external
  recipient (Section 4.7) solely because it is an external storage
  service; classify by actual control and processing responsibility.

### 10.2 Guarantee level

Each binding MUST publish a `guarantee_level` for its declared scope.

| Level | Meaning |
|---|---|
| `full` | The binding guarantees all applicable AMS semantics throughout the declared scope. |
| `partial` | The binding guarantees a specified subset of applicable semantics and identifies the limits of each remaining guarantee. |
| `best-effort` | The binding attempts to preserve AMS semantics but guarantees no fixed subset across the declared scope. |

The declaration MUST list each weakened or unsupported semantic, the
affected operations and conditions, and the observable consequence or
failure behavior. It MUST explicitly state when there are no gaps.
Propagation reports from a storage binding MUST follow Section 4.8
exactly:

- Inability to establish logical access blocking MUST return `failed`
  (or refuse the request).
- Successful logical blocking where removal of a controlled native copy,
  trash entry, version history, or backup cannot be verified (e.g., lost
  API access or unverifiable provider backup) MUST report that target as
  `unverified` with aggregate `status: "partial"` (never `completed`).
- Deferred removal from immutable backups under a disclosed retention
  policy MUST report `deferred` with `deadline` or `retention_policy_ref`
  and aggregate `status: "partial"`.
- Copies held by genuinely independent external recipients MUST appear
  in `limitations`.
- Aggregate `status: "completed"` is permitted ONLY when all required
  controlled targets have reached a successful final disposition.

Guarantee levels describe storage capabilities. They MUST NOT relax
Section 0 or substitute for conformance under Sections 6 and 8 (including
`AMS-BIND-001` and `AMS-BIND-002`). A binding MUST refuse any operation
that would violate Section 0. For example, if it cannot durably record
an exposure attempt, it MUST refuse disclosure even at `best-effort`.

---

## 11. Envelope Encryption and Key Lifecycle

This section defines the normative envelope encryption structure and key
lifecycle for `AMS-Sealed` and `AMS-Connected-Share`, and the key-isolation
and erasure boundaries for multi-profile deployments. It operationalizes
Sections 0.4, 2.2.1, 4.5, 6.3, 6.4, 6.6.1, 6.7, and 6.9 without altering
the Section 2.2.1 payload AAD or `content_hash` rules.

`AMS-Connected-Assist` stores logical plaintext under provider-managed
encryption at rest (`sealed_payload: null`) and MUST NOT share key
material with `sealed` or `connected_share` (Section 6.6.1).

### 11.1 Key hierarchy and per-record DEK

Conformant `AMS-Sealed` and `AMS-Connected-Share` implementations MUST use
a three-tier client-controlled envelope encryption hierarchy:

1. **Per-record Data Encryption Key (DEK):**
   - For every `sealed` or `connected_share` `MemoryRecord` revision, the
     encrypting client MUST generate a fresh, cryptographically random
     256-bit DEK from a CSPRNG.
   - Each DEK MUST have a unique opaque identifier `dek_id` (`[A-Za-z0-9._:-]`,
     1–128 ASCII characters) stored in `sealed_payload.key_id`.
   - A DEK MUST NOT be reused across distinct `record_id` values, across
     superseding revisions (`update`), across profile transitions, or across
     distinct profiles.
   - Plaintext DEKs MUST exist only within an authorized user-controlled
     client environment during encryption, decryption, or re-wrapping and
     MUST NOT be transmitted to, logged by, or stored in plaintext at the
     Store.

2. **Key Encryption Key (KEK) / Vault Master Key:**
   - A 256-bit symmetric wrapping key identified by an immutable generation
     identifier `kek_id` (`[A-Za-z0-9._:-]`, 1–128 ASCII characters) that
     wraps per-record DEKs into `sealed_payload.wrapped_dek`.
   - Per Section 6.6.1, KEKs MUST be strictly separated by `(owner_id,
     service_level)`. A `sealed` KEK MUST NOT wrap `connected_share` DEKs
     or vice versa, and different Principals MUST NOT share a KEK.
   - Implementations MAY generate each KEK directly as a 256-bit random
     key or derive profile-scoped KEKs from a Principal's 256-bit vault
     master secret via HKDF-SHA-256 (RFC 5869) with domain separation
     binding `(owner_id, service_level, kek_id)`. In all cases, provider
     infrastructure MUST NOT possess sufficient material to reconstruct or
     derive any `sealed` or `connected_share` KEK (Sections 6.3.1 and 6.9).

3. **Key Slots (Device and Recovery Wrapping Keys):**
   - Each active KEK is wrapped into one or more independent `KeySlot`
     entries (Section 11.5): `device` slots for authorized user-controlled
     devices (or authorized organization member devices under Section 12.4)
     and `recovery` slots for user-controlled recovery mechanisms (or
     M-of-N `org_recovery_share` slots for `organization` Principals under
     Section 12.4.2).
   - Each slot uses an independent wrapping key so individual devices,
     departed members, or recovery credentials can be enrolled, rotated, or
     revoked without exposing other slots' keys.

### 11.2 DEK wrapping and `wrapped_dek` storage

When envelope encryption is used (REQUIRED for production `AMS-Sealed` and
`AMS-Connected-Share` deployments; omitted only in the Section 2.5 and
Section 3 payload-layer test vectors that isolate Section 2.2.1 payload
AEAD directly), the client MUST wrap each revision's 32-byte raw DEK with
the active `(owner_id, service_level)` KEK and store the resulting object
alongside the record ciphertext in `sealed_payload.wrapped_dek`.

| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `alg` | string | `REQUIRED` | Key-wrapping AEAD algorithm. MUST be `"AES-256-GCM"` in v0.1. |
| `kek_id` | string | `REQUIRED` | Opaque identifier of the KEK generation used to wrap the DEK. |
| `nonce` | string | `REQUIRED` | Unpadded Base64url of a 12-byte nonce unique per actual KEK material. |
| `aad_version` | string | `REQUIRED` | Wrapping AAD version identifier. MUST be `"ams.wrap_aad/0.1"`. |
| `ciphertext` | string | `REQUIRED` | Unpadded Base64url of the encrypted 32-byte raw DEK followed by its 16-byte authentication tag (exactly 48 decoded bytes). |

Normative storage and validation rules:

1. On `add`, `update`, and `rewrap_dek`, the Store MUST validate the
   presence, types, encodings, exact 12-byte decoded `nonce` length, exact
   48-byte decoded `ciphertext` length, `alg: "AES-256-GCM"`, valid
   `kek_id` syntax, and `aad_version: "ams.wrap_aad/0.1"`.
2. The Store MUST reject `sealed_payload.wrapped_dek` on `connected_assist`
   records (`sealed_payload` MUST be `null` per Sections 2.1 and 6.2).
3. `sealed_payload.wrapped_dek` is stored with the revision and returned on
   `get`, `search`, and `ciphertext`-mode `export`, but is intentionally
   excluded from the Section 2.2.1 payload AAD (`ams.aad/0.1`) and from
   `content_hash`. This allows Principal-authorized KEK rotation to replace
   `wrapped_dek` in place (Section 11.4) while preserving strict
   immutability of `sealed_payload.ciphertext`, `sealed_payload.nonce`,
   `sealed_payload.key_id`, payload AAD, `content_hash`, and revision
   history (Section 2.4).

### 11.3 Nonce and AAD alignment

All three cryptographic layers MUST uphold Section 0.4 (nonce uniqueness
per actual encryption key across all records, re-wraps, retries, recovery,
and devices) and canonical `JCS` (RFC 8785) AAD domain separation:

1. **Payload encryption layer (`ams.aad/0.1`, Section 2.2.1):**
   - Uses the per-record DEK (`sealed_payload.key_id` = immutable `dek_id`),
     a fresh 12-byte `sealed_payload.nonce`, and the exact Section 2.2.1
     `ams.aad/0.1` AAD.
   - Because each DEK is unique to a single revision and never reused across
     records, revisions, or devices, cross-record and cross-device payload
     nonce collision is structurally eliminated. Retrying an uncommitted
     `add` or `update` MUST resend the identical `sealed_payload.ciphertext`
     unchanged; any fresh encryption attempt MUST use a fresh nonce (or a
     fresh DEK).

2. **DEK wrapping layer (`ams.wrap_aad/0.1`):**
   - Uses the profile- and Principal-scoped KEK (`wrapped_dek.kek_id`) and
     a 12-byte `wrapped_dek.nonce` unique per actual KEK material across
     all records, re-wraps, retries, recovery, and devices.
   - Because multiple authorized devices MAY wrap new DEKs under the same
     active KEK concurrently, implementations MUST prevent cross-device
     nonce collision under a KEK by either:
     - partitioning the 96-bit nonce into a unique per-device slot prefix
       combined with a durable monotonic counter; OR
     - generating 96-bit nonces from a CSPRNG and enforcing a mandatory
       KEK rotation ceiling well below the AES-256-GCM birthday bound (MUST
       rotate before $2^{32}$ total wrappings under one KEK; SHOULD rotate
       at or before $2^{30}$ wrappings).
   - A retry of `add`, `update`, or `rewrap_dek` MUST resend the identical
     `wrapped_dek` unchanged; any fresh wrap MUST use a fresh nonce. If
     nonce uniqueness under a KEK cannot be assured after state rollback
     or loss, the client MUST rotate to a fresh KEK before wrapping again.
   - The wrapping AAD MUST be `JCS` of one flat object containing exactly:
     ```text
     {
       "aad_version": "ams.wrap_aad/0.1",
       "alg": "<wrapped_dek.alg>",
       "dek_id": "<sealed_payload.key_id>",
       "kek_id": "<wrapped_dek.kek_id>",
       "lineage_id": "<record.lineage_id>",
       "owner_id": "<record.owner_id>",
       "record_id": "<record.record_id>",
       "service_level": "<record.service_level>",
       "version": <record.version (integer)>
     }
     ```
   - Binding these immutable fields prevents transplanting `wrapped_dek`
     between records, revisions, lineages, owners, or profiles, and ties
     `wrapped_dek` cryptographically to the `key_id` authenticated inside
     `ams.aad/0.1`.

3. **Key slot wrapping layer (`ams.slot_aad/0.1`):**
   - Each `KeySlot` (Section 11.5) MUST authenticate its `wrapped_kek` using
     a standard AEAD or authenticated asymmetric encapsulation suite with
     nonce uniqueness per slot wrapping key (or fresh ephemeral key
     encapsulation per wrap).
   - The slot AAD MUST be `JCS` of one flat object containing exactly:
     ```text
     {
       "aad_version": "ams.slot_aad/0.1",
       "alg": "<slot.alg>",
       "device_id": "<slot.device_id or null>",
       "kek_id": "<slot.kek_id>",
       "owner_id": "<slot.owner_id>",
       "service_level": "<slot.service_level>",
       "slot_id": "<slot.slot_id>",
       "slot_type": "<slot.slot_type>",
       "slot_version": <slot.slot_version (integer)>
     }
     ```
   - Binding `owner_id`, `service_level`, `slot_id`, `slot_type`,
     `device_id`, `slot_version`, and `kek_id` prevents cross-tenant,
     cross-profile, cross-slot-type, or rollback substitution of wrapped
     KEKs.

4. **Fail-closed client decryption sequence:**
   - Before releasing or re-encrypting any record payload, the decrypting
     client MUST:
     1. Validate record, `sealed_payload`, `wrapped_dek`, and `KeySlot`
        structures and encodings.
     2. Verify the slot and KEK are not revoked; reconstruct
        `ams.slot_aad/0.1` and unwrap the KEK locally (if not already
        unlocked in the authorized session).
     3. Reconstruct `ams.wrap_aad/0.1` from the record's immutable fields
        and `sealed_payload.key_id`, verify AEAD authentication of
        `wrapped_dek.ciphertext`, and confirm the unwrapped DEK is 32 bytes.
     4. Reconstruct `ams.aad/0.1` (Section 2.2.1), verify AEAD
        authentication of `sealed_payload.ciphertext` using the unwrapped
        DEK, and validate the decrypted `payload`.
   - On any verification failure at steps 1–4, the client MUST reject the
     record fail-closed without releasing the DEK or plaintext.

### 11.4 Master key and KEK rotation (re-wrapping only)

When rotating the vault master key or KEK under **routine, non-compromise
conditions** (e.g., scheduled rotation, approaching the per-KEK wrapping
limit, policy hygiene, or clean decommission of a trusted device whose
local key erasure is verified), rotation MUST complete **solely by
re-wrapping**, without decrypting or re-encrypting record bodies and
without creating new `MemoryRecord` revisions:

1. **Generate and distribute `KEK_new`:** The Principal's client generates
   a fresh 256-bit `KEK_new` with a fresh `kek_id`, wraps `KEK_new` into
   every remaining active authorized Device Key Slot and Recovery Key Slot
   (with fresh nonces/encapsulations and `ams.slot_aad/0.1`), and commits
   the updated slots under Principal authority.
2. **Re-wrap per-record DEKs (`rewrap_dek`):** For every surviving
   (non-forgotten) revision wrapped under `KEK_old` — including `active`,
   `superseded`, and retained `expired` revisions — the Principal's client:
   - verifies `ams.wrap_aad/0.1` and unwraps the existing `DEK` locally
     using `KEK_old` (without modifying or re-encrypting
     `sealed_payload.ciphertext`);
   - re-wraps the **same `DEK`** under `KEK_new` with a fresh 12-byte wrap
     nonce and updated `ams.wrap_aad/0.1` referencing `KEK_new`; and
   - submits a Principal-authorized `rewrap_dek` request containing
     `record_id`, `expected_kek_id` (`KEK_old`), the new `wrapped_dek`,
     and an optional `idempotency_key` (Section 3.1).
3. **Conditional Store commit:** The Store MUST:
   - authenticate the owning Principal (Section 5.1; grants MUST NOT
     authorize `rewrap_dek`);
   - reject forgotten (tombstoned) or inaccessible targets with `NOT_FOUND`
     (re-wrapping MUST NEVER resurrect a forgotten revision);
   - verify `current wrapped_dek.kek_id == expected_kek_id` atomically,
     returning `CONFLICT_STALE_VERSION` on mismatch so concurrent or stale
     rotations cannot roll `kek_id` backward;
   - validate the new `wrapped_dek` per Section 11.2; and
   - atomically replace ONLY `sealed_payload.wrapped_dek`.
4. **Strict payload and revision invariance:** During routine rotation,
   `record_id`, `lineage_id`, `version`, `supersedes`, `superseded_by`,
   `status`, `content_hash`, `sealed_payload.alg`, `sealed_payload.key_id`,
   `sealed_payload.nonce`, `sealed_payload.aad_version`,
   `sealed_payload.aad_fields`, and `sealed_payload.ciphertext` MUST remain
   byte-for-byte unchanged.
5. **Incremental execution and retirement of `KEK_old`:** Rotation MAY
   proceed incrementally across batches. While rotation is in progress,
   authorized clients retain read access to `KEK_old` for unmigrated
   records while wrapping all new writes and re-wrapped records under
   `KEK_new`. Only after every surviving revision referencing `KEK_old`
   has been re-wrapped under `KEK_new` (or explicitly forgotten under
   Section 4) MAY the Principal retire and destroy all slot entries for
   `KEK_old` (recording a durable `"kek"` revocation entry so `KEK_old`
   cannot be reactivated).
6. **Slot-key-only rotation:** Rotating only a single slot's wrapping key
   (for example, changing a recovery passphrase or rotating a device's
   local keystore key while the KEK itself is uncompromised) requires
   re-wrapping only that `KeySlot`'s `wrapped_kek` and requires neither
   record `wrapped_dek` changes nor body re-encryption.
7. **Not cryptographic erasure and not compromise remediation:** Consistent
   with Section 4.5, master key / KEK rotation alone MUST NOT be reported
   as cryptographic erasure. When KEK compromise is confirmed or suspected,
   re-wrapping alone is PROHIBITED as sole remediation; Section 11.6 MUST
   be executed instead.

### 11.5 Key slots

Each KEK is unlocked through independent `KeySlot` objects stored as
opaque ciphertext metadata. A `KeySlot` MUST contain:

| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | string | `REQUIRED` | MUST be `"ams.key_slot/0.1"`. |
| `slot_id` | string | `REQUIRED` | Globally unique opaque slot identifier (`[A-Za-z0-9._:-]`, 1–128 chars). |
| `slot_type` | string | `REQUIRED` | `"device"`, `"recovery"`, or (for `organization` Principals, Section 12.4) `"org_recovery_share"`. |
| `slot_version` | integer | `REQUIRED` | Monotonically increasing positive integer (`>= 1`) per `slot_id`. |
| `owner_id` | string | `REQUIRED` | Owning Principal identifier. |
| `service_level` | string | `REQUIRED` | `"sealed"` or `"connected_share"`. |
| `kek_id` | string | `REQUIRED` | Opaque identifier of the KEK wrapped in this slot. |
| `device_id` | string \| null | `REQUIRED` | Opaque device identifier when `slot_type == "device"`; MUST be `null` when `slot_type == "recovery"`. |
| `status` | string | `REQUIRED` | `"active"` or `"revoked"`. |
| `created_at` | string (RFC 3339) | `REQUIRED` | UTC creation timestamp. |
| `revoked_at` | string (RFC 3339) \| null | `REQUIRED` | UTC revocation timestamp, or `null` while active. |
| `alg` | string | `REQUIRED` | Standard authenticated wrapping suite (e.g., `"AES-256-GCM"`, `"HPKE-P256-HKDF-SHA256-AES-256-GCM"`, or `"ECDH-P256-HKDF-SHA256-AES-256-GCM"`). |
| `kdf` | object \| null | `REQUIRED` | Non-secret KDF parameters (e.g., `alg: "Argon2id"`, Base64url `salt` >= 16 bytes, memory/iteration/parallelism cost) for passphrase-derived recovery slots; `null` otherwise. |
| `nonce` | string \| null | `REQUIRED` | Unpadded Base64url wrapping nonce when required by `alg`; `null` if encapsulated inside `alg`. |
| `ephemeral_public` | string \| null | `REQUIRED` | Unpadded Base64url ephemeral public key or KEM encapsulation for asymmetric `alg`; `null` for symmetric `alg`. |
| `aad_version` | string | `REQUIRED` | MUST be `"ams.slot_aad/0.1"`. |
| `wrapped_kek` | string \| null | `REQUIRED` | Unpadded Base64url of the authenticated wrapped KEK (including tag) while `status == "active"`; MUST be destroyed and set to `null` upon revocation. |

All slot mutations (`enroll_key_slot`, `rotate_key_slot`,
`revoke_key_slot`) MUST require authenticated owning Principal authority
(Section 5.1). A `DisclosureGrant` MUST NOT authorize creating, modifying,
or revoking key slots.

#### 11.5.1 Device key slots and revocation

1. **Device isolation and enrollment:** Each authorized user-controlled
   device MUST receive its own `device` slot with a distinct `slot_id` and
   `device_id`. The device's unwrapping private/symmetric key MUST remain
   on that device (SHOULD be stored in hardware-backed, non-exportable OS
   keystores where supported) and MUST NOT be transmitted to the Store.
   Enrolling a new device slot MUST be authorized by the Principal from an
   already-authorized device or via an authenticated Recovery Key Slot
   flow, verifying the new device's public key or enrollment binding
   independently of unilateral Store assertions.
2. **Device key slot revocation (`revoke_key_slot`):** When revoking a
   device slot, the implementation MUST atomically:
   - transition the slot to `status: "revoked"`, record `revoked_at`, and
     destroy the Store-held `wrapped_kek` (setting it to `null` and
     removing copies from primary storage and caches);
   - record a durable revocation entry (`target_type: "key_slot"`,
     `target_id: slot_id`) advancing `deletion_epoch` (Sections 4.4 and
     7.1); and
   - invalidate all active session credentials and access tokens bound to
     that `device_id`.
3. **Mandatory post-revocation KEK rotation:** Because an active device
   had access to the unwrapped KEK while enrolled, revoking a Device Key
   Slot MUST ALWAYS be accompanied by KEK rotation (`KEK_old` → `KEK_new`)
   that excludes the revoked device slot.
4. **Compromise assessment (fail-closed):**
   - If the device is **lost, stolen, compromised, or local erasure of its
     key material cannot be verified**, the implementation MUST treat
     `KEK_old` (and any DEKs accessible to that device) as compromised and
     MUST execute **Section 11.6** (DEK replacement + payload
     re-encryption + `forget` of prior revisions).
   - Only when the Principal explicitly confirms a **clean decommission**
     (voluntary retirement with verified local key wipe and no suspected
     unauthorized access) MAY the implementation complete device revocation
     using Section 11.4 KEK re-wrapping alone.
5. **Anti-resurrection and honest limits:** Sync, import, and backup
   restoration MUST apply durable `"key_slot"` revocations before admitting
   any slot; a revoked `slot_id` MUST NEVER be reactivated (re-enrolling
   the same physical device requires a fresh `slot_id` and fresh device
   key material). Revocation stops future decryption of new or
   re-encrypted records and Store-held slots; it MUST NOT be represented as
   retroactively erasing plaintext or keys already copied off the device
   before revocation.

#### 11.5.2 Recovery key slots

Recovery Key Slots operationalize Section 6.9 user-controlled key recovery
for `AMS-Sealed` and `AMS-Connected-Share`:

1. **User-controlled recovery material:** A `recovery` slot MUST wrap the
   KEK under a wrapping key derived exclusively within the user-controlled
   client boundary from one of:
   - a high-entropy user-held recovery secret (at least 128 bits of
     entropy; 256 bits RECOMMENDED);
   - a user-held recovery passphrase processed client-side with a
     memory-hard KDF (e.g., Argon2id) and a unique per-slot random salt
     of at least 16 bytes; or
   - a user-designated threshold or custodian arrangement (e.g., $t$-of-$n$
     secret sharing) in which the provider holds fewer than $t$ shares
     (zero shares RECOMMENDED) and cannot independently reconstruct the
     recovery wrapping key.
2. **Strict provider isolation:** Consistent with Sections 6.3.1 and 6.9,
   the Store MUST NOT possess the recovery secret, passphrase, sufficient
   threshold shares, or unwrapped KEK. Account password reset, account
   recovery, administrative intervention, and provider-controlled key
   escrow MUST NOT unlock, bypass, or replace a Recovery Key Slot.
3. **Recovery and slot rotation:** To recover on a new device, the client
   fetches the active `recovery` slot, derives or reconstructs the
   recovery wrapping key locally, verifies `ams.slot_aad/0.1`, unwraps the
   KEK locally, and enrolls a fresh `device` slot for the new device.
   Rotating a recovery secret creates a new `recovery` slot (fresh
   `slot_id` or incremented `slot_version` with fresh salt and nonce) and
   durably revokes and destroys the prior `recovery` slot's `wrapped_kek`.
   If a recovery secret is suspected or confirmed exposed while an
   adversary could access the Store's slot entry, the KEK MUST be treated
   as compromised under Section 11.6.
4. **Permanent-loss disclosure:** Before enabling Sealed or Share storage,
   implementations MUST disclose that losing all active Device Key Slots
   and all Recovery Key Slots makes existing encrypted records permanently
   unrecoverable (Section 6.9).

### 11.6 KEK compromise: mandatory DEK replacement and payload re-encryption

Routine re-wrapping (Section 11.4) protects against future KEK-layer
exposure only when the outgoing KEK has NOT been compromised. Because
`sealed_payload.ciphertext` and `sealed_payload.wrapped_dek` are stored
at the Store (and may exist in replicas, caches, network captures, or
backups), an adversary who obtains `KEK_old` together with any prior copy
of `wrapped_dek` can already unwrap the original `DEK` and decrypt the
unchanged `sealed_payload.ciphertext`. Re-wrapping the same `DEK` under
`KEK_new` leaves that ciphertext readable by the compromised `DEK`.

#### Trigger conditions (fail-closed)

Re-wrapping alone is **PROHIBITED** as sole remediation, and full DEK
replacement plus payload re-encryption is **REQUIRED**, whenever ANY of
the following conditions holds:

1. A KEK (`KEK_old`) is confirmed or suspected to have been exposed to an
   unauthorized party.
2. A Device Key Slot is revoked due to loss, theft, suspected compromise,
   or inability to verify local erasure of the device's key material
   (Section 11.5.1).
3. A Recovery Key Slot secret (or threshold quorum) is confirmed or
   suspected to have been exposed while the corresponding wrapped KEK slot
   was accessible to an adversary (Section 11.5.2).
4. Nonce reuse under a KEK or under a record's DEK is confirmed or
   suspected, or nonce uniqueness cannot be assured after state rollback
   or loss (Sections 2.2.1 and 11.3).
5. An individual record's unwrapped DEK is confirmed or suspected to have
   been exposed (applies at minimum to that affected revision).

#### Mandatory remediation procedure

When any trigger condition above holds, the implementation MUST execute
the following steps under authenticated Principal authority:

1. **Revoke compromised keys and slots:** Durably revoke every compromised
   `KeySlot` (destroying its `wrapped_kek`) and mark `KEK_old` as revoked
   (`target_type: "kek"` in durable revocation history). Generate a fresh
   256-bit `KEK_new` and wrap it ONLY into verified, uncompromised active
   Device and Recovery Key Slots.
2. **Replace DEK and re-encrypt payload:** For every affected active
   revision to be retained, the Principal's client MUST:
   - verify `ams.wrap_aad/0.1` and `ams.aad/0.1` and decrypt `payload`
     locally;
   - generate a fresh 256-bit random `DEK_new` with a fresh opaque
     `sealed_payload.key_id`;
   - select or reserve a fresh `record_id` at `version = prev.version + 1`
     with `supersedes = prev.record_id` and
     `provenance.supersession_reason: "re_encryption"`;
   - encrypt `JCS(payload)` with `AES-256-GCM` using `DEK_new`, a fresh
     12-byte payload nonce, and the new revision's `ams.aad/0.1`
     (Section 2.2.1);
   - wrap `DEK_new` under `KEK_new` with a fresh 12-byte wrap nonce and
     the new revision's `ams.wrap_aad/0.1` (Section 11.3); and
   - commit the superseding revision via Principal-authorized `update`
     (Section 3.5).
3. **Erase compromised prior revisions:** Invoke Principal-authorized
   `forget` (Section 4) on all prior revisions whose DEKs were wrapped
   under `KEK_old` (and destroy all controlled copies of `KEK_old` and
   compromised `wrapped_dek` values), reporting any deferred backups or
   unverified copies honestly under Section 4.8.
4. **Disclose residual exposure:** Explicitly inform the Principal that
   DEK replacement and payload re-encryption protect the new revisions and
   remove compromised ciphertexts from live storage, but CANNOT
   retroactively restore confidentiality for ciphertext and `wrapped_dek`
   pairs already exfiltrated prior to remediation (consistent with
   Sections 4.7, 5.6, and 6.7.1).

### 11.7 Cryptographic erasure, profile transitions, and portability

1. **Cryptographic erasure (Section 4.5):** Per-record DEKs satisfy
   Section 4.5 condition 2 (independent destructibility per revision).
   However, reporting `disposition: "crypto_erased"` for a revision or for
   `backups` is permitted ONLY when ALL copies of that revision's
   `wrapped_dek` across the applicable scope (primary storage, replicas,
   caches, and backups) AND any plaintext DEK copies are destroyed or
   rendered permanently inaccessible — or when every KEK and Key Slot
   capable of unwrapping those copies has been completely destroyed. If an
   immutable backup retains both `sealed_payload.ciphertext` and
   `sealed_payload.wrapped_dek` while the wrapping KEK (or a Recovery Key
   Slot wrapping it) remains recoverable, `backups` MUST be reported as
   `deferred` (with `deadline` or `retention_policy_ref`) or `unverified`,
   NEVER `crypto_erased`.
2. **Connected-Share and profile transitions (Sections 6.4 and 6.7):**
   - A `ShareDelivery` (Section 6.4.2) MUST NOT disclose the stored
     revision's per-record DEK or KEK; the client decrypts locally and
     re-encrypts to the recipient's pinned public key.
   - Transitioning a record to `connected_assist` (Section 6.7) MUST
     decrypt locally and transfer only the selected revision under
     Section 5.1 authorization; neither the DEK, KEK, nor any slot secret
     may be transferred to the provider.
   - Transitioning between `sealed` and `connected_share` requires a new
     revision (`supersession_reason: "service_level_change"`) encrypted
     with a fresh DEK wrapped under the destination profile's separate
     KEK.
3. **Portability (Section 7):** `ciphertext`-mode exports
   (`ams.export/0.1`) MUST preserve `sealed_payload.wrapped_dek` verbatim
   with the record and MUST NOT embed plaintext DEKs, plaintext KEKs,
   device slot private keys, or recovery secrets. Durable `"key_slot"` and
   `"kek"` revocation entries in `deletion_state.revocations` MUST be
   applied before admitting any slots or keys during import or backup
   restoration.

### 11.8 Verified JSON examples

The following objects are reproducible test vectors using test-only keys
(never use in production): per-record DEK `dek_01JFR9X1` = bytes `10`
through `2f` (hex), `kek_sealed_01` = bytes `40` through `5f`,
`kek_sealed_02` = bytes `60` through `7f`, and recovery slot wrapping key
= bytes `80` through `9f`. The decrypted payload is
`{"kind":"preference","statement":"Dark mode."}`.

#### Envelope-encrypted `Sealed` record (wrapped under `kek_sealed_01`)

```json
{
  "schema_version": "ams.record/0.1",
  "record_id": "rec_01JFR9X1A2B3C4D5E6F7G8H9J0",
  "lineage_id": "lin_01JFR9X1A2B3C4D5E6F7G8H9J0",
  "version": 1,
  "owner_id": "usr_7f9a2c41",
  "namespace": "ns_hmac_8a1f4c9d",
  "service_level": "sealed",
  "status": "active",
  "created_at": "2026-12-27T08:00:01Z",
  "effective_at": "2026-12-27T08:00:00Z",
  "expires_at": null,
  "supersedes": null,
  "superseded_by": null,
  "content_hash": "sha256:4acb1c2d4aa2e6522fa5589c16e748b29c9c1fae01c1549a85fc0371084d61a4",
  "provenance": {
    "source_type": "user_explicit",
    "actor_id": "actor_opaque_01",
    "observed_at": "2026-12-27T08:00:00Z"
  },
  "payload": null,
  "sealed_payload": {
    "alg": "AES-256-GCM",
    "key_id": "dek_01JFR9X1",
    "nonce": "AAAAAAAAAAAAAAAB",
    "aad_version": "ams.aad/0.1",
    "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
    "ciphertext": "-6z0NjTcc7-HKEKb2qQxCbzmFj86hA-2AbosiDP1YddU3TjtvUQ3gxKsDzsc0KRmHAay-cgtDumt_YBhSr0",
    "wrapped_dek": {
      "alg": "AES-256-GCM",
      "kek_id": "kek_sealed_01",
      "nonce": "AAAAAAAAAAAAAAAB",
      "aad_version": "ams.wrap_aad/0.1",
      "ciphertext": "o79hIoaz8lYIk5PSkP5zcvN5CLogN0KDTdZ0ajziOCTiUNTD-tovz6wmfil3sMdv"
    }
  }
}
```

#### Routine KEK rotation (`rewrap_dek` to `kek_sealed_02`)

Only `sealed_payload.wrapped_dek` changes; `key_id`, `nonce`,
`ciphertext`, payload AAD, `content_hash`, and `version` remain identical:

```json
{
  "operation": "rewrap_dek",
  "idempotency_key": "idem_rewrap_20261227_001",
  "record_id": "rec_01JFR9X1A2B3C4D5E6F7G8H9J0",
  "expected_kek_id": "kek_sealed_01",
  "wrapped_dek": {
    "alg": "AES-256-GCM",
    "kek_id": "kek_sealed_02",
    "nonce": "AAAAAAAAAAAAAAAB",
    "aad_version": "ams.wrap_aad/0.1",
    "ciphertext": "wvGtMLcsa1XkoCrF6rn_CDT2zOXatSsqqgD2wODyUNs9QcFvsAueut2ITjJ5ujyw"
  }
}
```

#### Recovery `KeySlot` wrapping `kek_sealed_02`

```json
{
  "schema_version": "ams.key_slot/0.1",
  "slot_id": "slot_rec_01",
  "slot_type": "recovery",
  "slot_version": 1,
  "owner_id": "usr_7f9a2c41",
  "service_level": "sealed",
  "kek_id": "kek_sealed_02",
  "device_id": null,
  "status": "active",
  "created_at": "2026-12-27T08:05:00Z",
  "revoked_at": null,
  "alg": "AES-256-GCM",
  "kdf": null,
  "nonce": "AAAAAAAAAAAAAAAB",
  "ephemeral_public": null,
  "aad_version": "ams.slot_aad/0.1",
  "wrapped_kek": "sc76N-CUNyoBm_AUq69HmqzAUAEFaPkmjqtz_Yrt6rJbY2XcytVsCXVASYhMrjEA"
}
```

---

## 12. Principal Generalization and Organizational Memory Extension

AMS does **not** split a personal memory core from a separate enterprise
tenant model. Every `MemoryRecord`, `DisclosureGrant`, `ExposureEvent`,
`Tombstone`, `KeySlot`, and `Export` document operates over a single
generalized `Principal` abstraction whose `principal_type` is either
`"individual"` or `"organization"`.

This section defines the normative organizational memory extension over
that unified core. Every rule in this section MUST preserve all ten
Section 0 invariants without exception — including blind `Connected-Share`
relays (Section 0.1), Principal-only mutations (Section 0.2), complete
single-basis Assist and grant evaluation (Sections 0.3 and 0.8),
key-scoped nonce uniqueness (Section 0.4), anti-resurrection across
idempotency and imports (Sections 0.5 and 0.6), client-side re-encryption
without transferring Sealed or Share keys (Section 0.7), pre-disclosure
durable exposure recording (Section 0.9), and Section 4.8 as the sole
forget report vocabulary (Section 0.10).

### 12.1 Principal model and unified ownership

Every memory owner and grant participant is a `Principal` (`ams.principal/0.1`):

| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | string | `REQUIRED` | MUST be `"ams.principal/0.1"`. |
| `principal_id` | string | `REQUIRED` | Globally unique opaque ASCII identifier (`[A-Za-z0-9._:-]`, 1–128 chars). Used directly in `MemoryRecord.owner_id`, `DisclosureGrant` (`grantor_id`, `subject_id`, `recipient_id`), `KeySlot.owner_id`, and `ExposureEvent.subject_id`. |
| `principal_type` | string | `REQUIRED` | `"individual"` or `"organization"`. Immutable after creation. |
| `status` | string | `REQUIRED` | `"active"`, `"suspended"`, or `"terminated"`. |
| `created_at` | string (RFC 3339) | `REQUIRED` | UTC creation timestamp. |
| `root_ou_id` | string \| null | `REQUIRED` | Opaque root Organizational Unit identifier when `principal_type == "organization"`; MUST be `null` when `principal_type == "individual"`. |
| `policy_ref` | string \| null | `OPTIONAL` | Opaque reference to the organization's active `OrgPolicy` bundle/set (Section 12.8), or `null`. |

Normative ownership and authority rules:

1. **Unified record and grant unit:** Record ownership (`MemoryRecord.owner_id`),
   tombstone scoping (`(source_store_id, owner_id)`), KEK isolation
   (`(owner_id, service_level)`), and grant issuance/receipt
   (`DisclosureGrant`) are uniformly per-Principal. Enterprise memory is
   simply memory whose `owner_id` is an `organization` Principal — never a
   separate record schema or separate grant system.
2. **Strict personal/organizational boundary:** An employee's personal
   memory (`owner_id` = `individual` Principal) and an employer's
   organizational memory (`owner_id` = `organization` Principal) are
   strictly isolated Principal domains. An organization and its
   administrators (including `super_admin`) MUST NOT read, mutate, place a
   `LegalHold` on, export, or recover keys for an `individual` Principal's
   personally owned records solely because that individual holds an
   organizational membership.
3. **Organizational authorship without ownership:** When an employee authors
   or updates an organization-owned record, `MemoryRecord.owner_id` MUST be
   the `organization` Principal ID; the authoring individual is attributed
   in `provenance.actor_id` (opaque in Sealed and Share per Section 2.3)
   and encrypted `payload.provenance`, never as `owner_id`.
4. **Principal-only mutations for organizations (Section 0.2 alignment):**
   All mutations (`add`, `update`, `forget`, profile/opt-in transitions,
   `issue_grant`, `revoke_grant`, `export`, `import`, and key-lifecycle
   operations) STILL require authenticated authority of the owning
   Principal. An `organization` Principal exercises Principal authority
   strictly through an authenticated `individual` representative who holds
   both an active `OrgMembership` and an active `OrgRole` authorizing that
   specific operation over the target OU/namespace scope (Sections 12.2
   and 12.3). This organizational authority binding is distinct from a
   `DisclosureGrant`: a `DisclosureGrant` STILL authorizes reading,
   disclosure, and Assist processing only, and an AI agent MUST NOT use a
   member's or administrator's session as its own Principal authority.

### 12.2 Organizational membership, immediate offboarding, cross-org sharing, and promotion

#### 12.2.1 Membership model and access

Employees and authorized contributors access `organization`-owned records
through an `OrgMembership` (`ams.org_membership/0.1`):

| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | string | `REQUIRED` | MUST be `"ams.org_membership/0.1"`. |
| `membership_id` | string | `REQUIRED` | Globally unique opaque membership identifier (`[A-Za-z0-9._:-]`, 1–128 chars). |
| `org_id` | string | `REQUIRED` | `principal_id` of the owning `organization` Principal. |
| `member_id` | string | `REQUIRED` | `principal_id` of the `individual` Principal granted membership. |
| `ou_id` | string | `REQUIRED` | Assigned Organizational Unit identifier within `org_id`. |
| `role_ids` | array\<string\> | `REQUIRED` | Nonempty list of active `OrgRole` identifiers assigned to this membership. |
| `admin_scope` | object \| null | `REQUIRED` | Explicit OU/namespace boundary (`ou_ids`, `include_sub_ous`, optional `namespaces`) for delegated administrative roles; `null` for non-admin or org-wide `super_admin` roles. |
| `status` | string | `REQUIRED` | `"active"`, `"suspended"`, or `"revoked"`. |
| `created_at` | string (RFC 3339) | `REQUIRED` | UTC creation timestamp. |
| `updated_at` | string (RFC 3339) | `REQUIRED` | UTC last-modification timestamp. |
| `revoked_at` | string (RFC 3339) \| null | `REQUIRED` | UTC revocation timestamp, or `null` while not revoked. |

Every organizational read, write, query pagination step, idempotent replay,
or administrative action MUST authenticate `member_id` and re-verify
current `OrgMembership.status == "active"`, matching `org_id`, assigned
`role_ids`, and `ou_id`/`admin_scope` at admission, job start, and
immediately before disclosure or commit (matching Section 5.4 step 5).

#### 12.2.2 Immediate revocation on departure (offboarding)

When an employee departs, is terminated, or is suspended, invoking
`revoke_membership(org_id, membership_id)` (or `suspend_membership`) MUST
execute fail-closed immediate access cutoff atomically:

1. **Durable membership revocation:** Atomically transition
   `OrgMembership.status` to `"revoked"` (or `"suspended"`), record
   `revoked_at`, and append a durable revocation entry
   (`target_type: "membership"`, `target_id: membership_id`) advancing
   `(source_store_id, org_id)` `deletion_epoch` (Sections 4.4 and 7.1).
2. **Immediate operational cutoff:** Reject all new and in-flight reads,
   writes, `explain` calls, active `search` cursors, idempotent replays
   (Section 0.5), and queued background jobs relying on `membership_id`.
   Return `NOT_FOUND` on record lookups (preserving Section 3.1 existence
   hiding) or `GRANT_DENIED` on administrative calls.
3. **Token and delegated capability invalidation:** Immediately invalidate
   all session credentials, access tokens, and membership-conditioned
   capabilities bound to `(org_id, member_id)`. Distributed authorization
   caches MUST invalidate immediately or fail closed when current
   membership state cannot be verified (Section 5.6).
4. **Cryptographic key-slot revocation and Org KEK remediation:**
   Atomically revoke every `device` `KeySlot` bound to `(org_id,
   member_id)` — destroying Store-held `wrapped_kek` and recording durable
   `"key_slot"` revocations per Section 11.5.1 — and trigger mandatory
   post-revocation Org KEK remediation:
   - If the departed member's managed endpoint undergoes verified clean
     local key wipe with no suspected unauthorized access, complete with
     Section 11.4 Org KEK re-wrapping excluding the revoked member's slots.
   - If local key erasure cannot be verified (e.g., lost/stolen device,
     unmanaged BYOD, or suspected exfiltration), fail closed to
     Section 11.6 (DEK replacement + payload re-encryption + `forget` of
     prior revisions) across the affected KEK scope.
5. **Mandatory Plane 1 audit:** Commit a `membership_revoked` (or
   `membership_suspended`) Plane 1 Governance Audit event atomically with
   the revocation (Section 12.7).
6. **Anti-resurrection and honest limits:** Sync, import, and backup
   restoration MUST apply durable `"membership"` and `"key_slot"`
   revocations before admitting any state (Section 0.6). A revoked
   `membership_id` MUST NEVER be reactivated; rehiring a former employee
   MUST issue a fresh `membership_id` and enroll fresh key slots.
   Consistent with Sections 4.7 and 11.5.1, revocation MUST NOT be
   represented as retroactively erasing plaintext already copied to an
   unmanaged device prior to departure.

#### 12.2.3 Cross-organization sharing (same `DisclosureGrant`)

Sharing memory between two `organization` Principals (`org_A` → `org_B`),
or between an `organization` Principal and an external `individual`
Principal, uses the **exact same `DisclosureGrant` (Section 5.2)** and
blind `ShareDelivery` relay (Section 6.4) — AMS defines no separate
enterprise federation grant primitive.

1. **Grant issuance:** An authorized representative of `org_A` (holding
   grant-issuance privilege for the target OU/scope) issues a standard
   Section 5.2 `DisclosureGrant` with `grantor_id: org_A`,
   `subject_id: org_A`, `recipient_id: org_B`, explicit record-level
   `scope.record_ids` (`membership: "snapshot"`), explicit five-dimension
   `permissions`, `operations`, `purpose`, `expires_at`, and (for
   `connected_share`) out-of-band verified `recipient_key_id` and
   `recipient_key_version` pinned to `org_B`'s verified share public key
   (Section 6.4.1).
2. **Single-basis fail-closed blind relay:** All Section 0.1, 0.8, 5.4,
   and 6.4 invariants apply verbatim. The Store holds ciphertext only
   (`payload: null`), runs no server content search over Share records,
   never receives `org_A` content keys or `org_B` recipient keys, and
   records durable pre-disclosure Plane 2 `ExposureEvent` entries
   (Section 5.7).
3. **Independent recipient-org governance:** Once `org_B` verifies sender,
   key version, grant, and binding and receives the `ShareDelivery`,
   internal access inside `org_B` is governed solely by `org_B`'s own
   `OrgMembership`, OU, and RBAC controls. Offboarding an `org_B` employee
   immediately cuts off that employee inside `org_B` without exposing
   `org_B`'s internal roster to `org_A`.

#### 12.2.4 Promotion: personal memory to organization memory

Promoting a personal record owned by an `individual` Principal (`usr_A`) to
an `organization` Principal (`org_B`) MUST occur through one of two
explicit paths. Unilateral employer seizure or silent promotion of personal
records is PROHIBITED.

1. **Path A — Grant-based promotion (shared access, personal ownership retained):**
   - `usr_A` issues a standard Section 5.2 `DisclosureGrant` naming
     `grantor_id: usr_A`, `subject_id: usr_A`, `recipient_id: org_B`,
     `permissions.share: true`, explicit `scope.record_ids`, `purpose`, and
     `expires_at`.
   - `usr_A` remains `owner_id`, retains full `revoke_grant` and `forget`
     authority, and (in Sealed or Share) client-re-encrypts selected
     revisions to `org_B`'s pinned public key via Section 6.4
     `ShareDelivery` without disclosing any personal DEK, KEK, or slot key.
2. **Path B — Ownership transfer promotion (migration to `organization` Principal):**
   - Requires **dual explicit authorization**: (a) authenticated consent by
     the originating `individual` Principal (`usr_A`) naming exact
     `record_id` values, AND (b) authenticated admission by an authorized
     `org_B` representative holding write permission in the destination
     OU/namespace.
   - Because `owner_id` is immutable and authenticated inside `ams.aad/0.1`
     (Sections 2.2 and 2.2.1), ownership transfer MUST NOT rewrite
     `owner_id` in place. Instead, the authorized client MUST:
     1. verify and decrypt the selected personal revision(s) locally (for
        Sealed and Share);
     2. allocate a fresh `record_id`, fresh `lineage_id`, `version: 1`,
        `supersedes: null`, `owner_id: org_B`, destination `namespace`, and
        applicable `retention_class`;
     3. encrypt the payload under a fresh per-record DEK wrapped under
        `org_B`'s profile-scoped Org KEK with `ams.aad/0.1` and
        `ams.wrap_aad/0.1` bound to `owner_id: org_B` (consistent with
        Section 0.7, personal DEKs, personal KEKs, and personal key slots
        MUST NEVER be transferred to `org_B` or the Store);
     4. set `provenance.source_type` to `"system_migration"` (or
        `"user_explicit"` when submitted directly by the authoring
        individual) and record an opaque transfer reference inside
        encrypted `payload.provenance` (or envelope provenance in Assist)
        without leaking unrelated personal lineage or metadata;
     5. commit the new record via `org_B`-authorized `add` and emit
        correlated audit records on both `usr_A`'s disclosure plane
        (Section 5.7 `ExposureEvent`) and `org_B`'s Plane 1 Governance
        Audit log (`ownership_transfer_approved`, Section 12.7).
   - **Post-transfer boundary:** Ownership transfer creates an independent
     `org_B`-owned lineage subject to `org_B`'s retention, legal hold, and
     offboarding controls. The original `usr_A`-owned personal record MUST
     NOT be automatically erased unless `usr_A` separately invokes
     `forget` on their personal copy. If `usr_A` later departs `org_B`,
     immediate offboarding cuts off `usr_A`'s access to the transferred
     `org_B` record without affecting `usr_A`'s personal vault.

### 12.3 Organization administration model (Google Workspace reference)

Organizational governance follows a three-tier administrative model
patterned after Google Workspace: **Super Admins**, **OU/scope-limited
Delegated Admins**, and **Role-Based Access Control (RBAC)** with explicit
separation of duties.

#### 12.3.1 Organizational Units (OUs)

Every `organization` Principal maintains a rooted tree of
`OrganizationalUnit` objects (`ams.org_unit/0.1`) anchored at
`Principal.root_ou_id`, with fields `ou_id`, `org_id`, `parent_ou_id`
(`null` for root), `label_ref` (opaque identifier in Sealed/Share Store
metadata; human-readable OU names MUST NOT leak sensitive structure to
blind Stores), and `status` (`"active"` | `"archived"`). Every
`OrgMembership`, organizational namespace assignment, and delegated
administrator boundary binds to one or more OUs.

#### 12.3.2 Administrative tiers and RBAC

Every organizational privilege is granted through explicit `OrgRole`
definitions (`ams.org_role/0.1`: `role_id`, `org_id`, `role_type`
(`"predefined"` | `"custom"`), `privileges[]`, `allowed_scope_types`
(`"org"` | `"ou"` | `"namespace"`)) bound to an active `OrgMembership`:

1. **Super Admin (`super_admin`):**
   - Holds org-wide administrative authority across all OUs, namespaces,
     roles, policies, Assist opt-in, membership lifecycle, and grant
     governance.
   - An organization MUST maintain at least one active `super_admin` (at
     least two RECOMMENDED); the Store MUST reject revoking or demoting the
     last active `super_admin` (`INVALID_REQUEST`).
   - **Cryptographic boundary:** Holding `super_admin` MUST NOT confer
     unilateral decryption or unilateral recovery of `AMS-Sealed` or
     `AMS-Connected-Share` content outside authorized key enrollment or an
     M-of-N custodian quorum (Section 12.4).
2. **Delegated Admin (`delegated_admin`):**
   - Holds administrative privileges strictly bounded by an explicit
     `OrgMembership.admin_scope` (`ou_ids[]`, `include_sub_ous`, and
     optional `namespaces[]`).
   - A `delegated_admin` MUST ONLY act on members, records, namespaces, or
     grants within `admin_scope`. Any out-of-scope request MUST fail closed
     (`GRANT_DENIED` or `NOT_FOUND`).
   - A `delegated_admin` MUST NOT grant or assign privileges exceeding
     their own, expand their own `admin_scope`, modify `super_admin`
     memberships, or alter org-wide recovery or audit policies.
3. **Role-Based Permissions (RBAC) — normative predefined roles:**

| Predefined Role | Scope | Permitted Capabilities | Explicit Restrictions (Separation of Duties) |
| :--- | :--- | :--- | :--- |
| `super_admin` | Org-wide | Full org governance: OUs, roles, memberships, org policies and locked policy floors (Section 12.8.6), Assist opt-in, org-wide grant governance, M-of-N recovery policy setup. | MUST NOT modify/delete audit logs; MUST NOT unilaterally hold $\ge M$ recovery shares or bypass Sealed/Share blindness; MUST NOT disable mandatory Section 0 / audit invariants. |
| `delegated_ou_admin` | Assigned `admin_scope` (OUs / namespaces) | Member onboarding/offboarding, scoped role assignment (subset of own privileges), scoped namespace and grant management, tightening scoped `access`/`write`/`logging` policies within assigned OUs (Section 12.8.6). | MUST NOT act outside `admin_scope`, touch `super_admin`, weaken org-wide `locked_floor` policies, alter org-wide master KEK/recovery policy, or escalate scope. |
| `security_key_admin` | Org-wide or assigned OU scope | Key-slot lifecycle orchestration, routine KEK rotation (`rewrap_dek`), compromise remediation (Section 11.6), rotation-ceiling monitoring, `access`/`write` security policy management within scope (Section 12.8.6). | MUST NOT unilaterally hold $\ge M$ recovery shares, alter audit logs, relax retention minimums, or release legal holds. |
| `key_custodian` | Assigned recovery group(s) | Holds at most one share of an M-of-N `org_recovery_share` group and participates in audited threshold recovery ceremonies. | MUST NOT hold $\ge M$ shares; MUST NOT modify org policies; separated from routine day-to-day Store administration. |
| `compliance_legal_admin` | Org-wide or assigned OU scope | Configures `retention` and `logging` policies (Section 12.8.6), configures `retention_class` schedules, places/releases `LegalHold` overlays, reviews and resolves `conflict_pending` `forget` requests (Section 12.6). | Does NOT automatically obtain Sealed/Share decryption keys; MUST NOT weaken access security baselines or alter audit logs. |
| `audit_reviewer` | Org-wide or assigned OU scope | Read-only inspection of Plane 1 Governance Audit and Plane 2 Exposure Audit trails within assigned scope. | MUST NOT mutate records, grants, memberships, roles, keys, holds, or audit logs; MUST NOT decrypt Sealed/Share record payloads. |
| `member` | Assigned OU / namespaces | Ordinary creation, reading, updating, and authorized sharing of org-owned records within assigned OU/namespace role permissions. | No administrative, org-wide policy, key-rotation, or legal-hold privileges. |

Custom roles (`role_type: "custom"`) MAY compose subsets of privileges
above, provided they NEVER violate the Separation of Duties invariants:
(a) NO role — including `super_admin` and `store_provider` — may modify or
delete audit logs; (b) NO single individual or role may unilaterally hold
$\ge M$ recovery shares in Sealed or Share; and (c) legal-hold conflict
resolution MUST remain auditable on Plane 1.

### 12.4 Organization key management, M-of-N recovery, and responsibility matrix

Organizational vaults on `AMS-Sealed` and `AMS-Connected-Share` extend the
Section 11 three-tier envelope encryption hierarchy to `organization`
Principals while strictly preserving provider-blindness (Sections 6.3, 6.4,
6.6.1, and 6.9).

#### 12.4.1 Organization Master Key (Org KEK) and Key Slots

1. **Per-record DEK (`dek_id`):** Identical to Section 11.1 — every
   org-owned revision uses a fresh 256-bit CSPRNG DEK wrapped into
   `sealed_payload.wrapped_dek` with `ams.wrap_aad/0.1` bound to
   `owner_id = org_id`.
2. **Organization Master Key (`Org KEK`, `kek_id`):** A 256-bit symmetric
   wrapping key strictly isolated by `(org_id, service_level)` — and
   OPTIONALLY partitioned per OU `(org_id, ou_id, service_level)` when OU
   cryptographic isolation is enabled so a `delegated_ou_admin` or OU
   member can unwrap only DEKs in their assigned OU. `sealed` Org KEKs,
   `connected_share` Org KEKs, `connected_assist` encryption keys, and all
   `individual` Principal KEKs MUST remain strictly isolated.
3. **Multi-member concurrent wrap nonce safety (Sections 0.4 and 11.3):**
   Because multiple members and devices concurrently wrap DEKs under one
   Org KEK, implementations MUST enforce cross-member nonce uniqueness per
   actual Org KEK material via per-member/per-device slot nonce prefix
   partitioning with a durable monotonic counter, OR 96-bit CSPRNG nonces
   paired with a mandatory aggregate rotation ceiling across all members
   (MUST rotate before $2^{32}$ total wrappings under one Org KEK; SHOULD
   rotate at or before $2^{30}$ wrappings).
4. **Member device key slots:** Active members unlock the applicable
   Org/OU KEK through individual `device` `KeySlot` objects bound to
   `(owner_id: org_id, service_level, device_id)` and tracked against
   `membership_id` so offboarding revokes all of a departing member's slots
   atomically (Section 12.2.2).

#### 12.4.2 M-of-N Threshold Recovery Slots

For `organization` Principals on `AMS-Sealed` and `AMS-Connected-Share`,
recovery of an Organization Master Key MUST use M-of-N threshold recovery
slots (`slot_type: "org_recovery_share"`):

1. **Quorum invariant ($M \ge 2$):** An organizational recovery group MUST
   enforce $2 \le M \le N$ (e.g., 2-of-3 or 3-of-5) so no single
   compromised administrator can unilaterally reconstruct the Org KEK and
   no single unavailable custodian can cause permanent organizational
   lockout.
2. **Distinct custodians:** Each of the $N$ shares MUST be wrapped into its
   own `org_recovery_share` `KeySlot` assigned to a distinct authenticated
   `custodian_id` (an `individual` Principal holding the `key_custodian`
   role, or an organization-controlled HSM outside Store provider control).
   No single individual or service MAY hold $\ge M$ shares.
3. **Zero provider quorum (Sealed & Share):** Consistent with
   Sections 6.3.1, 6.9, and 11.5.2, the Store provider MUST hold strictly
   fewer than $M$ shares (**0 shares RECOMMENDED**) and MUST NOT be able to
   reconstruct the Org KEK through password reset, IdP/SSO account
   recovery, administrative override, or provider-controlled key escrow.
4. **Recovery share slot fields and AAD (`ams.org_slot_aad/0.1`):** An
   `org_recovery_share` `KeySlot` carries all Section 11.5 `KeySlot` fields
   (with `slot_type: "org_recovery_share"`, `device_id: null`, and
   `aad_version: "ams.org_slot_aad/0.1"`) plus required recovery-group
   metadata: `recovery_group_id` (opaque group identifier),
   `threshold_m` (integer $\ge 2$), `total_shares_n` (integer $\ge M$),
   `share_index` (integer in $1..N$), and `custodian_id` (assigned
   custodian Principal ID). The wrapped share is stored in `wrapped_kek`
   and authenticated with `JCS` of:
   ```text
   {
     "aad_version": "ams.org_slot_aad/0.1",
     "alg": "<slot.alg>",
     "custodian_id": "<slot.custodian_id>",
     "kek_id": "<slot.kek_id>",
     "owner_id": "<slot.owner_id>",
     "recovery_group_id": "<slot.recovery_group_id>",
     "service_level": "<slot.service_level>",
     "share_index": <slot.share_index (integer)>,
     "slot_id": "<slot.slot_id>",
     "slot_type": "org_recovery_share",
     "slot_version": <slot.slot_version (integer)>,
     "threshold_m": <slot.threshold_m (integer)>,
     "total_shares_n": <slot.total_shares_n (integer)>
   }
   ```
5. **Audited recovery ceremony and custodian rotation:** Reconstructing an
   Org KEK requires $M$ distinct authenticated custodians approving and
   contributing their shares within a bounded ceremony window inside an
   organization-controlled client or HSM outside Store visibility. The
   Store MUST emit Plane 1 Governance Audit entries (`m_of_n_recovery_initiated`
   and `m_of_n_recovery_completed`) recording `recovery_group_id`,
   participating `custodian_id`s, and `correlation_id`. When a custodian
   departs or a share is compromised, revoke that share slot immediately;
   if fewer than $M$ shares were exposed and destruction of the departed
   share is verified, re-share or rotate the Org KEK under Section 11.4,
   and if $\ge M$ shares or the Org KEK may have been exposed, execute
   Section 11.6 DEK replacement and payload re-encryption.

#### 12.4.3 Admin-level key permission responsibility matrix

The following matrix is normative for `organization` Principals and
defines who holds authority over key rotation, compromise remediation,
member slot lifecycle, M-of-N recovery, and key escrow:

| Role / Actor | Routine Org KEK Rotation (`rewrap_dek`) | Compromise Remediation (DEK Replace + Re-encrypt, §11.6) | Member Device Slot Enroll / Offboard Revoke | M-of-N Recovery Setup ($M, N$, Custodian Assignment) | M-of-N Recovery Execution (Reconstruct Org KEK) | Key Escrow / Provider-Assisted Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`super_admin`** | Authorized (Org-wide; orchestrates or executes if key-enrolled) | Authorized (Org-wide; MUST trigger §11.6, cannot downgrade to re-wrap) | Authorized (Org-wide, including emergency offboarding) | Authorized (sets $M \ge 2, N$, assigns distinct custodians; MUST NOT assign $\ge M$ shares to one actor) | Initiator / co-approver; MAY hold at most 1 share if designated as custodian; CANNOT reconstruct alone | **PROHIBITED** in Sealed & Share; MAY configure disclosed, isolated recovery policy in `Connected-Assist` ONLY |
| **`delegated_admin` (OU/scope-limited)** | OU-scoped KEK ONLY (if delegated AND OU is cryptographically isolated); PROHIBITED on org-wide KEK | OU-scoped ONLY (within `admin_scope`; MUST escalate org-wide compromise) | Authorized within assigned `admin_scope` OUs ONLY (cannot modify `super_admin` or other OUs) | **PROHIBITED** | **PROHIBITED** (unless independently assigned 1 share of an OU-scoped recovery group; max 1 share) | **PROHIBITED** across all profiles |
| **`security_key_admin` (RBAC)** | Authorized (assigned scope; primary executor of §11.4 and rotation ceilings) | Authorized (assigned scope; primary executor of §11.6) | Authorized (assigned scope) | Co-authorized with `super_admin` policy approval; MUST NOT hold $\ge M$ shares | Orchestrator / max 1 share; CANNOT reconstruct without $M$ distinct custodians | **PROHIBITED** in Sealed & Share; Assist-only if explicitly authorized by `super_admin` policy |
| **`key_custodian` (RBAC)** | Re-wraps own share slot only upon KEK rotation | Revokes compromised share and enrolls fresh share for `KEK_new` | **PROHIBITED** | Accepts 1 assigned share per recovery group | **Required quorum participant** ($M$ of $N$ distinct custodians) | **PROHIBITED** (custodian shares are org-controlled, not provider escrow) |
| **`compliance_legal_admin` (RBAC)** | **PROHIBITED** | **PROHIBITED** (receives incident audit visibility only) | **PROHIBITED** (MAY place `LegalHold` before/during offboarding without unwrapping keys) | **PROHIBITED** (read-only compliance audit) | **PROHIBITED** by default (MAY formally request legal-discovery ceremony, still requiring $M$ distinct custodians + Plane 1 audit) | **PROHIBITED** in Sealed & Share; Assist-only under documented legal process + §5.1/§5.7 audit |
| **`audit_reviewer` (RBAC)** | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** (read-only audit visibility only) |
| **`member`** | **PROHIBITED** (client adopts `KEK_new` for new writes) | **PROHIBITED** (MAY report lost/compromised device to trigger §11.6) | Own-device self-revocation ONLY (enrollment requires admin/policy approval) | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** |
| **`store_provider` (Memory Provider)** | Blind structural/CAS validation ONLY on `rewrap_dek`; never sees plaintext DEK/KEK | Blind tombstone and `forget` propagation ONLY; never decrypts | Enforces org-authorized revocation and destroys Store-held `wrapped_kek`; cannot unilaterally enroll slots | Opaque ciphertext storage ONLY; MUST hold $< M$ shares (0 shares RECOMMENDED in Sealed/Share) | **PROHIBITED** in Sealed & Share | **STRICTLY PROHIBITED** in Sealed & Share (§6.9); permitted in `Connected-Assist` ONLY with explicit `super_admin` disclosure, strict isolation from Sealed/Share, and Plane 1 + Plane 2 audit |

### 12.5 Retention classification (`retention_class`)

`MemoryRecord.retention_class` (Section 2.2) is an OPTIONAL immutable
per-revision envelope field that declares minimum preservation rules
enforced without requiring the Store to decrypt Sealed or Share payloads:

| Value | Semantics |
| :--- | :--- |
| `"ephemeral"` | Short-lived operational record. MUST carry a non-null `expires_at`; eligible for automatic expiration and immediate `forget` unless overlaid by an active `LegalHold`. |
| `"standard"` | Default when `retention_class` is omitted. Ordinary lifecycle governed by Principal `forget` and optional `expires_at`. |
| `"regulated"` | Bound to an organizational or regulatory minimum retention period (`policy_ref` / Retention Policy schedule, Section 12.8.4). Calling `forget` before the minimum retention period expires MUST trigger `conflict_pending` (Section 12.6). |
| `"permanent"` | Archival or permanent organizational record. Calling `forget` MUST trigger `conflict_pending` requiring explicit legal/compliance authorization before erasure. |
| Reverse-DNS / opaque policy ID | Extension identifier (e.g., `"ret_01J..."` or `"org.example.finra-6y"`) mapped to an organization's retention schedule. |

Normative rules for `retention_class`:

1. **Metadata minimization in Sealed and Share:** Individual vaults SHOULD
   omit `retention_class` when `"standard"`. Organizational vaults in
   `sealed` or `connected_share` MUST omit `"standard"` or use only the
   coarse standardized enum values or opaque policy IDs (`ret_...`) so
   specific regulatory regimes or legal matters are not leaked in plaintext
   envelope metadata (Section 2.1).
2. **Integrity boundary in v0.1:** To preserve backward compatibility with
   the 12-field `ams.aad/0.1` payload AAD (Section 2.2.1),
   `retention_class` is outside `ams.aad/0.1` in v0.1. The Store MUST
   enforce `retention_class` immutability per revision and log every
   retention-policy binding and override in Plane 1 Governance Audit
   (Section 12.7). Clients requiring end-to-end cryptographic verification
   of retention class MAY mirror `retention_class` inside encrypted
   `payload.structured`.
3. **Portability:** `ams.export/0.1` MUST preserve `retention_class`
   verbatim on `records[]`. Importing a `"regulated"` or `"permanent"`
   record into a destination Store that cannot enforce retention
   classification MUST fail closed with a `blocking: true` loss-report
   entry (`unsupported_security_constraint`, Section 7.4).

### 12.6 Legal Hold and `forget` conflict resolution (`conflict_pending`)

#### 12.6.1 LegalHold overlay

A `LegalHold` (`ams.legal_hold/0.1`) is an immutable-record-preserving
governance overlay placed by `compliance_legal_admin` over `organization`-owned
records without altering committed `MemoryRecord` fields, `content_hash`,
or `ams.aad/0.1`:

| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | string | `REQUIRED` | MUST be `"ams.legal_hold/0.1"`. |
| `hold_id` | string | `REQUIRED` | Globally unique opaque hold identifier. |
| `org_id` | string | `REQUIRED` | Owning `organization` Principal ID. A hold MUST NOT cover `individual`-owned personal records. |
| `status` | string | `REQUIRED` | `"active"` or `"released"`. |
| `scope` | object | `REQUIRED` | Nonempty selector naming one or more of `record_ids`, `lineage_ids`, `namespaces`, `ou_ids`, or `member_ids` (covering org-owned records authored by or scoped to that member). |
| `issued_by` | string | `REQUIRED` | Authenticated `compliance_legal_admin` actor ID. |
| `issued_at` | string (RFC 3339) | `REQUIRED` | UTC timestamp when the hold became effective. |
| `released_at` | string (RFC 3339) \| null | `REQUIRED` | UTC release timestamp, or `null` while active. |
| `reason_ref` | string | `REQUIRED` | Opaque reference to legal matter or compliance order (MUST NOT expose plaintext case names in Sealed/Share Store metadata). |

#### 12.6.2 Conflict semantics (`conflict_pending`) and legal review workflow

When an authorized `forget(request_id, record_id)` targets a record (or a
derived artifact) covered by an active `LegalHold` OR an unexpired
`"regulated"` / `"permanent"` retention lock, the Store MUST NOT silently
destroy the record (spoliation) and MUST NOT silently ignore the `forget`
request while leaving the record operationally active. Instead, it MUST
execute the following fail-safe procedure:

1. **Immediate operational suppression (quarantine):** Atomically block all
   ordinary operational `get`, `search`, `explain`, Assist processing,
   indexing, caching, and non-legal `DisclosureGrant` deliveries for the
   target record and affected operational derivatives. Preserve the
   immutable primary revision (and required legal-hold evidence) strictly
   in legal-hold quarantine without destroying ciphertext or keys.
2. **Transition to `conflict_pending` (Section 4.8 vocabulary):**
   - Set the affected `results[]` category disposition to
     `"conflict_pending"`, including a machine-readable `reason_code`
     (`"legal_hold_conflict"` or `"retention_policy_conflict"`), an opaque
     `conflict_review_id`, and (to authorized org/legal callers only) an
     opaque `hold_ref` or `retention_policy_ref`.
   - Set the Section 4.8.1 aggregate report `status` to
     `"conflict_pending"`.
   - Emit a mandatory Plane 1 Governance Audit event
     (`forget_conflict_opened`, Section 12.7) linking `request_id`,
     `record_id`, `conflict_review_id`, and `hold_id`.
   - Consistent with Section 4.8.1, the Store MUST NOT report `completed`,
     `deleted`, or `crypto_erased` while `conflict_pending` is unresolved.
3. **Legal/Compliance review (`resolve_forget_conflict`):** Exclusively
   authorized `compliance_legal_admin` (or documented dual-control legal
   authority) resolves `conflict_review_id` via one of two deterministic
   outcomes, emitting a Plane 1 `forget_conflict_resolved` audit event:
   - **`approve_forget` (hold lifted or record exempted):** Remove the hold
     or retention block on the target, immediately execute full Section 4
     deletion/cryptographic erasure and transitive derived-data
     propagation, and transition the report from `conflict_pending` →
     `in_progress` → `completed` (or `partial` if deferred backups or
     unverified controlled copies remain).
   - **`uphold_hold` (preservation required):** Keep the record strictly
     quarantined from operational use and Assist processing, transition the
     category disposition from `conflict_pending` to `deferred` (with
     `retention_policy_ref: hold_ref` and `reason_code: "legal_hold_upheld"`),
     and transition aggregate report status to `partial` (NEVER
     `completed`). Retain the pending `forget` obligation durably so that
     when `release_legal_hold` later releases the hold (or the minimum
     retention period expires), full Section 4 deletion and propagation MUST
     automatically resume and complete without requiring a duplicate
     request.
4. **Individual Principal safeguard:** A Store MUST NOT allow an
   `organization` Principal to impose a `LegalHold` on an `individual`
   Principal's personally owned records. If a lawful jurisdiction-mandated
   preservation order applies to an individual record, the Store MUST
   surface `conflict_pending` honestly (unless legally prohibited from
   notification, in which case conformance claims MUST disclose that legal
   compulsion sits outside verifiable technical guarantees per
   Section 8.10) and MUST NEVER falsely report `completed` or `deleted`
   while retaining the record.

### 12.7 Dual-Plane Audit Logging

Organizational deployments MUST separate append-only, tamper-evident audit
logging into two distinct planes so governance accountability never mixes
with or leaks record-level exposure semantics:

| Dimension | Plane 1: Governance / Control Plane Audit (`GovernanceAuditEvent`) | Plane 2: Data Access / Disclosure Plane Audit (`ExposureEvent`, Section 5.7) |
| :--- | :--- | :--- |
| **Schema** | `ams.governance_audit/0.1` (`event_id`, `occurred_at`, `org_id`, `ou_id`, `actor_id`, `actor_roles[]`, `action`, `target_type`, `target_id`, `outcome`, `correlation_id`, optional `reason_code`, optional `prev_event_hash`). | Section 5.7 `ExposureEvent` (paired pre-action `authorized` attempt + distinct outcome event with shared `attempt_id`, plus optional `correlation_id`). |
| **Covered events** | `org_created`, `ou_changed`, `membership_granted`, `membership_suspended`, `membership_revoked`, `role_assigned`, `role_revoked`, `admin_scope_changed`, `assist_opt_in_changed`, `grant_issued`, `grant_revoked`, `key_slot_enrolled`, `key_slot_revoked`, `kek_rotated`, `compromise_remediation_started`, `m_of_n_recovery_initiated`, `m_of_n_recovery_completed`, `policy_created`, `policy_updated`, `policy_revoked`, `taint_write_approval_recorded`, `retention_policy_changed`, `legal_hold_placed`, `legal_hold_released`, `forget_conflict_opened`, `forget_conflict_resolved`, `ownership_transfer_approved`. | Every non-Principal or delegated `get`, `search`, `explain`, intra-org or cross-org `disclose` (`ShareDelivery`), promotion export/transfer, provider plaintext Assist execution, and policy-configured read-to-write taint correlation / access-denial events (Section 12.8.5). |
| **Durability & fail-closed** | MUST commit durably and atomically with (or immediately prior to) the governance state transition; audit write failure MUST fail the governance mutation closed. | MUST durably append an `authorized` attempt BEFORE disclosure or plaintext execution (Sections 0.9 and 5.7); failure to persist MUST block the action. |
| **Content minimization** | MUST NOT contain memory payloads, ciphertext bodies, embeddings, DEKs, KEKs, recovery shares, or private keys. Uses opaque identifiers in Sealed and Share. | MUST NOT contain memory plaintext, embeddings, decrypted payloads, access tokens, or keys (Section 5.8). In Sealed/Share, MUST NOT leak semantic relationships to the Store; optional org-encrypted detail payload MAY be attached for org-authorized `audit_reviewer` inspection. |
| **Immutability** | Append-only and tamper-evident (hash-chained or WORM-backed RECOMMENDED). NO role — including `super_admin` and `store_provider` — MAY modify or delete entries prior to disclosed retention expiry. | Append-only and tamper-evident (Section 5.8). Surviving `forget` retains minimal non-reconstructive identifiers per disclosed retention policy; NO role may modify or delete past events. |
| **Read visibility** | Readable by `audit_reviewer`, `compliance_legal_admin`, `super_admin`, and (strictly scoped to `admin_scope`) `delegated_admin`. Confers NO record decryption capability. | Org-wide trail readable by authorized `audit_reviewer`, `compliance_legal_admin`, and `super_admin` (OU-scoped for `delegated_admin`); external grantees see ONLY their own grant's events per Section 3.6. |

Normative cross-plane rules:

1. **Cross-plane correlation:** Any workflow spanning governance and data
   exposure — including ownership transfer (Section 12.2.4), cross-org
   grant issuance and relay (Section 12.2.3), M-of-N recovery followed by
   authorized access (Section 12.4.2), `forget` hitting a `LegalHold`
   (Section 12.6), and tainted-session cross-principal write approvals or
   read-to-write correlation (Section 12.8.5) — MUST record a shared opaque
   `correlation_id` in both the Plane 1 `GovernanceAuditEvent` and the
   corresponding Plane 2 `ExposureEvent` (or `forget` report) without
   merging the two logs.
2. **Portability:** An `organization` Principal's `ams.export/0.1` document
   MAY declare `"governance_audit"` and `"org_policies"` in
   `manifest.capabilities` and carry top-level `governance_audit_events`
   and `org_policies` arrays preserving Plane 1 history and active policy
   definitions separately from `exposure_events`.

### 12.8 Organizational Policy Framework

Organizations require fine-grained, independently configurable controls
over conditional access, cross-principal contamination, retention
schedules, and audit granularity. AMS defines a modular, per-organization
**Policy Framework (`OrgPolicy`, `ams.org_policy/0.1`)** that supports
multiple distinct policy types — **Access Policy**, **Write Policy**,
**Retention Policy**, **Logging Policy**, and extensible reverse-DNS
policy types — configured per organization and scoped across OUs or
namespaces.

Every rule in this section strictly preserves all ten Section 0
invariants: policies **only constrain** and MUST NEVER weaken or bypass
blind `Connected-Share` relays (Section 0.1), Principal-only mutations
(Section 0.2), complete Assist authorization (Section 0.3), key-scoped
nonce uniqueness (Section 0.4), anti-resurrection across idempotent
replays and imports (Sections 0.5 and 0.6), client-side profile
re-encryption (Section 0.7), single-basis fail-closed record-level grant
evaluation (Section 0.8), mandatory pre-disclosure durable exposure
recording (Section 0.9), or the Section 4.8 forget report vocabulary
(Section 0.10).

#### 12.8.1 Policy model, extensibility, and per-organization configuration

Each `organization` Principal maintains its own independent set of
`OrgPolicy` (`ams.org_policy/0.1`) objects (referenced collectively via
`Principal.policy_ref` and scoped to org-wide, OU, or namespace
boundaries):

| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | string | `REQUIRED` | MUST be `"ams.org_policy/0.1"`. |
| `policy_id` | string | `REQUIRED` | Globally unique opaque policy identifier (`[A-Za-z0-9._:-]`, 1–128 chars). |
| `org_id` | string | `REQUIRED` | Owning `organization` Principal ID. Policies are strictly per-organization and never confer direct ownership or mutation authority over an `individual` Principal's personal vault. |
| `policy_type` | string | `REQUIRED` | Policy category: `"access"`, `"write"`, `"retention"`, `"logging"`, or a reverse-DNS extension (e.g., `"org.example.geo_fence"`). Immutable for a given `policy_id`. |
| `policy_version` | integer | `REQUIRED` | Monotonically increasing positive integer (`>= 1`). Committed active policy versions are immutable; updates publish `policy_version + 1`. |
| `scope` | object | `REQUIRED` | Target administrative scope: `scope_type` (`"org"` \| `"ou"` \| `"namespace"`), optional `ou_ids[]`, `include_sub_ous` (boolean), and optional `namespaces[]`. |
| `status` | string | `REQUIRED` | `"active"`, `"suspended"`, or `"revoked"`. |
| `enforcement` | string | `REQUIRED` | `"mandatory"` (default; fail-closed) or `"advisory"` (log-only; MUST NOT weaken any mandatory policy or Section 0 invariant). |
| `locked_floor` | boolean | `REQUIRED` | When `true`, lower administrative tiers (`delegated_ou_admin`, child OU policies) MUST NOT relax or override any constraint established by this policy. |
| `rules` | object | `REQUIRED` | Policy-type-specific rule payload defined in Sections 12.8.2–12.8.5 (or extension specification). |
| `updated_by` | string | `REQUIRED` | Opaque authenticated actor ID of the org administrator who committed this version. |
| `created_at` | string (RFC 3339) | `REQUIRED` | UTC timestamp when `policy_id` was first created. |
| `updated_at` | string (RFC 3339) | `REQUIRED` | UTC timestamp when this `policy_version` was committed. |
| `effective_at` | string (RFC 3339) | `REQUIRED` | UTC timestamp from which this `policy_version` is enforceable. |
| `revoked_at` | string (RFC 3339) \| null | `REQUIRED` | UTC revocation timestamp, or `null` while not revoked. |

Normative policy lifecycle, inheritance, and composition rules:

1. **Per-organization isolation:** Each `organization` Principal configures
   its own policy set independently. Policies of `org_A` MUST NOT alter
   internal rules of `org_B` (except through explicit session taint
   composition when a single client session reads memory from both
   organizations, Section 12.8.3).
2. **Extensibility and fail-closed unknown rules (Section 0.8):**
   Implementations MUST recognize the four core policy types (`"access"`,
   `"write"`, `"retention"`, `"logging"`). When an enforcer encounters an
   unknown `policy_type` or an unrecognized condition key inside `rules` on
   a policy with `enforcement: "mandatory"`, it MUST fail closed and deny
   the covered operation (and reject activation during `import` with
   `unsupported_security_constraint`, `blocking: true` per Section 7.2).
3. **Hierarchical tightening and strictest-wins composition:** Child OU or
   namespace policies MAY tighten (narrow) parent or org-wide policies and
   MUST NOT weaken any constraint from a parent policy marked
   `locked_floor: true` (reject with `POLICY_FLOOR_VIOLATION`). When
   multiple active policies of the same `policy_type` apply to one request
   or record, the enforcer MUST apply deterministic **strictest-wins**
   composition:
   - `access`: logical conjunction (intersection of allowed IP CIDRs; union
     of required VPN, profile, and device posture requirements).
   - `write`: strictest cross-principal write mode precedence
     (`"deny" > "require_approval" > "audit_only"`).
   - `retention`: maximum `min_retention_days` and minimum
     `max_retention_days`; any policy commit or overlapping combination
     where `min_retention_days > max_retention_days` MUST be rejected at
     commit time (`INVALID_REQUEST`) or fail closed on evaluation.
   - `logging`: union of required correlation scopes, highest capture
     granularity, and longest minimum audit retention period.
4. **Principal-only operations and anti-resurrection (Sections 0.2, 0.5, 0.6):**
   Policy management operations (`create_policy`, `update_policy`,
   `get_policy`, `list_policies`, `revoke_policy`) are Principal-only and
   require an authenticated org administrator authorized for both the
   `policy_type` and `scope` (Section 12.8.6). A `DisclosureGrant` MUST NOT
   authorize any policy mutation. Revoking a policy MUST record a durable
   `"org_policy"` revocation advancing `(source_store_id, org_id)`
   `deletion_epoch` (Section 7.1) so stale backups or imports cannot
   resurrect revoked policy versions. Every policy creation, update,
   suspension, or revocation MUST commit an atomic Plane 1
   `GovernanceAuditEvent` (`policy_created`, `policy_updated`,
   `policy_revoked`); audit commit failure MUST fail the mutation closed.
5. **Metadata minimization in Sealed and Share (Section 0.1):** Policy
   objects stored by a blind Store MUST use opaque `policy_id`, `org_id`,
   `ou_id`, and `namespaces` values and MUST NOT embed memory payloads,
   decrypted excerpts, or sensitive project names.

#### 12.8.2 Access Policy (`policy_type: "access"`) — Grant-integrated conditional access

An Access Policy defines contextual network and device prerequisites that
MUST be satisfied before organizational memory may be accessed, searched,
disclosed, or processed:

| Rule Field | Type | Description |
| :--- | :--- | :--- |
| `ip_allowlist` | array\<string\> \| null | Allowed IPv4/IPv6 CIDR blocks (e.g., `["198.51.100.0/24", "2001:db8:corp::/48"]`). Evaluated solely against Store-verified peer network identity — NEVER unverified client-supplied headers. `null` imposes no IP CIDR restriction. |
| `vpn_required` | boolean | When `true`, requires verified corporate VPN or private-network ingress matching optional `allowed_vpn_gateways[]` or `network_attestation_ref`. |
| `allowed_vpn_gateways` | array\<string\> | Optional list of opaque verified VPN gateway or private-link identifiers required when `vpn_required: true`. |
| `device_conditions` | object | Optional device posture requirements: `managed_device_required` (boolean), `enrolled_key_slot_required` (boolean — binding the caller to an active org `device` `KeySlot`, Section 12.4.1), `attestation_levels[]` (e.g., `"hardware_tpm"`, `"mdm_verified"`), `min_posture_tier` (opaque tier ID), and `taint_enforcing_client_required` (boolean — requires client/host PEP attestation of Write Policy taint tracking before releasing org memory). |
| `allowed_profiles` | array\<string\> | Optional subset of `["sealed", "connected_share", "connected_assist"]` permitted within the policy scope. |
| `apply_to` | array\<string\> | Operations or caller classes covered (defaults to `["member_access", "grant_evaluation", "admin_access"]`). |

Normative Access Policy and Section 5.4 grant-evaluation integration rules:

1. **Conjunctive evaluation inside Section 5.4 (Section 0.8 alignment):**
   Every Section 5.4 `DisclosureGrant` evaluation (and every organizational
   member `get`, `search`, `explain`, `add`, `update`, `export`, Assist
   execution, cursor pagination step, and idempotent replay under
   Section 0.5) where the subject or grantor is an `organization` Principal
   MUST evaluate all applicable active Access Policies conjunctively with
   the single selected `DisclosureGrant` (or active `OrgMembership` +
   `OrgRole`).
2. **Restrict-only invariant:** Passing an Access Policy MUST NEVER
   substitute for a `DisclosureGrant`, combine multiple grants, expand
   record-level scope, or relax `OrgMembership`/`OrgRole` checks. One
   grant still MUST authorize the whole delegated request (Section 0.8).
3. **Fail-closed context verification:** All evaluated signals (peer IP,
   VPN gateway attestation, device posture, enrolled `KeySlot` proof, PEP
   taint-enforcement attestation) MUST come from cryptographically or
   transport-verified context supplied by the Store or binding. If any
   required signal is absent, expired, spoofed/unverifiable, or fails the
   policy predicate — or if an active mandatory rule is unrecognized — the
   enforcer MUST deny access fail-closed (`POLICY_DENIED` or `GRANT_DENIED`,
   preserving Section 3.1 existence-hiding `NOT_FOUND` on record lookups)
   and emit a denial audit record per Logging Policy.
4. **Re-evaluation at every boundary:** Active Access Policies MUST be
   re-evaluated at request admission, job start, every `search` cursor
   page, every idempotent replay (Section 0.5), and immediately before
   disclosure or persistent commit. Tightening an IP allowlist or revoking
   device trust MUST immediately block active cursors and replays.

#### 12.8.3 Write Policy (`policy_type: "write"`) — Session taint labels and cross-contamination control

When an agent runtime or user client accesses `organization`-owned memory
and also holds access to an `individual` Principal's personal vault (or
another organization's vault) within the same session, organizational data
can cross-contaminate personal memory through agent summaries, inferred
facts, or tool writes. Write Policy establishes deterministic **session
taint labeling** and organization-selectable cross-principal write
controls:

1. **Session Taint Label (`ams.taint_label/0.1`):** Whenever a client,
   host runtime, agent plugin, or session-bound Store reads, searches,
   decrypts, or receives `organization`-owned memory (`owner_id = org_id`)
   within a session or execution context (`session_id` / `execution_id`),
   the Policy Enforcement Point (PEP) MUST attach an immutable, sticky
   `SessionTaintLabel` to that execution context:

   | Field | Type | Requirement | Description |
   | :--- | :--- | :--- | :--- |
   | `schema_version` | string | `REQUIRED` | MUST be `"ams.taint_label/0.1"`. |
   | `taint_id` | string | `REQUIRED` | Globally unique opaque taint instance identifier. |
   | `session_id` | string | `REQUIRED` | Opaque identifier of the active client/agent session or execution context. |
   | `source_org_id` | string | `REQUIRED` | Opaque `principal_id` of the `organization` Principal whose memory was read. |
   | `source_ou_id` | string \| null | `REQUIRED` | Opaque OU identifier of the accessed scope, or `null`. |
   | `source_policy_id` | string | `REQUIRED` | Active Write Policy `policy_id` governing this taint label. |
   | `source_policy_version` | integer | `REQUIRED` | Active `policy_version` at read time. |
   | `sensitivity_tier` | string \| null | `OPTIONAL` | Coarse/opaque sensitivity tier (`"standard"`, `"confidential"`, `"restricted"`, or opaque ID). |
   | `tainted_at` | string (RFC 3339) | `REQUIRED` | UTC timestamp when taint was attached. |
   | `taint_chain_ref` | string | `REQUIRED` | Opaque correlation handle linking back to the originating Plane 2 read `ExposureEvent` `attempt_id`(s) without embedding plaintext content. |

2. **Sticky monotonicity and propagation:** A `SessionTaintLabel` is
   **sticky and monotonic** for the lifetime of the session/execution
   context and MUST propagate to any child execution context, subagent
   invocation, or tool call spawned with context derived from the tainted
   session. Subsequent reads of non-org memory, prompt instructions, or
   agent self-assertions MUST NOT strip or downgrade an active taint label.
   Taint ends ONLY upon starting a fresh, isolated execution context with
   zero carried-over org context (or an explicit policy-authorized
   declassification logged on Plane 1). In Sealed and Share, taint labels
   MUST carry opaque identifiers only — never plaintext memory content or
   human-readable project names.
3. **Configurable cross-principal write modes:** Each organization selects
   how a tainted session is governed when it attempts a write (`add`,
   `update`, `import`, or memory persistence) targeting an `individual`
   Principal's personal memory store (and optionally another organization
   Principal via `cross_org_write_mode`):

   | Rule Field | Type | Description |
   | :--- | :--- | :--- |
   | `personal_principal_write_mode` | string (`REQUIRED`) | Organization-selected enforcement mode for tainted sessions writing to an `individual` Principal vault: `"deny"`, `"require_approval"`, or `"audit_only"`. |
   | `approval_authority` | string (`CONDITIONAL`) | Required when mode is `"require_approval"`: `"principal_acknowledgement"` (explicit interactive human Principal confirmation acknowledging org taint), `"org_reviewer"` (authenticated approval by a policy-designated org role such as `delegated_ou_admin`, `compliance_legal_admin`, or `super_admin`), or `"dual_approval"` (both). |
   | `approval_ttl_seconds` | integer (`CONDITIONAL`) | Bounded validity window for an approval artifact when mode is `"require_approval"`. |
   | `cross_org_write_mode` | string (`OPTIONAL`) | Enforcement mode for sessions tainted by `org_A` attempting writes into `org_B` (`"deny"` \| `"require_approval"` \| `"audit_only"`; defaults to `"deny"` when omitted). |
   | `require_pep_attestation` | boolean (`OPTIONAL`) | When `true` (RECOMMENDED for `"deny"` and `"require_approval"`), Access Policy MUST refuse releasing org memory to clients/hosts that cannot attest session taint enforcement. |

   Normative behavior per `personal_principal_write_mode`:
   - **`"deny"` (Prohibit):** The PEP MUST reject the personal-vault write
     fail-closed (`POLICY_TAINT_WRITE_DENIED`), prevent any commit, and
     emit a correlated audit event (Section 12.8.5).
   - **`"require_approval"` (Explicit Approval):** The PEP MUST block
     automatic/agent-initiated commit until an authenticated, unexpired
     approval artifact (`approval_ref`) bound to the `JCS` request
     fingerprint and `taint_id` is verified under `approval_authority` and
     logged (`taint_write_approval_recorded` on Plane 1 when org review is
     involved). **Section 0.2 & Section 12.1 safeguard:** organizational
     approval is strictly an outbound-taint gate at the PEP — the owning
     `individual` Principal STILL MUST authenticate and authorize every
     mutation to their own personal vault, and the organization gains ZERO
     read, write, export, or `LegalHold` authority over personal records.
   - **`"audit_only"` (Log Only):** The PEP permits the write (still
     subject to Section 5.1 Principal authority on the target vault), while
     mandating durable read-to-write correlation logging (Section 12.8.5).
     If mandatory audit logging fails, the write MUST fail closed
     (Section 0.9).
4. **Multi-organization and multi-OU taint composition:** If a single
   session accumulates taint labels from multiple organizations or OUs with
   different Write Policies, the PEP MUST evaluate every active taint label
   and apply **strictest-mode-wins** (`"deny" > "require_approval" >
   "audit_only"`). Any unrecognized mode MUST fail closed (`"deny"`).

#### 12.8.4 Retention Policy (`policy_type: "retention"`) — Classification and duration schedules

A Retention Policy binds Section 12.5 `retention_class` classifications to
enforceable per-organization (and OU/namespace-scoped) minimum and maximum
preservation durations:

| Rule Field | Type | Description |
| :--- | :--- | :--- |
| `default_retention_class` | string | Default `retention_class` assigned to new org records in scope when omitted (`"standard"` if unspecified). |
| `schedules` | array\<object\> | Nonempty list of per-class retention rules. Each entry defines: `retention_class` (`"ephemeral"` \| `"standard"` \| `"regulated"` \| `"permanent"` \| opaque/reverse-DNS ID), `min_retention_days` (non-negative integer or `"indefinite"`), `max_retention_days` (positive integer or `null`), `post_expiry_action` (`"expire_only"` \| `"schedule_forget"` \| `"require_review"`), and optional `backup_retention_ceiling_days` (disclosed bound for Section 4.6 deferred backup removal). |
| `allow_custom_classes` | boolean | Whether reverse-DNS / opaque custom `retention_class` identifiers beyond the four standard enums are permitted in scope. |

Normative Retention Policy rules:

1. **Schedule consistency:** For every schedule entry with finite bounds,
   `min_retention_days <= max_retention_days` MUST hold. The Store MUST
   reject contradictory schedules at policy commit (`INVALID_REQUEST`).
2. **Minimum retention enforcement (`conflict_pending`, Section 0.10):**
   Calling `forget` on a record whose `created_at + min_retention_days` has
   not yet elapsed (or whose `min_retention_days` is `"indefinite"`) MUST
   trigger Section 12.6 operational quarantine and return Section 4.8
   `status: "conflict_pending"` with category disposition
   `"conflict_pending"`, `reason_code: "retention_policy_conflict"`, and
   `conflict_review_id` — using exclusively Section 4.8 vocabulary.
3. **Maximum retention enforcement:** On `add` or `update` within scope,
   if `max_retention_days` is non-null, `record.expires_at` MUST be
   non-null and MUST NOT exceed `created_at + max_retention_days` (reject
   violations with `POLICY_RETENTION_VIOLATION`).
4. **Legal Hold precedence:** An active `LegalHold` (Section 12.6) ALWAYS
   overrides `max_retention_days` and `post_expiry_action:
   "schedule_forget"`, pausing destruction in quarantine until the hold is
   released.
5. **Prospective application:** Updating a Retention Policy applies
   prospectively to newly created records unless an explicitly audited
   compliance re-binding (`retroactive_scope`) is authorized by
   `compliance_legal_admin` and recorded on Plane 1 — NEVER mutating
   committed `MemoryRecord` `ams.aad/0.1` fields or `content_hash`.

#### 12.8.5 Logging Policy (`policy_type: "logging"`) — Read-to-write correlation and audit planes

A Logging Policy configures organizational audit depth, retention,
tamper-evidence, and read-to-write linkage over Section 12.7 Dual-Plane
Audit Logging and Section 5.7 `ExposureEvent`:

| Rule Field | Type | Description |
| :--- | :--- | :--- |
| `read_write_correlation` | object | Configures read-to-write linkage: `enabled` (boolean; MUST be `true` whenever an active Write Policy enforces taint controls), `link_scope` (subset of `["intra_org", "cross_org", "tainted_personal_write"]`), and `retain_taint_chain_days` (positive integer). |
| `plane_1_governance` | object | Governance / Control Plane settings: `min_retention_days` (positive integer), `tamper_evidence` (`"hash_chain"` \| `"worm"` \| `"both"`), and optional `export_sink_ref` (opaque SIEM/archive reference). |
| `plane_2_exposure` | object | Data Access / Disclosure Plane settings: `log_denied_attempts` (boolean; RECOMMENDED `true`), `log_policy_evaluations` (boolean), `log_org_member_reads` (boolean; whether internal org member reads emit Plane 2 `ExposureEvent` entries alongside delegated/cross-org disclosures), `min_retention_days` (positive integer), `tamper_evidence` (`"hash_chain"` \| `"worm"` \| `"both"`), and optional `export_sink_ref`. |

Normative Logging Policy rules:

1. **Read-to-write correlation linkage:** When `read_write_correlation` is
   enabled, every covered write (or denied/approved tainted write attempt)
   MUST emit a durable Plane 2 audit entry carrying opaque `session_id`,
   `correlation_id`, `taint_chain_ref` (referencing the originating org
   read `ExposureEvent` `attempt_id`s), `policy_id`, `policy_version`, and
   `decision` (`"allowed"` | `"denied"` | `"approved"` | `"logged"`). When
   a write involves organizational approval (`require_approval`), the same
   `correlation_id` MUST link the Plane 1 `taint_write_approval_recorded`
   event with the Plane 2 decision event.
2. **Cross-principal privacy and Sealed/Share minimization:** Read-to-write
   correlation logs stored on the organization's audit plane MUST NOT
   contain memory plaintext, decrypted payloads, embeddings, keys, or the
   target `individual` Principal's personal `record_id`, personal
   `namespace`, or personal payload metadata. For a tainted write targeting
   a personal vault, the organization's audit entry MUST record ONLY opaque
   `session_id`, `correlation_id`, `taint_chain_ref`,
   `target_principal_type: "individual"`, `write_policy_mode`, `policy_id`,
   and `decision`.
3. **Non-downgrade invariant (Section 0.9 alignment):** A Logging Policy
   MAY strengthen capture granularity, retention, and tamper-evidence, and
   MUST NEVER disable, defer, or weaken Section 0.9 / Section 5.7
   pre-disclosure durable `ExposureEvent` attempt recording, mandatory
   `unknown` outcome visibility, or fail-closed Plane 1 Governance Audit
   commits. Any policy configuration attempting to disable mandatory audit
   recording MUST be rejected (`INVALID_REQUEST`).

#### 12.8.6 Admin-level policy modification authority matrix

Policy creation, modification, locking, and revocation are governed by
strict per-role and per-scope authorization (Section 12.3.2). Every
policy mutation MUST satisfy Section 0.2 (authenticated org Principal
authority through an active `OrgMembership` + `OrgRole`), MUST emit an
atomic Plane 1 `GovernanceAuditEvent`, and MUST fail closed if
unauthorized or if audit recording fails:

| Role / Actor | Access Policy (`access`) | Write Policy (`write` — Taint) | Retention Policy (`retention`) | Logging Policy (`logging`) | Org-Wide `locked_floor` & Cross-OU Baseline |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`super_admin`** | Create / Update / Revoke (Org-wide) | Create / Update / Revoke (Org-wide) | Create / Update / Revoke (Org-wide; MUST NOT unilaterally lift active `LegalHold` preservation) | Create / Update / Revoke (Org-wide; MUST NOT disable §0.9 / mandatory Plane 1 audit or alter past logs) | **Authorized** (sets and modifies org-wide locked floors) |
| **`delegated_ou_admin`** | **Tighten ONLY** within `admin_scope` OUs/namespaces (narrower CIDR, stricter VPN/device) | **Tighten ONLY** within `admin_scope` (`audit_only` → `require_approval` → `deny`) | **Tighten ONLY** if explicitly delegated in `admin_scope` (higher `min_retention` / stricter class); MUST NOT weaken minimums | **Tighten ONLY** within `admin_scope` (extra capture/retention); MUST NOT disable or shorten audit | **PROHIBITED** (cannot set, weaken, or bypass org-wide locked floors) |
| **`security_key_admin`** | Create / Update / Revoke within assigned scope (Org-wide or OU; primary owner of device/network posture) | Create / Update / Revoke within assigned scope (primary owner of taint / PEP attestation rules) | **PROHIBITED** (read-only) | **Tighten ONLY** (security telemetry / denied-attempt capture) within assigned scope; MUST NOT shorten retention | Co-authorized for `access`/`write` floors only if explicitly delegated by `super_admin` |
| **`compliance_legal_admin`** | Read-only (MAY tighten if explicitly delegated; MUST NOT weaken security baselines) | **Tighten ONLY** for regulated scopes if delegated (MUST NOT weaken security floors) | **Primary Authority** — Create / Update / Revoke within assigned scope (Org-wide or OU) | **Primary Authority** — Create / Update / Revoke within assigned scope (read-write linkage, audit retention, WORM/hash-chain) | Co-authorized for `retention`/`logging` floors only if explicitly delegated by `super_admin` |
| **`audit_reviewer`** | Read-only | Read-only | Read-only | Read-only | **PROHIBITED** (read-only inspection of all policy versions and history) |
| **`key_custodian`** | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** | **PROHIBITED** (strict separation of duties) |
| **`member`** | Read-only (minimized visibility of constraints affecting own sessions) | Read-only (visibility of active taint state & write mode) | Read-only (applicable class/bounds) | **PROHIBITED** (no policy mutation; receives disclosure notice where required) | **PROHIBITED** |
| **`store_provider`** | Blind enforcement & structural validation ONLY; **PROHIBITED** from creating, altering, or bypassing | Enforcement support ONLY (where session-bound); **PROHIBITED** from altering or bypassing | Blind enforcement ONLY; **PROHIBITED** from altering or shortening schedules | Append-only persistence & enforcement ONLY; **PROHIBITED** from disabling or tampering with logs | **PROHIBITED** |

#### 12.8.7 Scope of guarantees and out-of-policy exfiltration boundary

AMS defines an honest, verifiable boundary for organizational policy
guarantees so deployments and auditors do not conflate technical policy
enforcement with impossible absolute data-loss prevention:

1. **Out-of-policy exfiltration is outside AMS responsibility:** Once an
   authorized user lawfully views or decrypts organizational memory inside
   an authorized client, **out-of-band / analog / out-of-policy
   exfiltration** is explicitly **outside the technical guarantee and
   responsibility boundary of AMS**. Specifically, AMS does NOT prevent
   and MUST NOT be claimed to prevent:
   - Screenshots, OS screen capture, or screen recording;
   - Photographing or filming a physical display with an external camera;
   - Manual transcription, dictation, re-typing, or human memorization;
   - Manual copy-paste or OS-level clipboard extraction occurring outside
     an AMS-controlled host or plugin boundary;
   - Exfiltration through unmanaged endpoints or modified/non-conforming
     clients (except to the extent Access Policy blocks such endpoints from
     receiving organizational memory in the first place).
2. **Normative guarantee wording boundary (policy enforcement + audit
   recording only):** Conforming implementations, product documentation,
   and Section 8.10 conformance claims MUST scope their guarantees strictly
   to:
   - **Deterministic policy enforcement** at declared AMS-controlled Policy
     Enforcement Points (Store, managed client, host agent runtime, and
     conforming plugin), **AND**
   - **Durable, tamper-evident audit recording** (Plane 1 governance events,
     Plane 2 exposure events, and configured read-to-write correlation
     trails).
3. **Prohibited claims:** Implementations MUST NOT claim "zero data
   leakage", "complete exfiltration prevention", "screenshot/copy-proof
   memory", or retroactive prevention of out-of-band human copying. Every
   conformance claim covering Section 12.8 MUST explicitly declare the
   enforced `policy_type` list, the exact PEP trust boundary, and the
   exclusion of out-of-band exfiltration (screenshots, manual copying,
   unmanaged endpoints) from AMS technical guarantees.

### 12.9 Verified JSON examples

The cryptographic examples below are reproducible test vectors using
test-only keys (never use in production): per-record DEK
`dek_org_01JORG01` = bytes `a0` through `bf` (hex), Organization Master
Key `kek_org_acme_sealed_01` = bytes `c0` through `df`, custodian 1 slot
wrapping key = bytes `e0` through `ff`, and custodian 1 test share = bytes
`31` through `50`. The decrypted payload is
`{"kind":"fact","statement":"Q4 revenue recognition follows ASC 606."}`.

#### Example 1: Organization-owned `Sealed` `MemoryRecord` with `retention_class`

```json
{
  "schema_version": "ams.record/0.1",
  "record_id": "rec_01JORG01A2B3C4D5E6F7G8H9J0",
  "lineage_id": "lin_01JORG01A2B3C4D5E6F7G8H9J0",
  "version": 1,
  "owner_id": "org_acme_01",
  "namespace": "ns_ou_fin_9b2e1c4a",
  "service_level": "sealed",
  "retention_class": "regulated",
  "status": "active",
  "created_at": "2026-12-28T06:00:01Z",
  "effective_at": "2026-12-28T06:00:00Z",
  "expires_at": null,
  "supersedes": null,
  "superseded_by": null,
  "content_hash": "sha256:c66bb69e6b623279be3784cc5dbea6e90da1292c22d74b213fca7fe9555351e7",
  "provenance": {
    "source_type": "user_explicit",
    "actor_id": "usr_emp_42a9c1",
    "observed_at": "2026-12-28T06:00:00Z"
  },
  "payload": null,
  "sealed_payload": {
    "alg": "AES-256-GCM",
    "key_id": "dek_org_01JORG01",
    "nonce": "AAAAAAAAAAAAAAAB",
    "aad_version": "ams.aad/0.1",
    "aad_fields": ["schema_version", "record_id", "lineage_id", "version", "owner_id", "namespace", "service_level", "supersedes", "expires_at", "effective_at", "provenance", "blind_tokens"],
    "ciphertext": "_4v5lBZu4wCRbzXblBf0_NEqD_840vFWL0qWLYjpCOOa3_YX7a8huzsJ8fZ63SPvzu4Q9NGvlbmotXg7QkE4sIYw97JOX42BHIsxvYFnUje5H7uYrg",
    "wrapped_dek": {
      "alg": "AES-256-GCM",
      "kek_id": "kek_org_acme_sealed_01",
      "nonce": "AAAAAAAAAAAAAAAB",
      "aad_version": "ams.wrap_aad/0.1",
      "ciphertext": "LuAc7uim7RYAmaGlk9khazab-msZK2In0QEuUafBE4wm-qwGGpMNb9oMqkEklmJk"
    }
  }
}
```

#### Example 2: Delegated Admin `OrgMembership` (OU-scoped)

```json
{
  "schema_version": "ams.org_membership/0.1",
  "membership_id": "mem_org_acme_0042",
  "org_id": "org_acme_01",
  "member_id": "usr_emp_42a9c1",
  "ou_id": "ou_apac_eng_01",
  "role_ids": ["delegated_ou_admin", "member"],
  "admin_scope": {
    "ou_ids": ["ou_apac_eng_01"],
    "include_sub_ous": true,
    "namespaces": ["ns_ou_eng_4c1a8e2b"]
  },
  "status": "active",
  "created_at": "2026-06-01T00:00:00Z",
  "updated_at": "2026-12-28T06:00:00Z",
  "revoked_at": null
}
```

#### Example 3: M-of-N `org_recovery_share` `KeySlot` (Share 1 of 2-of-3)

```json
{
  "schema_version": "ams.key_slot/0.1",
  "slot_id": "slot_org_rec_01_share1",
  "slot_type": "org_recovery_share",
  "slot_version": 1,
  "owner_id": "org_acme_01",
  "service_level": "sealed",
  "kek_id": "kek_org_acme_sealed_01",
  "device_id": null,
  "recovery_group_id": "recgrp_org_acme_01",
  "threshold_m": 2,
  "total_shares_n": 3,
  "share_index": 1,
  "custodian_id": "usr_custodian_01",
  "status": "active",
  "created_at": "2026-12-28T06:00:00Z",
  "revoked_at": null,
  "alg": "AES-256-GCM",
  "kdf": null,
  "nonce": "AAAAAAAAAAAAAAAB",
  "ephemeral_public": null,
  "aad_version": "ams.org_slot_aad/0.1",
  "wrapped_kek": "n0E0_jjYIfnXxiu5VesGg1av4FEUS1ziifuqLVpTPhfSnjhoFHtrzZQYi04FQZj9"
}
```

#### Example 4: Cross-Organization `DisclosureGrant` (`org_acme_01` → `org_partner_02`)

```json
{
  "grant_id": "grt_01JCORG01",
  "grantor_id": "org_acme_01",
  "subject_id": "org_acme_01",
  "recipient_id": "org_partner_02",
  "recipient_key_id": "key_org_partner_share_01",
  "recipient_key_version": 3,
  "scope": {
    "record_ids": ["rec_01JORG02B3C4D5E6F7G8H9J0K1"],
    "membership": "snapshot"
  },
  "operations": ["disclose"],
  "permissions": {
    "share": true,
    "assist": false,
    "training": false,
    "persistent": false,
    "future": false
  },
  "purpose": "joint_audit_evidence_exchange",
  "issued_at": "2026-12-28T06:10:00Z",
  "expires_at": "2026-12-29T06:10:00Z",
  "constraints": {
    "execution_id": "xorg_run_01J001",
    "embedding_allowed": false
  },
  "consent_ref": "gov_evt_01J001"
}
```

#### Example 5: `forget` Propagation Report with Legal Hold Conflict (`conflict_pending`)

```json
{
  "request_id": "fgt_01JORG99",
  "record_id": "rec_01JORG01A2B3C4D5E6F7G8H9J0",
  "status": "conflict_pending",
  "requested_at": "2026-12-28T06:20:00Z",
  "effective_at": "2026-12-28T06:20:01Z",
  "updated_at": "2026-12-28T06:20:01Z",
  "results": [
    {
      "category": "primary_record",
      "disposition": "conflict_pending",
      "reason_code": "legal_hold_conflict",
      "conflict_review_id": "crev_01JHOLD88",
      "hold_ref": "hold_01JMATTER07"
    },
    {
      "category": "caches",
      "disposition": "deleted"
    },
    {
      "category": "search_indexes",
      "disposition": "deleted"
    }
  ],
  "limitations": []
}
```

#### Example 6: Plane 1 `GovernanceAuditEvent` (Correlated with Legal Hold Conflict)

```json
{
  "schema_version": "ams.governance_audit/0.1",
  "event_id": "gaud_01J009",
  "occurred_at": "2026-12-28T06:20:01Z",
  "org_id": "org_acme_01",
  "ou_id": "ou_fin_01",
  "actor_id": "usr_admin_09",
  "actor_roles": ["delegated_ou_admin"],
  "action": "forget_conflict_opened",
  "target_type": "memory_record",
  "target_id": "rec_01JORG01A2B3C4D5E6F7G8H9J0",
  "outcome": "conflict_pending",
  "reason_code": "legal_hold_conflict",
  "correlation_id": "corr_fgt_01JORG99"
}
```

#### Example 7: Access Policy (`policy_type: "access"`, Grant-Integrated)

```json
{
  "schema_version": "ams.org_policy/0.1",
  "policy_id": "pol_acme_access_01",
  "org_id": "org_acme_01",
  "policy_type": "access",
  "policy_version": 2,
  "scope": {
    "scope_type": "org",
    "ou_ids": ["ou_root_acme_01"],
    "include_sub_ous": true,
    "namespaces": []
  },
  "status": "active",
  "enforcement": "mandatory",
  "locked_floor": true,
  "rules": {
    "ip_allowlist": ["198.51.100.0/24", "2001:db8:acme::/48"],
    "vpn_required": true,
    "allowed_vpn_gateways": ["vpngw_acme_us_01", "vpngw_acme_apac_02"],
    "device_conditions": {
      "managed_device_required": true,
      "enrolled_key_slot_required": true,
      "attestation_levels": ["hardware_tpm", "mdm_verified"],
      "min_posture_tier": "tier_corp_strict",
      "taint_enforcing_client_required": true
    },
    "allowed_profiles": ["sealed", "connected_share"],
    "apply_to": ["member_access", "grant_evaluation", "admin_access"]
  },
  "updated_by": "usr_superadmin_01",
  "created_at": "2026-11-01T00:00:00Z",
  "updated_at": "2026-12-28T07:00:00Z",
  "effective_at": "2026-12-28T07:00:00Z",
  "revoked_at": null
}
```

#### Example 8: Write Policy (`policy_type: "write"`) and `SessionTaintLabel`

```json
{
  "schema_version": "ams.org_policy/0.1",
  "policy_id": "pol_acme_write_taint_01",
  "org_id": "org_acme_01",
  "policy_type": "write",
  "policy_version": 1,
  "scope": {
    "scope_type": "ou",
    "ou_ids": ["ou_fin_01"],
    "include_sub_ous": true,
    "namespaces": []
  },
  "status": "active",
  "enforcement": "mandatory",
  "locked_floor": true,
  "rules": {
    "personal_principal_write_mode": "require_approval",
    "approval_authority": "dual_approval",
    "approval_ttl_seconds": 900,
    "cross_org_write_mode": "deny",
    "require_pep_attestation": true
  },
  "updated_by": "usr_secadmin_02",
  "created_at": "2026-12-28T07:05:00Z",
  "updated_at": "2026-12-28T07:05:00Z",
  "effective_at": "2026-12-28T07:05:00Z",
  "revoked_at": null
}
```

Attached `SessionTaintLabel` after reading an `ou_fin_01` record:

```json
{
  "schema_version": "ams.taint_label/0.1",
  "taint_id": "tnt_01JFIN99A1B2C3D4",
  "session_id": "sess_01JAGENT77X8Y9Z0",
  "source_org_id": "org_acme_01",
  "source_ou_id": "ou_fin_01",
  "source_policy_id": "pol_acme_write_taint_01",
  "source_policy_version": 1,
  "sensitivity_tier": "confidential",
  "tainted_at": "2026-12-28T07:10:02Z",
  "taint_chain_ref": "tchain_att_01JEXP44"
}
```

#### Example 9: Retention Policy (`policy_type: "retention"`)

```json
{
  "schema_version": "ams.org_policy/0.1",
  "policy_id": "pol_acme_retention_01",
  "org_id": "org_acme_01",
  "policy_type": "retention",
  "policy_version": 1,
  "scope": {
    "scope_type": "org",
    "ou_ids": ["ou_root_acme_01"],
    "include_sub_ous": true,
    "namespaces": []
  },
  "status": "active",
  "enforcement": "mandatory",
  "locked_floor": true,
  "rules": {
    "default_retention_class": "standard",
    "allow_custom_classes": true,
    "schedules": [
      {
        "retention_class": "ephemeral",
        "min_retention_days": 0,
        "max_retention_days": 30,
        "post_expiry_action": "schedule_forget",
        "backup_retention_ceiling_days": 30
      },
      {
        "retention_class": "standard",
        "min_retention_days": 0,
        "max_retention_days": 1095,
        "post_expiry_action": "expire_only",
        "backup_retention_ceiling_days": 90
      },
      {
        "retention_class": "regulated",
        "min_retention_days": 2555,
        "max_retention_days": 3650,
        "post_expiry_action": "require_review",
        "backup_retention_ceiling_days": 90
      },
      {
        "retention_class": "permanent",
        "min_retention_days": "indefinite",
        "max_retention_days": null,
        "post_expiry_action": "require_review",
        "backup_retention_ceiling_days": 90
      }
    ]
  },
  "updated_by": "usr_compliance_03",
  "created_at": "2026-12-28T07:15:00Z",
  "updated_at": "2026-12-28T07:15:00Z",
  "effective_at": "2026-12-28T07:15:00Z",
  "revoked_at": null
}
```

#### Example 10: Logging Policy (`policy_type: "logging"`) and Correlated Tainted-Write Audit Entry

```json
{
  "schema_version": "ams.org_policy/0.1",
  "policy_id": "pol_acme_logging_01",
  "org_id": "org_acme_01",
  "policy_type": "logging",
  "policy_version": 1,
  "scope": {
    "scope_type": "org",
    "ou_ids": ["ou_root_acme_01"],
    "include_sub_ous": true,
    "namespaces": []
  },
  "status": "active",
  "enforcement": "mandatory",
  "locked_floor": true,
  "rules": {
    "read_write_correlation": {
      "enabled": true,
      "link_scope": ["intra_org", "cross_org", "tainted_personal_write"],
      "retain_taint_chain_days": 365
    },
    "plane_1_governance": {
      "min_retention_days": 2555,
      "tamper_evidence": "both",
      "export_sink_ref": "sink_acme_siem_p1"
    },
    "plane_2_exposure": {
      "log_denied_attempts": true,
      "log_policy_evaluations": true,
      "log_org_member_reads": true,
      "min_retention_days": 730,
      "tamper_evidence": "hash_chain",
      "export_sink_ref": "sink_acme_siem_p2"
    }
  },
  "updated_by": "usr_compliance_03",
  "created_at": "2026-12-28T07:20:00Z",
  "updated_at": "2026-12-28T07:20:00Z",
  "effective_at": "2026-12-28T07:20:00Z",
  "revoked_at": null
}
```

Correlated Plane 2 `ExposureEvent` (minimized — no personal `record_id`, `namespace`, or payload metadata):

```json
{
  "event_id": "exp_01JTAINT88",
  "attempt_id": "att_01JTAINT88",
  "occurred_at": "2026-12-28T07:12:15Z",
  "subject_id": "org_acme_01",
  "grant_id": null,
  "actor_id": "usr_emp_42a9c1",
  "recipient_id": "target_principal_type:individual",
  "action": "tainted_write_gate",
  "scope_ref": "tchain_att_01JEXP44",
  "purpose": "write_policy_taint_enforcement",
  "profile": "AMS-Sealed",
  "outcome": "denied",
  "execution_id": "sess_01JAGENT77X8Y9Z0",
  "reason_code": "POLICY_TAINT_WRITE_DENIED",
  "correlation_id": "corr_tnt_01JFIN99A1B2C3D4"
}
```

---

## 13. Dreaming (Memory Integration) Semantics

### 13.1 Definition and scope

**Dreaming** is an integration process that runs over a bounded, explicitly
enumerated input set — session traces and/or existing `MemoryRecord`
revisions — and produces derived records that consolidate, merge, split, or
refine the inputs. Dreaming is a process around the AMS operations, not a new
wire operation: v0.1 defines no `dream` operation, and the Section 1.2
non-goals apply. AMS does not mandate how integration logic works; it defines
the authorization, provenance, and propagation contract around it.

1. A dreaming run MUST have a stable `run_id` and an input set fixed before
   processing begins. The run and its configuration MUST be recorded in the
   provenance of every output (Section 13.6).
2. Dreaming MUST NOT create, mutate, or delete records outside Sections 3,
   4, and 5. Every output record is committed through `add` or `update` with
   Principal authority (Sections 0.2 and 5.1); a service or agent MAY propose
   outputs but MUST NOT commit them on its own authority.
3. Dreaming MUST NOT trigger, imply, or silently perform a profile transition
   (Sections 0.7 and 6.7).

### 13.2 Inputs

1. Inputs are of two kinds: (a) **session traces** — client-side conversation
   or event logs that are not themselves `MemoryRecord` instances; and (b)
   **record sets** — explicit lists of existing revision IDs.
2. Every record input MUST be an authorized, live revision at run start —
   `status == "active"` and unexpired (Sections 2.2 and 2.4) — and the
   complete transitive source set of every derived input MUST be covered by
   the same single authorization basis (Section 5.4). Provider-side runs
   MUST NOT combine inputs across grants (Section 0.8).
3. Session traces are outside the `MemoryRecord` model in v0.1. An
   implementation that uses traces as dreaming input MUST disclose their
   retention, authorization, and deletion handling, and MUST treat trace
   content derived from a forgotten record as affected derived data under
   Section 4.2. Provider-side runs MUST use record-set inputs only in v0.1:
   grant scope is record-level (Sections 0.8 and 5.4), so trace content MUST
   first be committed as `MemoryRecord` revisions through Principal-authorized
   `add` before any provider-side processing. Client-side runs MAY use traces
   directly, subject to the disclosure duties of this item.
4. Inputs MUST be revalidated — authorization, deletion state, supersession,
   and expiration — immediately before each output commit (Section 4.3.1). A
   run MUST NOT commit outputs derived from inputs that became forgotten,
   superseded, expired, or unauthorized mid-run, and a re-run MUST NOT
   resurrect forgotten content (Sections 0.5 and 4.4).

### 13.3 Outputs and links

1. Every dreaming output that is a `MemoryRecord` MUST carry durable
   `derived_from` links to all direct input revision IDs, committed with the
   record (Section 4.2). In Sealed and Share these mappings are
   client-maintained and encrypted; protected relationships MUST NOT be
   disclosed to the Store (Section 4.2).
2. **New-lineage outputs** (merges, splits, and multi-source summaries) use
   `version: 1`, `supersedes: null`, and a fresh `lineage_id`. A merge MUST
   NOT point `supersedes` at revisions of more than one lineage: the linear
   chain invariant of Section 2.4 permits supersession within one lineage
   only.
3. **Refinement outputs** (a derived revision replacing one lineage's head)
   are committed via `update` per Section 3.5, with `supersedes` set to the
   prior head and a valid `provenance.supersession_reason` (Section 2.3).
4. A dreaming run MUST NOT delete, tombstone, or supersede its inputs.
   Retiring absorbed or split inputs requires separate Principal-authorized
   `forget` or `update` (Section 0.2).

### 13.4 Conflict resolution

1. When inputs conflict, dreaming MUST NOT silently discard any input's
   contribution. The run MUST either (a) preserve the conflicting
   contributions as separate derived records whose provenance reflects the
   conflict, or (b) withhold output commit and surface the conflict to the
   Principal for review.
2. Resolution behavior MUST be deterministic for a fixed input set and run
   configuration, and the configuration identifier MUST be recorded in output
   provenance (Section 13.6).
3. Output confidence MUST be recorded when input confidences exist — in the
   envelope `provenance` where Section 2.3 permits it, and otherwise inside
   `payload.provenance` (Section 2.3 rule 2) — and SHOULD NOT exceed the
   minimum confidence of the contributing inputs.

### 13.5 Duplicate merging and large-unit splitting

1. **Duplicate merge.** When inputs are duplicates of one another, the merged
   output is a new-lineage derived record (Section 13.3) whose `derived_from`
   covers every duplicate. Dreaming MUST NOT mark merged inputs superseded or
   otherwise remove them from the authorized set; they remain retrievable
   under Section 3.3 until the Principal retires them.
2. **Split.** When one input is composite or exceeds an implementation-defined
   size bound disclosed in the run configuration, the outputs are multiple
   new-lineage derived records, each with `derived_from` pointing at the
   source revision. The source remains active until Principal action.
3. Merging and splitting MUST NOT lose provenance: every output MUST remain
   traceable to every input revision (Section 4.2), so that `forget` on any
   input propagates to every affected output (Section 13.7).

### 13.6 Provenance of dreaming outputs

1. Dreaming outputs MUST use `provenance.source_type: "agent_inferred"` and
   MUST NOT use `"user_explicit"` (consistent with test AMS-ASSIST-004,
   Section 8.5).
2. The dreaming generation and its input list MUST be recorded in
   `payload.provenance.dreaming` — the extension point that Section 2.3 rule 2
   provides for additional provenance. In Sealed and Share this object is
   inside the encrypted payload; envelope-visible provenance MUST remain
   within the Section 2.3 limits. The object MUST contain `run_id`, `method`,
   `config_id`, `started_at`, `completed_at`, `input_record_ids` (or opaque
   trace references, format implementation-defined and disclosed in the run
   configuration), and `conflict_policy` (`"preserve_all"` per Section 13.4
   item 1(a), `"principal_review"` per item 1(b), or a reverse-DNS extension).
3. Envelope `provenance.actor_id` identifies the executing actor of the run
   (the client, plugin, or service identity) and `provenance.observed_at` is
   the time the output was derived; both remain subject to Section 2.3.

Example `payload` fragment from a client-side run by the Principal's client
over its own Share and Sealed records (the `provenance` member shown is
`payload.provenance`; for Sealed and Share the entire `payload` is encrypted
inside `sealed_payload`, distinct from the envelope `provenance` field of
Section 2.3):

```json
{
  "provenance": {
    "dreaming": {
      "run_id": "drm_01JFR9K8V2X7M4N6P8Q0R2S4T6",
      "method": "org.example.consolidation/v1",
      "config_id": "org.example.consolidation-config/3",
      "started_at": "2026-12-27T08:00:00Z",
      "completed_at": "2026-12-27T08:05:00Z",
      "input_record_ids": [
        "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
        "rec_01JFR9P4W9Y2Z5A8B1C4D7E0F3"
      ],
      "conflict_policy": "preserve_all"
    }
  }
}
```

### 13.7 Forget propagation

1. Dreaming outputs are Derived Data (Section 1.4); the derivation tracking
   of Section 4.2 applies in full, including preservation through import,
   export, backup, and recovery.
2. `forget` on any input MUST propagate to every output that directly or
   transitively derives from it, under the multi-source rules of Section 4.3.
   Reports MUST use only the Section 4.8 vocabulary (Section 0.10), with
   categories such as `derived_records` and `summaries` as applicable.
3. Import MUST NOT resurrect forgotten inputs or outputs (Section 0.6);
   tombstones and revocations win over imported state.
4. A clean re-derivation after `forget` requires fresh IDs, new dependency
   links, and a Principal-authorized `add` (Section 4.3); contaminated
   outputs MUST remain unavailable by exact ID and through every restoration
   path.

### 13.8 Execution subject by profile

| Profile | Execution subject | Store behavior | Output commit |
|---|---|---|---|
| AMS-Sealed | The Principal's client or plugin only, inside the user-controlled boundary | MUST NOT execute dreaming or any content-derived processing (Section 6.3.2) | Principal-authorized `add`/`update`; outputs are client-encrypted Sealed revisions |
| AMS-Connected-Share | Client side only (rules 5 and 6 below): the recipient client for delivered content, or the Principal's client for its own records | The relay MUST NOT execute dreaming or generate, store, or use provider-side derived artifacts from Share records (Sections 0.1 and 6.4.2) | See rules 5 and 6 below |
| AMS-Connected-Assist | The provider pipeline, within the scope of one active grant | Plaintext processing only under the Section 5.1 conditions; every processing step MUST be named in the grant's `operations` (Section 5.2.1, e.g. `infer`, `summarize`, `extract`) | The service proposes; only a Principal-authorized write commits (Sections 5.1 and 0.2; test AMS-ASSIST-004) |

Additional rules:

1. Assist dreaming requires the complete Section 5.1 basis (Section 0.3):
   the Assist profile on every input revision, recorded Principal opt-in, and
   one active grant covering every input and every operation (Section 0.8),
   with Section 5.7 attempt and outcome recording before processing
   (Section 0.9).
2. Retained provider-side outputs require `persistent: true` and
   `constraints.retention_until` on that grant (Section 5.3.4).
3. A recurring or background dreaming pipeline is a subsequent execution
   context and requires `future: true` on the grant (Section 5.3.5); without
   it, each run needs a fresh grant bound to its own execution context.
4. An implementation MUST NOT fall back to a broader execution subject when
   the authorized one is unavailable; dreaming MUST fail closed rather than
   silently downgrade (Sections 6.3.2 and 9.5).
5. **Share, recipient side.** Dreaming over content delivered under a share
   grant executes on the recipient client within the recipient's
   independently controlled boundary; it is outside AMS authorization scope
   and subject to Section 4.7. Outputs are the recipient's own records in the
   recipient's own store; the relay MUST NOT receive them. Recipient-side
   retention under the provider's control requires `persistent: true` on the
   share grant (Sections 5.1 and 5.3.1).
6. **Share, Principal side.** The Principal's client MAY process its own
   Share records client-side (Section 6.2). An implementation MUST NOT commit
   dreaming outputs derived from Share records to a Share store: Section 6.4.2
   item 4 prohibits the Store from storing derived data from Share records,
   and client-committed records are not exempted. Such outputs MAY be
   committed to stores where that prohibition does not apply.

### 13.9 Organizational interactions

For an `organization` Principal (Section 12.1), this section and Sections 14
and 16 apply with the Section 12 overlays:

1. Principal authority for output commits is exercised solely through
   authenticated representatives holding an active `OrgMembership` and
   `OrgRole` covering the operation and target scope (Sections 5.1, 12.2, and
   12.3).
2. Grant evaluation under Section 5.4 includes applicable organizational
   Access Policies conjunctively (Section 12.8.2); dreaming inputs and index
   sources MUST satisfy them.
3. Records under an active `LegalHold` or in `conflict_pending` are
   operationally suppressed: dreaming and index generation MUST NOT process
   them (Section 12.6), and `retention_class` conflict checks apply to output
   commits (Section 12.5).
4. Write Policy session taint applies when a dreaming or indexing session
   that read organization-owned memory commits outputs to another Principal's
   vault (Section 12.8.3).

---

## 14. Session-Start Index Injection Pattern

### 14.1 Pattern definition

The **index injection** pattern has a plugin or host generate an index
document over authorized memory records — a `memory.md`-like artifact — and
inject it into the agent's context at session start. The pattern is a plugin
capability declaration plus generation and refresh rules; it is not a new
wire operation.

1. A plugin offering index injection MUST declare it in `capabilities`
   (Section 9.3) as an `index_injection` object with `enabled`,
   `index_format`, `max_entries`, `generation` (`"client"` or `"provider"`,
   subject to the profile rules of Section 14.4), and `refresh`
   (`"session_start_revalidate"` in v0.1, or a reverse-DNS extension
   identifier). Capability expansion requires a manifest version bump and
   renewed host/user consent (Section 9.3).
2. Injection occurs at session start, after the Section 9.6 version and
   capability exchange, and only within the session's negotiated capability
   intersection.

```json
{
  "capabilities": {
    "operations": ["search", "get", "explain"],
    "service_levels": ["sealed", "connected_share", "connected_assist"],
    "embeddings": "none",
    "derived_data_propagation": {
      "enabled": true,
      "scope": ["derived_records", "summaries", "search_indexes", "agent_context"]
    },
    "exposure_recording": true,
    "grant_enforcement": "technical",
    "loss_reporting": true,
    "index_injection": {
      "enabled": true,
      "index_format": "memory.md",
      "max_entries": 200,
      "generation": "client",
      "refresh": "session_start_revalidate"
    }
  }
}
```

### 14.2 The index is derived data

1. The index is Derived Data (Section 1.4; Section 4.2 lists search indexes,
   materialized views, and persistent agent context). It MUST maintain
   `derived_from` links, or equivalent dependency information, to every
   source revision (Section 4.2).
2. On `forget` of a source, affected entries MUST be removed or the affected
   portion rebuilt (Section 4.3), and the action MUST be reported under the
   Section 4.8 `search_indexes` category using only the Section 4.8
   dispositions (Section 0.10).
3. The index MUST NOT serve superseded, expired, forgotten, or unauthorized
   content (Sections 3.5 and 3.3).

### 14.3 Index provenance and refresh rules

1. The index document MUST carry `schema_version: "ams.index/0.1"` and its own
   provenance header: `index_id`, `generated_at`, `generator` identity, the
   source revision IDs or opaque references, a digest over the source set, and
   the generating configuration identity.
2. The index MUST be revalidated at every session start before injection:
   authorization (Section 5.4), deletion state (Section 4.4), supersession
   (Section 2.4), expiration, and grant validity are re-checked, and stale
   entries MUST be dropped rather than served. The same invalidation MUST
   apply during the session upon any `forget`, supersession, expiration, or
   loss of authorization affecting an entry (Section 3.3).
3. The index MUST NOT reveal the existence of inaccessible records — no
   counts, placeholders, or metadata traces (Section 3.1). This applies to
   injected content exactly as to search results.
4. Injecting memory content into an agent context is a read or disclosure:
   for a non-Principal agent it requires one active grant naming the
   operation (`get` or `search` per Section 5.2.1) and covering the injected
   scope, with Section 5.7 attempt and outcome recording (Section 0.9);
   injection that discloses content to an independent recipient additionally
   requires `disclose` with `share: true` on the same grant (Section 5.1).
   Natural-language instructions inside records or index entries are not
   authority (Section 9.5); hosts SHOULD mark injected index content as
   untrusted data.
5. For organization Principals, Section 13.9 applies to index generation,
   refresh, and injection.

Example index header, client-generated over the Principal's own Share and
Sealed records:

```json
{
  "schema_version": "ams.index/0.1",
  "index_id": "idx_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
  "generated_at": "2026-12-27T08:10:00Z",
  "generator": "plugin:org.example.ams-client/1.2.0",
  "generator_config_id": "org.example.index-config/v2",
  "source_record_ids": [
    "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
    "rec_01JFR9P4W9Y2Z5A8B1C4D7E0F3"
  ],
  "source_set_digest": "sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4",
  "entries": [
    {
      "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
      "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
      "version": 2
    },
    {
      "record_id": "rec_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
      "lineage_id": "lin_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
      "version": 1
    }
  ]
}
```

### 14.4 Generation subject by profile

| Profile | Index generation | Index storage |
|---|---|---|
| AMS-Sealed | Client or plugin only, inside the user-controlled boundary; the provider MUST NOT generate, store, or read indexes over protected content (Section 6.3.2) | Client-local and encrypted at rest; MUST NOT be uploaded to provider-controlled storage |
| AMS-Connected-Share | The acting client only — the recipient client within its own boundary, or the Principal's client for its own records; the relay MUST NOT generate indexes (Sections 0.1 and 6.4.2) | Client-local within the acting boundary |
| AMS-Connected-Assist | The provider MAY generate and maintain the index under one active grant naming `index` in `operations` with `assist: true` (Sections 5.1 and 5.2.1) | Provider-side retention requires `persistent: true` and `constraints.retention_until` (Section 5.3.4); otherwise the index is removed when the authorized execution context ends |

---

## 15. Usefulness Evaluation (Separate from Conformance)

### 15.1 Separation from conformance

1. Sections 8 and 8.10 define conformance: semantic behavior verified by the
   public test suite. This section defines **utility evaluation**: empirical
   measurement of whether memory improves agent task outcomes. The two are
   independent. Utility results MUST NOT be presented as conformance
   evidence, and conformance status MUST NOT be inferred from utility
   results.
2. Utility claims are not conformance claims under Section 8.10; the Section
   8.10 claim format does not apply to them, but the disclosure discipline of
   Section 15.3 does.

### 15.2 Measurement methodology

1. **Design.** Controlled ablation: two arms, memory-enabled and
   memory-disabled, with identical model and version, decoding parameters,
   task suite, and prompts except for the memory injection itself.
2. **Task suite.** Versioned and published, with per-task pass criteria fixed
   before the runs — deterministic checks or a disclosed judging rubric.
3. **Metrics.** (a) Pass rate per arm, with run count and variance or
   confidence interval; (b) token usage — total input and output tokens per
   task, with memory-attributable input tokens reported separately; (c)
   latency — end-to-end and time-to-first-token, at least p50 and p95.
4. **Runs.** Multiple runs per arm with the count disclosed; warm/cold cache
   and retrieval conditions disclosed. Results MUST report variance, not only
   means.

### 15.3 Conditions disclosure for claims

Any public utility claim MUST disclose, at minimum: model name and version;
decoding parameters; task suite identifier, version, and size; memory store
size and composition; injection method (the Section 14 pattern or another
explicitly named method) and retrieval method; hardware, region, or service
configuration; evaluation date; run count per arm; variance; and whether the
evaluation is self-reported or third-party. Claims MUST NOT use absolute
language and MUST NOT compare arms evaluated under unmatched conditions. A
machine-readable conditions report using `schema_version: "ams.eval/0.1"`
SHOULD accompany any public claim.

```json
{
  "schema_version": "ams.eval/0.1",
  "evaluation_id": "eval_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
  "claim": "memory-enabled arm improves task pass rate",
  "conditions": {
    "model": "org.example.model/2.1",
    "decoding": { "temperature": 0.0, "max_tokens": 2048 },
    "task_suite": "org.example.tasks/2026-12",
    "task_count": 120,
    "memory_store": {
      "record_count": 500,
      "composition": "mixed fact/preference/episodic"
    },
    "injection_method": "ams.section14.session_start_index",
    "retrieval_method": "ams.search.core",
    "arms": ["memory_enabled", "memory_disabled"],
    "runs_per_arm": 3,
    "hardware": "org.example.cloud/gpu-region-1",
    "evaluated_at": "2026-12-27T09:00:00Z",
    "reported_by": "self"
  },
  "metrics": {
    "pass_rate": {
      "memory_enabled": 0.82,
      "memory_disabled": 0.61,
      "runs": 3,
      "stddev": { "memory_enabled": 0.03, "memory_disabled": 0.04 }
    },
    "tokens": {
      "memory_attributable_input_tokens_mean": 1450,
      "total_input_tokens_mean": 6200,
      "output_tokens_mean": 380
    },
    "latency": {
      "e2e_p50_ms": 4200,
      "e2e_p95_ms": 9100,
      "ttft_p50_ms": 320,
      "ttft_p95_ms": 890
    }
  }
}
```

### 15.4 Prohibited uses

Utility measurements MUST NOT be used to claim security, privacy, or deletion
properties; those are conformance matters (Sections 4, 6, and 8). An
implementation MUST NOT condition a conformance claim on utility results, and
MUST NOT present a utility benchmark as evidence that Section 0 guarantees
hold.

---

## 16. Filesystem-like Derived Layout (Storage Binding Pattern)

### 16.1 Pattern definition

A **filesystem-like derived layout** binds AMS to a hierarchical file
repository — directories for namespaces, files for records, and index files
at directory levels — as a storage binding pattern under Section 10. Record
files are the authoritative store (single source of truth) under Section 10
rules; derived files — summaries and indexes — are Derived Data under
Sections 1.4 and 4, and the binding MUST declare which files are which. The
binding MUST declare the mapping per Section 10.1, including the authoritative
repository and the supported operations and service profiles, and MUST publish
a `guarantee_level` with the Section 10.2 gap detail: each weakened or
unsupported semantic, the affected operations and conditions, and the
observable consequence or failure behavior. Binding declarations for this
pattern use `schema_version: "ams.binding/0.1"`.

```json
{
  "schema_version": "ams.binding/0.1",
  "binding_id": "bind_org_example_fs_01",
  "layout": "filesystem-hierarchical",
  "repository": "org.example.vault",
  "service_profiles": ["AMS-Sealed", "AMS-Connected-Assist"],
  "operations": ["add", "search", "get", "update", "forget", "explain"],
  "guarantee_level": "partial",
  "mapping": {
    "namespace": "directory_path",
    "record_revision": "file_plus_sidecar",
    "supersession": "sidecar_revision_chain",
    "derived_artifacts": "derived_directories_plus_index_files",
    "tombstones": "independent_sidecar_log"
  },
  "declared_gaps": [
    {
      "semantic": "atomic_multi_file_commit",
      "affected_operations": ["update", "forget"],
      "conditions": "crash between record file write and sidecar or index update",
      "observable_consequence": "stale derived entries are blocked at resync; reads fail closed until revalidated"
    }
  ]
}
```

### 16.2 Mapping to the record-level model

| AMS concept | Filesystem mapping | Binding requirements |
|---|---|---|
| `namespace` | Directory path | Path-independent identity per Section 10.1: the `record_id`-to-file mapping is kept in a sidecar and stays stable across moves and renames |
| `MemoryRecord` revision | File content plus sidecar metadata, or one file per revision | Declare how `record_id` and `version` identify a revision and how fields are encoded (Section 10.1) |
| `supersedes` / `superseded_by` | Sidecar revision chain or declared native version history | Atomic transition per Section 2.4; declare crash behavior between the two updates |
| Derived artifacts (summaries, indexes) | Files in derived directories plus index files | Derived Data per Section 4.2 with `derived_from` links; forget propagation per Section 4.3 |
| Tombstones, `deletion_epoch` | Independent sidecar log | MUST NOT rely on native trash or version history (Section 10.1) |
| Index files | Derived index artifacts | Section 14 rules apply to their content, provenance, and refresh |

### 16.3 Derived layout rules

1. Derived files and index files are Derived Data (Section 1.4):
   `derived_from` links are maintained per Section 4.2, and `forget` removes
   or rebuilds affected files with a Section 4.8 report (Section 0.10).
2. Anti-resurrection per Section 10.1: native trash restoration, file
   rollback, or stale offline copies MUST NOT re-enter AMS; every resync
   verifies current deletion, revocation, and authorization state fail-closed.
3. Direct native edits outside AMS MUST NOT be admitted as
   Principal-authorized mutations without verification (Section 10.1).
4. A crash between writing a record file and updating indexes or sidecars
   MUST NOT leave stale derived content servable (Sections 3.5 and 10.1).
   Bindings that cannot provide atomic multi-file commits MUST declare the
   gap and the observable behavior under Section 10.2 (`partial` or
   `best-effort`).
5. For organization Principals, Section 13.9 applies to layout commits and
   resync.

### 16.4 Profile interactions

1. **Sealed:** file contents are `sealed_payload` ciphertext; file and
   directory names MUST be opaque per the Section 2.1 metadata restrictions;
   index files are client-generated, client-encrypted local artifacts, and
   provider-readable indexes are prohibited (Section 6.3.2).
2. **Share:** the relay stores ciphertext files only (Section 0.1); a
   recipient-side layout is the recipient's own binding and store.
3. **Assist:** plaintext files are permitted only under Section 5.1;
   provider-side indexes follow Section 14.4.
