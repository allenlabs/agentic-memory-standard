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

### 1.2 Design Constraints and Non-Goals

- **Embedding-Free Core:** Core AMS storage, export, and query semantics MUST NOT depend on vector embeddings, proprietary ranking models, or vendor-specific latent representations.
- **No Wire Protocol Mandate:** AMS v0.1 defines logical operations and JSON data representations. Bindings to HTTP/REST, gRPC, MCP, or local storage engines are outside the core specification unless specified in a binding profile.
- **No Cryptographic Primitive Invention:** AMS defines a ciphertext envelope and the trust boundaries for Sealed and Share. Implementations MUST use standard, peer-reviewed authenticated encryption (AEAD) schemes.
- **No Autonomous Inference Mandate:** AMS does not define how an agent extracts memories from conversations, resolves subjective truth, or prompts a language model.

### 1.3 Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

### 1.4 Terminology

- **Principal (User / Memory Owner):** The human or organizational entity that owns a memory store, controls encryption keys in Sealed and Share, and authorizes service-level transitions or disclosures.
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
- **Key Slot:** An authenticated wrapped-KEK entry bound either to a specific user-controlled device (`device` slot) or to a user-controlled recovery mechanism (`recovery` slot) (defined in Section 11.5).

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
| `owner_id` | Envelope | string | `REQUIRED` | Immutable | Identifier of the Principal owning this record. |
| `namespace` | Envelope | string | `REQUIRED` | Immutable | Logical partition. MUST be opaque in Sealed and Share. |
| `service_level` | Envelope | string | `REQUIRED` | Immutable per revision | One of `"sealed"`, `"connected_share"`, or `"connected_assist"`. Changing service level creates a new revision (Section 3.5). |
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
fields MUST fail validation. Preserve timestamp strings exactly. Store-assigned
`created_at`, mutable state, `content_hash` and `sealed_payload.wrapped_dek`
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
surviving revision. The Store MUST return the Section 4.8 report.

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

Each `deferred` result MUST include `deadline` or a bounded `retention_policy_ref`. Each `failed` or `unverified` result MUST include a machine-readable `reason_code`. `invalidated` is temporary. Replace it only after verifying the next disposition.

Implementations MAY include affected object counts, retry information, and references to supporting evidence.

#### 4.8.1. Aggregate status

| Status | Meaning |
|---|---|
| `accepted` | The request has been accepted and logical deletion is effective. |
| `in_progress` | Propagation is underway. |
| `completed` | All applicable provider-controlled actions have reached a successful final disposition. |
| `partial` | Logical deletion is effective, but one or more required actions have failed, are deferred, or cannot be verified. |
| `failed` | The implementation could not establish logical deletion of the target record. |

An implementation MUST NOT report `completed` while a required provider-controlled action remains `pending`, `invalidated`, `deferred`, `failed`, or `unverified`.

Determine the status in this order. Failure to establish logical deletion
yields `failed`. Once effective, any controlled `failed`, `deferred` or
`unverified` result yields `partial`. Otherwise, if work is `pending` or
`invalidated`, use `accepted` until propagation starts and `in_progress`
thereafter. Use `completed` only when all controlled actions are final
(`deleted`, `crypto_erased`, `recomputed` or verified `not_applicable`)
and the target itself is `deleted` or `crypto_erased`.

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
memory, but only a Principal-authorized write can commit it.

### 5.2. DisclosureGrant

A `DisclosureGrant` MUST contain the following fields:

| Field | Required | Description |
|---|---|---|
| `grant_id` | Yes | Unique, stable identifier. |
| `grantor_id` | Yes | Authenticated owning Principal in v0.1. |
| `subject_id` | Yes | Memory owner, equal to `grantor_id` in v0.1. |
| `recipient_id` | Yes | Designated recipient. For provider-only processing, the processing service. |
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
   consumption, operations, permissions and all constraints. Unknown,
   unsupported or unenforceable security conditions MUST deny access,
   including during import, negotiation and plugin execution.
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
5. Recheck all conditions, including current opt-in, key status, expiration
   and deletion state, at admission, job start, and immediately before
   each release or durable commit. Serialize consumption against competing
   uses. If any check fails or current state is unavailable, stop, suppress
   output and discard uncommitted results. Return `GRANT_DENIED` unless
   the existence-hiding rule in Section 3.1 applies.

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

An implementation MUST disclose when loss of user-controlled recovery material may result in permanent loss of access. Section 11.5.2 specifies the normative Recovery Key Slot format and lifecycle, and Section 11.6 specifies mandatory remediation if a recovery secret or KEK is compromised.

Only Assist may support provider recovery of content keys. The implementation MUST disclose the resulting capability, enforce Sections 5.1 and 5.7 and isolate recovery from Sealed and Share keys.

### 6.10. Minimum conformance tests

Section 8 is the single normative test registry. Claims MUST pass its
applicable tests, including the boundary, recovery and failure cases,
and report the evidence required by Section 8.9. The same tests apply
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
    `namespace`, `service_level`, `created_at`, `effective_at`,
    `expires_at`, `supersedes`, `content_hash`, `provenance`, optional
    `blind_tokens`), lifecycle state (`status`, `superseded_by`),
    `payload: null`, and the complete `sealed_payload` object (`alg`,
    `key_id`, `nonce`, `aad_version`, `aad_fields`, `ciphertext`, and
    `wrapped_dek` when present under Section 11) verbatim so any
    conformant client holding the key can reconstruct the exact
    Section 2.2.1 (and Section 11.3) AAD and perform authenticated
    decryption.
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
    withdrawal, and key-lifecycle revocation entries (`source_store_id`,
    `owner_id`, `target_type` (`"grant"` | `"assist_opt_in"` |
    `"key_slot"` | `"kek"`), `target_id`, `revoked_at`,
    `revocation_version`).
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

Each test states precondition, procedure, and pass criteria. The suite
is public and versioned with the specification; a conformance claim
names the suite version. Reference implementations MUST pass the same
public suite as independent implementations. Tests operationalize the
invariants of Section 6 and the semantics of Sections 2–7 and 9–11;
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
system cannot do (8.9). They do not cover operator behavior outside the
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

### 8.9 Claim rules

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
  timing, subprocessor behavior, targeted web-client tampering) MUST NOT
  be claimed as conformance. They MAY be addressed in a separately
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
- `derived_data_propagation` — boolean plus declared scope.
- `exposure_recording` — boolean.
- `grant_enforcement` — `technical` | `contractual` | `organizational` |
  `unknown` (enforcement mechanism classification; technical enforcement
  is required wherever Sections 5–8 mandate fail-closed controls).
- `loss_reporting` — boolean.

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
  `deferred`, `failed`, `not_applicable`, `unverified`). It MUST NOT
  report `status: "completed"` while any provider-controlled category or
  artifact remains `pending`, `invalidated`, `deferred`, `failed`, or
  `unverified`; report `partial`, `accepted`, `in_progress`, or `failed`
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
     devices and `recovery` slots for user-controlled recovery mechanisms.
   - Each slot uses an independent wrapping key so individual devices or
     recovery credentials can be enrolled, rotated, or revoked without
     exposing other slots' keys.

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
| `slot_type` | string | `REQUIRED` | `"device"` or `"recovery"`. |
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
