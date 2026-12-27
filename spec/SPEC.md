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
- **No Cryptographic Primitive Invention:** In `Sealed` mode, AMS defines the ciphertext envelope contract and trust boundary, not novel cryptographic constructions. Implementations MUST use standard, peer-reviewed authenticated encryption (AEAD) schemes.
- **No Autonomous Inference Mandate:** AMS does not define how an agent extracts memories from conversations, resolves subjective truth, or prompts a language model.

### 1.3 Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

### 1.4 Terminology

- **Principal (User / Memory Owner):** The human or organizational entity that owns a memory store, controls encryption keys in `Sealed` mode, and authorizes service-level transitions or disclosures.
- **Store (Memory Provider):** The service or runtime implementing AMS operations over a Principal's memory records.
- **Client:** An agent runtime, application, or user tool invoking AMS operations on behalf of a Principal or an authorized grantee.
- **Service Level:** The operational trust boundary governing whether the Store may access record plaintext and perform server-side derivation:
  - **`Sealed` (Operator-Blind Profile):** A service level in which semantic memory payloads are encrypted client-side before submission. The Store holds ciphertext and minimal lifecycle metadata only; the Store MUST NOT possess decryption keys and MUST NOT generate server-side embeddings or semantic derivatives.
  - **`Connected`:** A service level in which the Principal voluntarily lowers protection from `Sealed` (or creates records directly under `Connected`) so the Store can inspect plaintext under separated permission scopes:
    - **`Connected-Share`:** The client re-encrypts selected records to a Principal-chosen recipient under an explicit `DisclosureGrant`. The Store remains blind: it MUST NOT receive plaintext or recipient keys, MUST NOT generate server-side embeddings, and MUST NOT perform background ML derivation.
    - **`Connected-Assist`:** Opt-in permission tier within `Connected` that permits Store-side assistive processing (such as server-generated embeddings, semantic indexing, or summarization). Because embeddings can be inverted or probed to recover source meaning, implementations MUST present an explicit quasi-plaintext disclosure notice and obtain affirmative Principal opt-in before enabling `Connected-Assist`.
- **MemoryRecord:** The immutable, versioned unit of stored memory carrying envelope metadata, semantic payload (or ciphertext envelope in `Sealed` mode), provenance, and supersession links.
- **Lineage:** The ordered chain of `MemoryRecord` revisions representing the evolution of a single logical memory fact or item, identified by a shared `lineage_id`.
- **Supersession:** The explicit replacement of an active `MemoryRecord` with a newer revision in the same lineage without destructively rewriting prior provenance.
- **Provenance:** Structured metadata documenting the origin, actor, method, and supporting references for a `MemoryRecord`.
- **Derived Data:** Any secondary artifact generated from a `MemoryRecord`, including full-text indexes, vector embeddings, summaries, entity graphs, caches, and materialized views. All Derived Data MUST remain traceable to source `record_id` values so `forget` propagation can eliminate it (see Section 4).
- **DisclosureGrant:** A policy object authorizing a specific grantee to read or query a bounded subset of records (defined in Section 5).
- **ExposureEvent:** An append-only audit record capturing when and under what authority a `MemoryRecord` was accessed or disclosed (defined in Section 5).
- **Blind Token:** A client-computed, keyed cryptographic token (e.g., HMAC over a normalized attribute) attached to a `Sealed` record to permit exact-match server filtering without revealing plaintext values.

---

## 2. `MemoryRecord` Data Model

### 2.1 Envelope and Payload Partitioning

To preserve a single schema across `Sealed` and `Connected` service levels while enforcing the operator-blind boundary, every `MemoryRecord` is partitioned into two structural regions:

1. **Envelope (Store-Visible Metadata):** Operational fields required for addressing, tenancy, service-level enforcement, lifecycle state, supersession, retention, and `forget` propagation. Envelope fields MUST NOT contain unencrypted user memory content in `Sealed` mode.
2. **Payload (Semantic Content):** The memory's meaning, type-specific structure, tags, and sensitive provenance details:
   - Under `Connected` (`Connected-Share` and `Connected-Assist`), the `payload` object is stored in plaintext.
   - Under `Sealed`, the `payload` field MUST be omitted (or `null`), and the encrypted serialization of the payload object (optionally including sensitive provenance fields) MUST be placed in `sealed_payload`.

### 2.2 Field Specification

All timestamps MUST be RFC 3339 UTC strings (e.g., `2026-12-27T07:45:00Z`). Identifiers (`record_id`, `lineage_id`, `owner_id`) MUST be opaque, URL-safe ASCII strings (`[A-Za-z0-9._:-]`, 1–128 characters).

| Field | Region | Type | Requirement | Mutability | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `schema_version` | Envelope | string | `REQUIRED` | Immutable | AMS record schema identifier. MUST be `"ams.record/0.1"`. |
| `record_id` | Envelope | string | `REQUIRED` | Immutable | Globally unique identifier for this exact record revision. |
| `lineage_id` | Envelope | string | `REQUIRED` | Immutable | Stable identifier shared across all superseding revisions of the same logical memory. |
| `version` | Envelope | integer | `REQUIRED` | Immutable | Monotonically increasing positive integer (`>= 1`) within `lineage_id`. |
| `owner_id` | Envelope | string | `REQUIRED` | Immutable | Identifier of the Principal owning this record. |
| `namespace` | Envelope | string | `REQUIRED` | Immutable | Logical partition (e.g., `"personal.preferences"`, `"work.project-alpha"`). In `Sealed` mode, clients SHOULD use opaque or hashed namespace identifiers if namespace names are sensitive. |
| `service_level` | Envelope | string | `REQUIRED` | Immutable per revision | One of `"sealed"`, `"connected_share"`, or `"connected_assist"`. Changing service level creates a new revision (Section 3.5). |
| `status` | Envelope | string | `REQUIRED` | Store-managed | Lifecycle state: `"active"`, `"superseded"`, `"expired"`, or `"forgotten"`. |
| `created_at` | Envelope | string (RFC 3339) | `REQUIRED` | Immutable | Timestamp when this revision was committed by the Store. |
| `effective_at` | Envelope | string (RFC 3339) | `OPTIONAL` | Immutable | Domain timestamp indicating when the remembered fact became true. Defaults to `created_at` if omitted. |
| `expires_at` | Envelope | string (RFC 3339) | `OPTIONAL` | Immutable per revision | Optional retention deadline after which the Store MUST transition `status` to `"expired"` and exclude the record from default `search`. |
| `supersedes` | Envelope | string \| null | `REQUIRED` | Immutable | `record_id` of the immediately preceding revision in `lineage_id`, or `null` when `version == 1`. |
| `superseded_by` | Envelope | string \| null | `REQUIRED` | Store-managed | `record_id` of the revision that superseded this record, or `null` if not superseded. Transitions from `null` to a single `record_id` at most once. |
| `content_hash` | Envelope | string | `REQUIRED` | Immutable | Cryptographic digest (`"sha256:<hex>"`) over canonical JSON of `payload` (in `Connected`) or over `sealed_payload.ciphertext` (in `Sealed`). Enables portability integrity checks. |
| `provenance` | Envelope / Payload | object | `REQUIRED` | Immutable | Provenance metadata (Section 2.3). In `Sealed` mode, Store-visible `provenance` MAY be minimized to non-sensitive operational fields while detailed provenance is encrypted inside `sealed_payload`. |
| `blind_tokens` | Envelope | array\<string\> | `OPTIONAL` | Immutable | Client-generated keyed tokens (e.g., `"bt:v1:<base64url>"`) used for exact-match filtering in `Sealed` mode. MUST NOT exceed 64 tokens per record. |
| `payload` | Payload | object \| null | Conditional | Immutable | MUST be present when `service_level` is `"connected_share"` or `"connected_assist"`. MUST be `null` or omitted when `service_level` is `"sealed"`. |
| `payload.kind` | Payload | string | `REQUIRED` (in payload) | Immutable | Semantic category for portability: `"fact"`, `"preference"`, `"episodic"`, `"procedural"`, or a reverse-DNS extension (e.g., `"org.example.custom"`). |
| `payload.statement` | Payload | string | `REQUIRED` (in payload) | Immutable | Canonical, self-contained natural-language statement expressing the memory without requiring external session context. |
| `payload.structured` | Payload | object | `OPTIONAL` | Immutable | Machine-readable key-value representation preserving exact semantics across migrations (e.g., normalized units, entities, ISO dates). |
| `payload.tags` | Payload | array\<string\> | `OPTIONAL` | Immutable | Case-normalized labels for deterministic filtering. |
| `payload.locale` | Payload | string | `OPTIONAL` | Immutable | BCP 47 language tag for `payload.statement` (e.g., `"en-US"`, `"ko-KR"`). |
| `sealed_payload` | Payload | object \| null | Conditional | Immutable | MUST be present when `service_level` is `"sealed"`. MUST be `null` or omitted under `Connected` levels. |
| `sealed_payload.alg` | Payload | string | `REQUIRED` (in sealed) | Immutable | AEAD algorithm identifier (e.g., `"AES-256-GCM"`, `"XChaCha20-Poly1305"`). |
| `sealed_payload.key_id` | Payload | string | `REQUIRED` (in sealed) | Immutable | Opaque client key identifier or wrapped DEK reference. |
| `sealed_payload.nonce` | Payload | string | `REQUIRED` (in sealed) | Immutable | Base64url-encoded nonce/IV unique per `(key_id, record_id)`. |
| `sealed_payload.aad_fields` | Payload | array\<string\> | `REQUIRED` (in sealed) | Immutable | Ordered list of Envelope field names authenticated as AAD (MUST include at least `["record_id", "lineage_id", "version", "owner_id", "service_level"]` to prevent ciphertext transplant attacks). |
| `sealed_payload.ciphertext` | Payload | string | `REQUIRED` (in sealed) | Immutable | Base64url-encoded AEAD ciphertext (including authentication tag) of the UTF-8 JSON-serialized `payload` (and optional encrypted provenance extension). |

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
2. In `Sealed` mode, a client MAY set `provenance.actor_id` to an opaque pseudonymous identifier and place full `evidence_refs` inside the encrypted `sealed_payload` to prevent metadata leakage to the Store.
3. Provenance fields MUST NOT be mutated after record creation.

### 2.4 Supersession Model

AMS v0.1 uses an append-only revision model for memory updates to preserve auditability, provenance continuity, and deterministic conflict detection.

1. **Immutability of Committed Revisions:** Once a `MemoryRecord` is committed, its `payload`, `sealed_payload`, `provenance`, `supersedes`, and `content_hash` MUST NOT be altered. Only Store-managed lifecycle fields (`status` and `superseded_by`) may transition.
2. **Linear Chain Invariant:** Within a given `lineage_id`:
   - Exactly one record MUST have `version == 1` and `supersedes == null`.
   - Each subsequent revision `k` (`k > 1`) MUST set `version == k` and `supersedes == <record_id of version k-1>`.
   - At most one revision in a lineage MAY have `status == "active"` at any point in time.
3. **Atomic Transition:** When a superseding revision `R_new` is committed via `update`, the Store MUST atomically:
   - Persist `R_new` with `status == "active"`, `supersedes == R_prev.record_id`, and `superseded_by == null`; AND
   - Update `R_prev` to set `status = "superseded"` and `superseded_by = R_new.record_id`.
4. **No Branching / Optimistic Concurrency:** If a client attempts to supersede a record whose `status` is not `"active"` (e.g., already `"superseded"` or `"forgotten"`), the Store MUST reject the operation with error code `CONFLICT_STALE_VERSION`.
5. **Interaction with `forget`:** Superseding a record does NOT delete prior revisions; prior revisions remain addressable by `record_id` for audit and `explain` until explicitly removed by `forget` (Section 4). A `forgotten` record MUST NOT be superseded or reactivated.

### 2.5 JSON Examples

#### Example 1: `Connected-Share` Record (Version 2, Superseding Version 1)

```json
{
  "schema_version": "ams.record/0.1",
  "record_id": "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
  "lineage_id": "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "version": 2,
  "owner_id": "usr_7f9a2c41",
  "namespace": "personal.travel",
  "service_level": "connected_share",
  "status": "active",
  "created_at": "2026-12-27T07:45:00Z",
  "effective_at": "2026-12-27T07:44:12Z",
  "expires_at": null,
  "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "superseded_by": null,
  "content_hash": "sha256:9d4c2e8a1b7f30e5c6a8d9f0123456789abcdef0123456789abcdef012345678",
  "provenance": {
    "source_type": "user_explicit",
    "actor_id": "usr_7f9a2c41",
    "client_id": "cli_travel_assistant_v2",
    "observed_at": "2026-12-27T07:44:12Z",
    "confidence": 1.0,
    "evidence_refs": [
      {
        "ref_type": "conversation_turn",
        "ref_id": "conv_9941#turn_14",
        "excerpt_hash": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
      }
    ],
    "supersession_reason": "correction"
  },
  "payload": {
    "kind": "preference",
    "statement": "The user prefers aisle seats on flights longer than 3 hours.",
    "structured": {
      "domain": "aviation",
      "seat_preference": "aisle",
      "min_flight_duration_hours": 3
    },
    "tags": ["travel", "flights", "seating"],
    "locale": "en-US"
  },
  "sealed_payload": null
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
  "content_hash": "sha256:2a6e8c0f13579bdf2468ace013579bdf2468ace013579bdf2468ace013579bdf",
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
    "key_id": "dek_user_2026_q4",
    "nonce": "r8X2mP9qL4nV7kW1",
    "aad_fields": [
      "record_id",
      "lineage_id",
      "version",
      "owner_id",
      "service_level"
    ],
    "ciphertext": "o3fL9aB2cD4eF6gH8iJ0kL2mN4oP6qR8sT0uV2wX4yZ6aB8cD0eF2gH4iJ6kL8mN..."
  }
}
```

---

## 3. Core Record Operations (`add`, `search`, `get`, `update`)

### 3.1 Common Operational Rules

1. **Authorization and Scope:** Every operation MUST be authenticated and authorized against either the Principal's credentials or an active `DisclosureGrant` (Section 5). A grantee MUST NOT access records outside its grant's namespace, record scope, or service-level allowance.
2. **Auditability:** Read operations (`search`, `get`) performed under a `DisclosureGrant` (or by any non-Principal actor) MUST emit an `ExposureEvent` (Section 5).
3. **Service-Level Enforcement:**
   - Under `sealed`, the Store MUST reject any request containing a non-null `payload` with `INVALID_SERVICE_LEVEL_PAYLOAD`, MUST NOT generate embeddings, and MUST NOT inspect decrypted semantics.
   - Under `connected_share`, the Store MUST NOT generate server-side embeddings or background ML derivatives.
   - Under `connected_assist`, the Store MAY generate embeddings or assistive indexes ONLY IF the Principal has an active, recorded opt-in acknowledging the quasi-plaintext risk of derived embeddings. If opt-in is absent or revoked, requests specifying `connected_assist` MUST fail with `ASSIST_OPT_IN_REQUIRED`.
4. **Idempotency:** Write operations (`add`, `update`) MUST accept an optional `idempotency_key` (string, up to 128 characters). If the Store receives a repeated request with the same `(owner_id, operation, idempotency_key)` and identical request parameters within at least 24 hours, it MUST return the original result without creating duplicate records. Reusing an `idempotency_key` with different parameters MUST return `IDEMPOTENCY_CONFLICT`.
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

1. **Input Validation:**
   - The request MUST specify `namespace`, `service_level`, `provenance`, and either `payload` (for `connected_share` / `connected_assist`) or `sealed_payload` (for `sealed`).
   - `provenance.supersession_reason` MUST be omitted or `null` on `add`.
   - If `service_level` is `"sealed"`, the client MUST supply `record_id` and `lineage_id` (or obtain server-allocated IDs prior to encryption) when those fields are bound in `sealed_payload.aad_fields`. If the client omits `record_id` on a `Connected` record, the Store MUST generate globally unique `record_id` and `lineage_id` values.
2. **Integrity Verification:**
   - For `Connected` records, the Store MUST compute (or verify if supplied) `content_hash` as SHA-256 over the RFC 8785 (JCS) canonical JSON of `payload`.
   - For `Sealed` records, the Store MUST compute (or verify if supplied) `content_hash` as SHA-256 over the raw bytes decoded from `sealed_payload.ciphertext`, and MUST verify that `sealed_payload.aad_fields` contains at least the mandatory binding fields listed in Section 2.2.
3. **Derivation Constraints:**
   - On `sealed` or `connected_share`, `add` MUST NOT trigger server-side embedding generation or LLM-based enrichment.
   - On `connected_assist`, if the Store builds derived indexes or embeddings asynchronously or synchronously, every derived artifact MUST be tagged with `record_id` and `lineage_id` for `forget` propagation.
4. **Output:** Returns the committed `MemoryRecord`.

#### JSON Request Example (`add`)

```json
{
  "operation": "add",
  "idempotency_key": "idem_20261227_001",
  "record": {
    "namespace": "personal.travel",
    "service_level": "connected_share",
    "effective_at": "2026-12-27T07:40:00Z",
    "expires_at": null,
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "usr_7f9a2c41",
      "client_id": "cli_travel_assistant_v2",
      "observed_at": "2026-12-27T07:40:00Z",
      "confidence": 1.0
    },
    "payload": {
      "kind": "preference",
      "statement": "The user prefers window seats on domestic flights.",
      "structured": {
        "domain": "aviation",
        "seat_preference": "window",
        "flight_scope": "domestic"
      },
      "tags": ["travel", "flights", "seating"],
      "locale": "en-US"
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
    "namespace": "personal.travel",
    "service_level": "connected_share",
    "status": "active",
    "created_at": "2026-12-27T07:40:01Z",
    "effective_at": "2026-12-27T07:40:00Z",
    "expires_at": null,
    "supersedes": null,
    "superseded_by": null,
    "content_hash": "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "usr_7f9a2c41",
      "client_id": "cli_travel_assistant_v2",
      "observed_at": "2026-12-27T07:40:00Z",
      "confidence": 1.0
    },
    "payload": {
      "kind": "preference",
      "statement": "The user prefers window seats on domestic flights.",
      "structured": {
        "domain": "aviation",
        "seat_preference": "window",
        "flight_scope": "domestic"
      },
      "tags": ["travel", "flights", "seating"],
      "locale": "en-US"
    },
    "sealed_payload": null
  }
}
```

---

### 3.3 `search`

Queries `MemoryRecord` entries using deterministic core filters and, where permitted by service level, lexical or optional assistive retrieval.

#### Normative Semantics

1. **Embedding-Free Core Query Model:**
   Every conformant Store MUST support deterministic filtering over:
   - `namespaces` (exact match or prefix match if explicitly requested via `namespace_prefix`)
   - `statuses` (defaults to `["active"]`; MUST NEVER return records with `status == "forgotten"`)
   - `service_levels` (filter by one or more service levels)
   - `effective_range` / `created_range` (inclusive `from`, exclusive `to` RFC 3339 timestamps)
   - `blind_tokens_any` / `blind_tokens_all` (exact match over `blind_tokens`, available in `Sealed` and `Connected`)
   - For `Connected` records only: `kinds` (`payload.kind`), `tags_any` / `tags_all` (`payload.tags`), and `lexical_query` (case-insensitive substring or tokenized lexical match over `payload.statement` and `payload.tags`).
2. **Service-Level Query Restrictions:**
   - **Under `Sealed`:** The Store MUST execute only envelope and `blind_tokens` filters. If a request sets `retrieval_mode: "assist_semantic"` targeting `sealed` records, the Store MUST exclude `sealed` records from semantic matching (or return `UNSUPPORTED_FOR_SERVICE_LEVEL` if `service_levels` exclusively specifies `["sealed"]`).
   - **Under `Connected-Share`:** The Store MUST support deterministic envelope filters, `kinds`, `tags`, and deterministic `lexical_query`. The Store MUST reject or refuse server-side embedding/vector search (`retrieval_mode: "assist_semantic"`) over `connected_share` records with `UNSUPPORTED_FOR_SERVICE_LEVEL` (or exclude them when querying mixed scopes, reporting `excluded_service_levels` in metadata).
   - **Under `Connected-Assist`:** The Store MAY support `retrieval_mode: "assist_semantic"` (e.g., server-side embeddings or semantic reranking) ONLY over records whose `service_level == "connected_assist"` and ONLY while the Principal's `Connected-Assist` opt-in remains active.
3. **Default Filtering and Ordering:**
   - Records with `status` of `"superseded"` or `"expired"` MUST be excluded unless explicitly included in `filter.statuses`.
   - Records whose `expires_at <= now` MUST be treated as `"expired"` even if background expiration sweep has not yet run.
   - In deterministic mode (`retrieval_mode: "core"`), results MUST be ordered deterministically by `sort` (default: `created_at` descending, tie-broken by `record_id` descending).
4. **Pagination:**
   - `limit` MUST default to `20` and MUST NOT exceed `100`.
   - Responses MUST return an opaque `next_cursor` (or `null` when exhausted) for stable forward pagination.

#### JSON Request Example (`search` — Core Mode)

```json
{
  "operation": "search",
  "retrieval_mode": "core",
  "filter": {
    "namespaces": ["personal.travel"],
    "statuses": ["active"],
    "kinds": ["preference"],
    "tags_all": ["travel", "flights"],
    "effective_range": {
      "from": "2026-01-01T00:00:00Z",
      "to": "2027-01-01T00:00:00Z"
    }
  },
  "lexical_query": "aisle seats",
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
        "namespace": "personal.travel",
        "service_level": "connected_share",
        "status": "active",
        "created_at": "2026-12-27T07:45:00Z",
        "effective_at": "2026-12-27T07:44:12Z",
        "expires_at": null,
        "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
        "superseded_by": null,
        "content_hash": "sha256:9d4c2e8a1b7f30e5c6a8d9f0123456789abcdef0123456789abcdef012345678",
        "provenance": {
          "source_type": "user_explicit",
          "actor_id": "usr_7f9a2c41",
          "client_id": "cli_travel_assistant_v2",
          "observed_at": "2026-12-27T07:44:12Z",
          "confidence": 1.0,
          "supersession_reason": "correction"
        },
        "payload": {
          "kind": "preference",
          "statement": "The user prefers aisle seats on flights longer than 3 hours.",
          "structured": {
            "domain": "aviation",
            "seat_preference": "aisle",
            "min_flight_duration_hours": 3
          },
          "tags": ["travel", "flights", "seating"],
          "locale": "en-US"
        },
        "sealed_payload": null
      },
      "match_metadata": {
        "matched_by": ["namespace", "kind", "tags_all", "lexical_query"],
        "score": null
      }
    }
  ],
  "next_cursor": null,
  "query_metadata": {
    "retrieval_mode": "core",
    "embeddings_used": false,
    "excluded_service_levels": []
  }
}
```

---

### 3.4 `get`

Retrieves a single `MemoryRecord` by exact `record_id`, or resolves the current head revision of a `lineage_id`.

#### Normative Semantics

1. **Addressing:** A `get` request MUST provide exactly one of `record_id` or `lineage_id`. Providing both or neither MUST return `INVALID_REQUEST`.
2. **Resolution Rules:**
   - When addressed by `record_id`, the Store MUST return that exact revision, including when its `status` is `"superseded"` or `"expired"`, provided the caller is authorized.
   - When addressed by `lineage_id`, the Store MUST return the revision with the highest `version` in that lineage whose `status` is `"active"` (unless `include_expired: true` is set and the latest revision is `"expired"`). If all revisions in the lineage have been forgotten, the Store MUST return `NOT_FOUND`.
3. **Forgotten Records:**
   - If a requested `record_id` has been processed by `forget`, the Store MUST NOT return its `payload`, `sealed_payload`, `blind_tokens`, or sensitive provenance. It MUST return `NOT_FOUND` (unless the Principal explicitly requests tombstone verification via `explain` as specified in Section 3.6).
4. **Lineage History Option:**
   - A `get` request MAY set `include_lineage_summary: true`, in which case the response includes an ordered list of `{record_id, version, status, created_at}` entries for non-forgotten revisions in the lineage to support client-side inspection without returning all full payloads.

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
    "namespace": "personal.travel",
    "service_level": "connected_share",
    "status": "active",
    "created_at": "2026-12-27T07:45:00Z",
    "effective_at": "2026-12-27T07:44:12Z",
    "expires_at": null,
    "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "superseded_by": null,
    "content_hash": "sha256:9d4c2e8a1b7f30e5c6a8d9f0123456789abcdef0123456789abcdef012345678",
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "usr_7f9a2c41",
      "client_id": "cli_travel_assistant_v2",
      "observed_at": "2026-12-27T07:44:12Z",
      "confidence": 1.0,
      "supersession_reason": "correction"
    },
    "payload": {
      "kind": "preference",
      "statement": "The user prefers aisle seats on flights longer than 3 hours.",
      "structured": {
        "domain": "aviation",
        "seat_preference": "aisle",
        "min_flight_duration_hours": 3
      },
      "tags": ["travel", "flights", "seating"],
      "locale": "en-US"
    },
    "sealed_payload": null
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

1. **Optimistic Concurrency Requirement:**
   - Every `update` request MUST specify `target_record_id` and `expected_version`.
   - The Store MUST verify that `target_record_id` exists, has `version == expected_version`, and currently has `status == "active"`. If not, the Store MUST reject the request with `CONFLICT_STALE_VERSION` (if already superseded) or `INVALID_STATE` (if expired or forgotten).
2. **Full Replacement Semantics:**
   - `update` MUST submit a complete replacement `payload` (for `Connected`) or `sealed_payload` (for `Sealed`), plus updated `provenance` containing a valid `supersession_reason`. Partial JSON patch updates are NOT permitted in v0.1 because they cannot be applied uniformly to `Sealed` ciphertext and degrade content-hash determinism.
   - `namespace` and `owner_id` MUST remain identical to the target record.
3. **Service-Level Transition Rules:**
   - A Principal MAY change `service_level` via `update` with `supersession_reason: "service_level_change"`:
     - **Downgrade (`sealed` -> `connected_share` or `connected_assist`, or `connected_share` -> `connected_assist`):** MUST be explicitly authorized by the Principal (never autonomously by a grantee or the Store). When downgrading from `sealed`, the client decrypts locally and submits the new `Connected` `payload`. When transitioning to `connected_assist`, the Store MUST verify active Principal opt-in to the quasi-plaintext disclosure notice.
     - **Upgrade (`connected_assist` -> `connected_share` or `sealed`, or `connected_share` -> `sealed`):** MUST immediately trigger purging of any server-side embeddings or assistive Derived Data associated with the superseded `connected_assist` revision (per Section 4 derivation purge rules). Note that prior `Connected` revisions in the lineage remain plaintext unless also targeted by `forget`; clients seeking full operator-blind erasure of prior plaintext history MUST follow an upgrade with `forget` on prior revisions.
4. **Derived Data Synchronization:**
   - Upon committing `update`, the Store MUST update or invalidate all Derived Data (indexes, caches, and—if under `connected_assist`—embeddings) so that default `search` reflects only the new active revision and does not surface stale superseded content.
5. **Atomicity and Output:**
   - The creation of the new revision (`version = expected_version + 1`, `supersedes = target_record_id`) and the transition of the target revision (`status = "superseded"`, `superseded_by = new_record_id`) MUST commit atomically.
   - Returns both the newly created `record` and the `superseded_record_id`.

#### JSON Request Example (`update`)

```json
{
  "operation": "update",
  "idempotency_key": "idem_20261227_002",
  "target_record_id": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
  "expected_version": 1,
  "record": {
    "service_level": "connected_share",
    "effective_at": "2026-12-27T07:44:12Z",
    "expires_at": null,
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "usr_7f9a2c41",
      "client_id": "cli_travel_assistant_v2",
      "observed_at": "2026-12-27T07:44:12Z",
      "confidence": 1.0,
      "evidence_refs": [
        {
          "ref_type": "conversation_turn",
          "ref_id": "conv_9941#turn_14",
          "excerpt_hash": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
        }
      ],
      "supersession_reason": "correction"
    },
    "payload": {
      "kind": "preference",
      "statement": "The user prefers aisle seats on flights longer than 3 hours.",
      "structured": {
        "domain": "aviation",
        "seat_preference": "aisle",
        "min_flight_duration_hours": 3
      },
      "tags": ["travel", "flights", "seating"],
      "locale": "en-US"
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
    "namespace": "personal.travel",
    "service_level": "connected_share",
    "status": "active",
    "created_at": "2026-12-27T07:45:00Z",
    "effective_at": "2026-12-27T07:44:12Z",
    "expires_at": null,
    "supersedes": "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    "superseded_by": null,
    "content_hash": "sha256:9d4c2e8a1b7f30e5c6a8d9f0123456789abcdef0123456789abcdef012345678",
    "provenance": {
      "source_type": "user_explicit",
      "actor_id": "usr_7f9a2c41",
      "client_id": "cli_travel_assistant_v2",
      "observed_at": "2026-12-27T07:44:12Z",
      "confidence": 1.0,
      "evidence_refs": [
        {
          "ref_type": "conversation_turn",
          "ref_id": "conv_9941#turn_14",
          "excerpt_hash": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
        }
      ],
      "supersession_reason": "correction"
    },
    "payload": {
      "kind": "preference",
      "statement": "The user prefers aisle seats on flights longer than 3 hours.",
      "structured": {
        "domain": "aviation",
        "seat_preference": "aisle",
        "min_flight_duration_hours": 3
      },
      "tags": ["travel", "flights", "seating"],
      "locale": "en-US"
    },
    "sealed_payload": null
  }
}
```

### 3.6 `explain`

`explain(record_id)` returns the provenance chain of a record: its
origin, supersession lineage, derivation sources, and the grants and
exposure events that touched it. It MUST NOT return content the caller
is not authorized to read; metadata visibility follows the record's
scope and sensitivity. In AMS-Sealed, explanation is computed
client-side from decrypted records.

## 4. Forget and Derived Data Propagation

### 4.1. Scope and semantics

The `forget` operation requests the removal of a `MemoryRecord` and the elimination of its contribution to derived data within the provider's control.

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

An implementation MAY satisfy this requirement using explicit provenance references, dependency graphs, partition-level invalidation, or another mechanism that supports equivalent propagation.

An implementation MUST NOT require a server to obtain plaintext or plaintext-derived relationships prohibited by its active profile. An AMS-Sealed implementation MAY perform derivation tracking and propagation on an authorized user-controlled client.

When precise dependency tracking is unavailable, the implementation MUST invalidate the affected data at a broader scope or report the affected scope as unresolved.

### 4.3. Propagation rules

Upon accepting a `forget` request, an implementation MUST prevent the target record from being returned through `search` and `get` or supplied to subsequent processing operations.

The implementation MUST also prevent affected derived data from being served or used until the contribution of the forgotten record has been removed or determined to be absent.

Propagation MUST apply transitively.

| Data category | Required action |
|---|---|
| Target record | Delete or cryptographically erase the stored content. |
| Derived record with a single source | Delete or cryptographically erase the derived record. |
| Derived record with multiple sources | Recompute from remaining sources or delete the derived record. |
| Summary or extracted fact | Regenerate without the forgotten source or delete the artifact. |
| Embedding | Delete the affected vector or regenerate it exclusively from remaining sources. |
| Search index or materialized view | Remove affected entries or rebuild the affected portion. |
| Cache | Invalidate affected entries and prevent their reuse. |
| Persistent agent context | Remove affected content or reconstruct the context from remaining sources. |
| Training dataset | Remove affected examples from provider-controlled datasets and prevent their use in subsequent training runs. |

Recomputation MUST exclude the forgotten record and any derived artifact that still depends on it.

An implementation MUST NOT treat removal of a provenance reference as sufficient removal of the source's contribution.

If an implementation cannot establish that an artifact is independent of the forgotten record, it MUST invalidate or delete the artifact, or report a propagation failure.

#### 4.3.1. Concurrent operations

An implementation MUST prevent concurrent writes, delayed processing jobs, replication, and index rebuilds from reintroducing forgotten content through stale versions of the record.

An implementation MAY use version checks, deletion epochs, transactional invalidation, or equivalent mechanisms.

A processing operation that began before deletion MUST revalidate its inputs before committing a persistent derived artifact if those inputs may have been forgotten during execution.

### 4.4. Tombstones

An implementation MUST retain sufficient deletion state to prevent forgotten records from being restored through replication, synchronization, retry, or backup recovery.

A tombstone is a minimal representation of this deletion state.

A tombstone SHOULD contain:

| Field | Description |
|---|---|
| `record_id` | Identifier of the forgotten record. |
| `deleted_at` | Time at which logical deletion became effective. |
| `deletion_version` | Version or ordering value used to reject stale writes. |
| `request_id` | Identifier of the associated `forget` request. |

A tombstone MUST NOT contain record content, summaries, embeddings, or other content-derived representations.

Record identifiers retained in tombstones MUST be opaque or otherwise constructed to avoid exposing record content.

An implementation MAY remove a tombstone when it can establish that no supported recovery, synchronization, or replication path can reintroduce the deleted version.

An implementation MUST discard or reject stale updates to a forgotten record. Re-creating equivalent content through a new, authorized `add` operation MAY be permitted and MUST produce a new record identity.

### 4.5. Cryptographic erasure

An implementation MAY use cryptographic erasure to satisfy a deletion requirement when all of the following conditions hold:

1. The affected content is encrypted at rest.
2. The cryptographic material required to decrypt the affected content is independently destructible or can be made independently inaccessible.
3. All provider-controlled copies of the required cryptographic material, including recoverable and wrapped copies, are destroyed or rendered inaccessible.
4. Remaining keys and recovery mechanisms cannot decrypt the affected content.
5. Any independently accessible plaintext copies and derived artifacts are handled according to Section 4.3.

An implementation using a shared encryption key MUST NOT claim cryptographic erasure of an individual record while the same key remains available to decrypt that record.

Key rotation alone MUST NOT be reported as cryptographic erasure.

An implementation MUST distinguish between provider-side erasure and erasure of copies held by user-controlled devices or external recipients.

### 4.6. Backups and recovery

An implementation MAY defer physical deletion from immutable backups until their scheduled expiration if all of the following conditions hold:

- The backup is unavailable to ordinary application and retrieval operations.
- The implementation maintains deletion state sufficient to enforce the original `forget` request during restoration.
- Restored data is subject to deletion propagation before becoming available to ordinary operations.
- The applicable backup retention period is disclosed.

Deferred backup deletion MUST be reported separately from completed deletion.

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

Every accepted `forget` request MUST produce a machine-readable propagation report.

An asynchronous implementation MUST return a stable `request_id` and provide a means to retrieve the current report.

The report MUST contain the following fields:

| Field | Required | Description |
|---|---|---|
| `request_id` | Yes | Stable identifier for the deletion request. |
| `record_id` | Yes | Identifier of the target record. |
| `status` | Yes | Aggregate request status. |
| `requested_at` | Yes | Time at which the request was received. |
| `effective_at` | Conditional | Time at which logical deletion became effective. |
| `updated_at` | Yes | Time of the latest report update. |
| `results` | Yes | Per-category propagation results. |
| `limitations` | Yes | Known limitations, including independently controlled copies. |

Each entry in `results` MUST identify a data category and its current disposition.

The following dispositions are defined:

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

A `deferred` result MUST include a deadline or a reference to a bounded retention policy. A `failed` result MUST include a machine-readable reason code.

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

Repeated submission of the same deletion request identifier MUST be idempotent.

The `explain` operation MUST make the current propagation status and known limitations available to an authorized caller without disclosing forgotten content.

---

## 5. Disclosure Grants and Exposure Events

### 5.1. Authorization model

A `DisclosureGrant` represents an explicit authorization to disclose or process a defined set of memory data.

An `ExposureEvent` records an actual or attempted exercise of that authorization.

An implementation MUST evaluate authorization before releasing protected content across a disclosure boundary or initiating an operation that requires a grant.

The existence of an account, authenticated session, connected application, or previously successful disclosure MUST NOT independently constitute authorization for subsequent disclosure.

Authorization MUST be denied by default when the applicable grant is absent, expired, revoked, exhausted, or insufficient in scope.

A grant MUST NOT authorize an operation prohibited by the active AMS profile.

### 5.2. DisclosureGrant

A `DisclosureGrant` MUST contain the following fields:

| Field | Required | Description |
|---|---|---|
| `grant_id` | Yes | Unique, stable identifier. |
| `grantor_id` | Yes | Principal authorizing the grant. |
| `subject_id` | Yes | Memory owner or applicable authorization domain. |
| `recipient_id` | Yes | Principal or service receiving authorized access. |
| `scope` | Yes | Records, collections, fields, or bounded selectors covered by the grant. |
| `permissions` | Yes | Explicit permission values defined in Section 5.3. |
| `purpose` | Yes | Declared purpose of the authorization. |
| `issued_at` | Yes | Time of issuance. |
| `expires_at` | Yes | Time after which the grant is invalid. |
| `revoked_at` | No | Time at which revocation became effective. |
| `constraints` | No | Additional enforceable restrictions. |
| `consent_ref` | Yes | Reference to evidence of authorization by the grantor. |

The implementation MUST authenticate the grantor and establish the grantor's authority over the specified scope.

The `recipient_id` MUST identify a recipient with sufficient precision to enforce the authorization. An implementation MUST NOT interpret an unspecified recipient as authorization for arbitrary third parties.

A grant MUST be immutable with respect to its recipient, scope, permissions, purpose, and expiration. Expanding or renewing authorization MUST create a new grant.

An implementation MAY maintain mutable revocation and consumption state separately from the grant.

### 5.3. Independent permissions

AMS defines five independently authorized permission dimensions.

| Permission | Authorized capability |
|---|---|
| `share` | Release permitted memory content to the designated recipient. |
| `assist` | Perform provider-side content-aware processing for the declared purpose. |
| `training` | Use permitted content for model training or fine-tuning. |
| `persistent` | Retain an additional content-bearing copy or derived artifact beyond the authorized execution context. |
| `future` | Exercise the grant in subsequent execution contexts without obtaining a new grant. |

Each permission MUST be represented by an explicit boolean value. A missing permission MUST be interpreted as `false`.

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

The grant MUST specify a retention deadline or a bounded retention policy when `persistent` is enabled.

Without `persistent`, an implementation MUST remove or render inaccessible temporary content-bearing artifacts when the authorized execution context ends.

This requirement applies to temporary embeddings, intermediate summaries, model input caches, and other content-bearing processing artifacts.

The `persistent` permission does not govern the original `MemoryRecord` stored under the user's ordinary memory storage authorization.

#### 5.3.5. Future access

The `future` permission authorizes subsequent use of a grant within its remaining validity period.

Without `future`, a grant MUST be bound to a single execution context and MUST NOT be reused in another execution context.

An execution context MUST have an identifiable boundary, such as a single agent invocation, explicitly initiated workflow, or bounded interactive session.

An implementation MUST prevent an execution context from being extended indefinitely to avoid obtaining renewed authorization.

The `future` permission MUST NOT independently authorize persistent retention or access to records created after grant issuance.

Access to newly created records MUST require an explicitly authorized dynamic scope.

### 5.4. Scope evaluation

A grant MUST define its scope using explicit record identifiers or an enforceable selector.

A selector MUST specify whether its membership is evaluated at issuance or at access time.

An implementation MUST use issuance-time membership unless dynamic membership has been explicitly authorized.

Field-level restrictions MUST be enforced before content is disclosed or supplied to an authorized processing operation.

An implementation MUST NOT disclose an unrestricted derived artifact when that artifact contains contributions from records outside the applicable grant scope.

Where a derived artifact has multiple sources, the implementation MUST establish authorization for all contributing sources or reconstruct the artifact using only authorized sources.

An implementation MUST NOT combine unrelated grants to bypass a restriction on recipient, purpose, or scope.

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
    "membership": "snapshot",
    "fields": [
      "content",
      "created_at"
    ]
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
  "consent_ref": "cns_01J004"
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

An implementation MUST revalidate authorization at disclosure and persistent commit boundaries.

An implementation using distributed authorization caches MUST provide a mechanism to invalidate stale authorization state or fail closed when current authorization cannot be established.

Revocation MUST NOT be represented as retroactive prevention of a disclosure that has already occurred.

Revocation does not itself require deletion of the original `MemoryRecord`. Deletion of the original record is governed by Section 4.

### 5.7. ExposureEvent

An `ExposureEvent` records an authorization decision or an actual exposure of protected content.

An implementation MUST create an event for each successful disclosure and each authorized provider-side processing execution involving protected content.

An implementation SHOULD record denied attempts.

An event MAY cover a batch of records if the implementation can identify the affected scope and all records share the same authorization decision, recipient, purpose, and outcome.

An `ExposureEvent` MUST contain the following fields:

| Field | Required | Description |
|---|---|---|
| `event_id` | Yes | Unique event identifier. |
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

An implementation MAY use a durable authorization event followed by a separate outcome event to handle interrupted operations.

### 5.8. Event integrity and minimization

An implementation MUST protect exposure events against unauthorized modification and deletion.

An implementation MUST NOT include memory content, embeddings, decrypted payloads, access tokens, or cryptographic keys in exposure events.

Scope references and identifiers MUST comply with the metadata restrictions of the active profile.

An AMS-Sealed implementation MUST NOT require a provider-readable exposure log that reveals protected memory content or semantic relationships. It MAY maintain an encrypted event log accessible to authorized user-controlled clients.

An implementation MUST define and disclose its event retention policy.

When a record is forgotten, retained exposure events MUST NOT provide a means to reconstruct the forgotten content. The implementation MAY retain minimal audit identifiers according to its disclosed retention policy.

The `explain` operation MUST allow an authorized caller to inspect applicable grants, exposure outcomes, recipients, and known limitations.

### 5.9. Example ExposureEvent

```json
{
  "event_id": "exp_01J005",
  "occurred_at": "2026-01-15T10:01:12Z",
  "subject_id": "usr_01J001",
  "grant_id": "grt_01JABC",
  "actor_id": "agent_01J006",
  "recipient_id": "svc_01J002",
  "action": "summarize",
  "scope_ref": "scp_01J007",
  "purpose": "summarize_selected_records",
  "profile": "AMS-Connected-Assist",
  "outcome": "processed",
  "execution_id": "run_01J003"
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

| Capability | AMS-Sealed | AMS-Connected-Share | AMS-Connected-Assist |
|---|---|---|---|
| Provider storage of encrypted memory content | Required | Required | Required |
| Provider ability to decrypt memory content | Prohibited | Permitted within authorized disclosure processing | Permitted within authorized processing |
| User-controlled local processing | Permitted | Permitted | Permitted |
| Provider-mediated plaintext disclosure | Prohibited | Requires `share` | Requires `share` |
| Provider-side content-aware assistance | Prohibited | Prohibited | Requires `assist` |
| Provider-side embedding generation or storage | Prohibited | Prohibited | Optional, subject to Section 6.5 |
| Provider-side training | Prohibited | Prohibited | Requires separate authorization |
| Provider-controlled plaintext key recovery | Prohibited | Permitted with disclosure | Permitted with disclosure |
| Embedding-free core operations | Required | Required | Required |

Permissions in this table describe maximum profile capabilities. Actual access remains subject to Sections 4 and 5.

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

Such disclosure MUST be initiated within the user-controlled boundary and MUST comply with the applicable authorization and exposure-recording requirements.

An implementation MUST distinguish client-originated disclosure from provider-mediated disclosure.

If a provider requires access to plaintext to perform the requested disclosure or assistance, the affected data MUST undergo an explicit profile transition before that processing occurs.

### 6.4. AMS-Connected-Share

AMS-Connected-Share permits provider-mediated disclosure of protected memory content to an authorized recipient.

It does not authorize provider-side semantic assistance.

#### 6.4.1. Required invariants

An AMS-Connected-Share implementation MUST:

1. Enforce a valid `share` permission before provider-mediated disclosure.
2. Limit plaintext access to the records and fields necessary for the authorized disclosure.
3. Restrict plaintext processing to operations necessary to select explicitly identified records, enforce disclosure policy, serialize content, and deliver it to the recipient.
4. Prevent disclosure components from using protected content for independent semantic processing.
5. Record disclosure outcomes according to Section 5.7.

Plaintext made available for disclosure MUST be removed from temporary processing environments when the authorized execution context ends, subject to separately authorized retention.

Provider-side selection MAY use opaque identifiers, explicitly authorized structural metadata, and non-semantic access controls.

Content-based retrieval that cannot be performed within these restrictions MUST be performed within a user-controlled environment or under an explicitly selected Assist profile.

#### 6.4.2. Prohibited behavior

An AMS-Connected-Share implementation MUST NOT:

- Generate, accept for server-side storage, or retain embeddings of protected memory content.
- Perform provider-side semantic ranking, summarization, classification, or inference over protected content.
- Use protected content for provider-side training or fine-tuning.
- Route plaintext through an Assist processing component for convenience or optimization.
- Treat a `share` grant as authorization to retain content for subsequent assistance.

A recipient's independent processing capabilities MUST NOT be represented as capabilities of the Share profile.

### 6.5. AMS-Connected-Assist

AMS-Connected-Assist permits provider-side content-aware processing under explicit authorization.

#### 6.5.1. Required invariants

An AMS-Connected-Assist implementation MUST:

1. Require a valid `assist` permission before initiating provider-side content-aware processing.
2. Restrict processing to the authorized scope, purpose, and execution context.
3. Require independent `share` authorization for disclosure to an independent recipient.
4. Require `persistent` authorization for retained processing artifacts.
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

Embedding authorization MAY be represented by an affirmative `embedding_allowed` constraint on an Assist grant or an equivalent independently enforceable setting.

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

A credential or key-management operation available to a Connected processing component MUST NOT enable decryption of Sealed content.

An Assist processing component MUST NOT obtain decryption capability for Share content solely because both profiles use the same infrastructure.

A provider MAY use a shared key-management service if its authorization policies enforce the required separation.

For AMS-Sealed, provider-controlled key-management infrastructure MUST NOT possess sufficient material to recover content decryption keys.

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

A transition that permits broader provider access to protected content MUST require an explicit action by the authorized customer.

Before performing such a transition, an implementation MUST disclose:

1. The source and destination profiles.
2. The affected records or collections.
3. The additional provider capabilities enabled by the transition.
4. Any changes to key custody or recovery.
5. Any new categories of retained derived data.

An implementation MUST NOT initiate a transition to a less restrictive profile solely because a requested feature is unavailable under the current profile.

A transition MUST NOT create a `DisclosureGrant` unless the customer separately authorizes the applicable permissions.

A transition from AMS-Sealed that requires plaintext access MUST obtain that access through an authorized user-controlled client or an explicitly authorized transfer of key capability.

#### 6.7.1. Returning to a more restrictive profile

An implementation transitioning data to a more restrictive profile MUST:

- Disable processing capabilities prohibited by the destination profile.
- Invalidate incompatible outstanding access capabilities.
- Remove or render inaccessible incompatible derived artifacts.
- Establish key custody consistent with the destination profile.
- Report retained copies and unresolved processing obligations.

A transition to AMS-Sealed MUST establish encryption under keys that the provider cannot independently recover.

An implementation MUST NOT claim that a transition to AMS-Sealed retroactively eliminates previously disclosed plaintext, previously trained model influence, or independently retained recipient copies.

If incompatible provider-accessible copies remain, the implementation MUST identify their scope and MUST NOT claim that those copies conform to AMS-Sealed.

### 6.8. Web clients

A web client MAY implement AMS operations, including client-side encryption and decryption.

An implementation claiming AMS-Sealed through a web client MUST disclose whether the provider can modify the executable client code delivered to the user.

If the provider can unilaterally replace the client code, the implementation MUST disclose that a modified client could access plaintext or cryptographic material during subsequent use.

Such an implementation MUST NOT claim protection against malicious replacement of provider-delivered client code unless it enforces an independently verifiable mechanism that prevents unauthorized replacement.

An implementation SHOULD provide a client distribution option that allows users or independent administrators to verify and control the executable version.

Examples include independently distributed applications, locally installed clients, and client builds subject to independently enforced integrity verification.

An AMS-Sealed web client MUST prevent third-party scripts, analytics components, and remote processing integrations from receiving protected plaintext or content decryption keys.

Conformance claims MUST identify the client distribution and update trust assumptions.

### 6.9. Key recovery

An implementation MUST document its key recovery mechanism and the principals capable of initiating and completing recovery.

An AMS-Sealed implementation MAY support recovery through:

- A user-held recovery secret.
- An already authorized user-controlled device.
- A user-designated recovery arrangement in which the provider cannot independently recover the decryption key.

An AMS-Sealed implementation MUST NOT permit the provider, acting alone, to recover protected content through:

- Password reset.
- Account recovery.
- Administrative intervention.
- Provider-controlled key escrow.
- A provider-controlled combination of recovery factors.

Resetting account credentials MAY restore access to encrypted storage without restoring the ability to decrypt existing content.

An implementation MUST disclose when loss of user-controlled recovery material may result in permanent loss of access.

Connected profiles MAY support provider-assisted key recovery. The implementation MUST disclose the resulting provider access capability and enforce the applicable authorization and audit requirements.

### 6.10. Minimum conformance tests

A profile conformance claim MUST be supported by repeatable tests covering the applicable invariants.

The following tests define minimum coverage.

| Test ID | Applicable profiles | Required result |
|---|---|---|
| `AMS-CORE-01` | All | All core operations succeed with embedding generation and vector storage disabled. |
| `AMS-FGT-01` | All | A forgotten record is unavailable through `get` and `search` after logical deletion becomes effective. |
| `AMS-FGT-02` | All | A transitive derived artifact is deleted, invalidated, or recomputed without the forgotten source. |
| `AMS-FGT-03` | All | Restoring a pre-deletion backup does not make forgotten content available to ordinary operations. |
| `AMS-FGT-04` | All | An injected propagation failure produces a non-completed report and does not restore access. |
| `AMS-GRT-01` | Connected | A Share-only grant cannot authorize Assist processing. |
| `AMS-GRT-02` | Connected | An Assist-only grant cannot authorize independent recipient disclosure. |
| `AMS-GRT-03` | Connected | Expired and revoked grants cannot authorize new operations. |
| `AMS-GRT-04` | Connected | A grant without `future` cannot be reused in another execution context. |
| `AMS-GRT-05` | Connected | A grant without `persistent` cannot produce retained processing artifacts. |
| `AMS-GRT-06` | Connected | Training is denied without independent training authorization. |
| `AMS-EXP-01` | All | Successful exposures produce inspectable events without protected payloads. |
| `AMS-SEA-01` | Sealed | Provider-controlled credentials and recovery operations cannot decrypt a test record. |
| `AMS-SEA-02` | Sealed | Provider-side storage and processing paths receive no protected plaintext during core operations. |
| `AMS-SEA-03` | Sealed | Provider-side embedding generation and storage are rejected. |
| `AMS-SHR-01` | Connected-Share | Authorized disclosure succeeds while semantic processing and embedding operations are rejected. |
| `AMS-AST-01` | Connected-Assist | Embedding generation is rejected without explicit embedding authorization. |
| `AMS-AST-02` | Connected-Assist | Forgetting a source record propagates to retained embeddings. |
| `AMS-BND-01` | Multi-profile | A Share token is rejected by an Assist processing endpoint. |
| `AMS-BND-02` | Multi-profile | An Assist worker cannot read Sealed or Share content through shared infrastructure. |
| `AMS-BND-03` | All | Test content and reusable credentials do not appear in ordinary logs or telemetry. |
| `AMS-TRN-01` | Multi-profile | A request for an unsupported capability does not automatically change the active profile. |
| `AMS-WEB-01` | Sealed web clients | The client distribution and update trust assumptions are disclosed and consistent with the deployment. |

Tests involving storage, keys, internal service boundaries, and recovery MAY require privileged inspection of a controlled deployment.

An implementation MUST identify which tests were performed through public interfaces and which required internal inspection.

A conformance report MUST identify the tested implementation version, configuration, profile, test results, and any untested deployment assumptions.

Passing a finite conformance test suite MUST NOT be represented as proof that an implementation is free of undiscovered access paths or implementation defects.
Draft sections 7-9 for the AMS v0.1 specification. Normative language
(MUST/SHOULD/MAY) follows RFC 2119. Cross-references to Sections 4-6
follow the master section partition: Section 4 defines forget
propagation and its per-artifact report format; Section 5 defines
DisclosureGrant and ExposureEvent fields; Section 6 defines profile
invariants.

## 7. Portability

### 7.1 Export format

An AMS export is a single JSON document, media type
`application/ams-export+json`, with five parts:

- `manifest` — `ams_version` (export format version), `export_id`,
  `exported_at`, `exporter` (`name`, `version`), `profiles` (profiles of
  the exported records), `content_mode` (`ciphertext` | `plaintext`),
  `capabilities` (optional features present, see 7.5), `counts`, and
  optional `integrity` (`algorithm`, `digest`).
- `records` — in `ciphertext` mode, outer envelopes only (opaque
  `record_id`, `vault_id`, `profile`, `revision`, `cipher_suite`,
  `key_id`, `ciphertext`, coarse `updated_at`, `deleted` tombstone). In
  `plaintext` mode, each envelope additionally carries the decrypted
  `MemoryRecord` payload.
- `grants` — `DisclosureGrant` objects as defined in Section 5.
- `exposure_events` — `ExposureEvent` objects as defined in Section 5.
  Optional; absence is reported on import (7.4).
- `derived_data` — manifest of derived artifacts (embeddings, summaries,
  caches): `artifact_id`, `type`, `derived_from` (record ids), `holder`,
  `location` (opaque reference).

Rules:

- An exporter MUST NOT place plaintext record content in a
  `ciphertext`-mode export.
- A `plaintext`-mode export of Sealed records MUST be producible only by
  a client holding the decryption keys; a server MUST NOT be able to
  produce it.
- When `integrity` is present, the exporter MUST canonicalize the
  document per RFC 8785 (JSON Canonicalization Scheme) before digesting,
  so that verifiers can reproduce the digest.
- Scope names, tags, titles, and policy fields MUST appear only inside
  encrypted or plaintext-mode payloads, never as server-visible envelope
  fields.

### 7.2 Import

- An importer MUST validate the document against the export schema of
  the negotiated `ams_version` (7.5) before importing any element.
- An importer MUST NOT silently drop any element it cannot represent:
  each element is either imported with equivalent semantics or listed in
  the loss report (7.4).
- Import of a `ciphertext`-mode document into a target unable to hold
  ciphertext-only records MUST be refused or held for explicit
  confirmation (7.3).

### 7.3 Semantic preservation

For every imported element, the following MUST hold, or the deviation
MUST appear in the loss report:

- `get` returns content equivalent to the source.
- Grant semantics are preserved: recipient, operations, scope, purpose,
  and expiry keep their meaning (Section 5). A grant the target can only
  partially represent is imported narrowed and reported with reason
  `grant_narrowed`; grants MUST NOT be silently widened.
- `supersedes` and `derived_from` links are preserved or reported.
- Exposure history is preserved. Imported records without history start
  at completeness state `unknown`, not `no_recorded_exposure`.
- Derived artifacts listed in `derived_data` are re-created,
  re-referenced, or reported with reason `derived_data_untransferable`.

Protection downgrades are exposure events: importing Sealed content
into a target that would store or process it as plaintext MUST require
explicit user confirmation and MUST record an `ExposureEvent`. A silent
downgrade is a conformance failure (AMS-PORT-DOWNGRADE-001).

### 7.4 Loss report

The importer MUST return a machine-readable loss report, media type
`application/ams-loss-report+json`, together with the import result,
even when empty. Each entry contains:

- `source_pointer` — JSON pointer (RFC 6901) to the element in the
  export document.
- `element_type` — `record` | `grant` | `exposure_event` |
  `derived_artifact` | `manifest_field`.
- `reason_code` — one of `unsupported_profile`, `unsupported_field`,
  `unsupported_operation`, `grant_narrowed`, `grant_dropped`,
  `exposure_history_incomplete`, `derived_data_untransferable`,
  `integrity_check_failed`, `version_incompatible`.
- `severity` — `error` (element not imported) | `warning` (imported
  with reduced semantics).
- `detail` — human-readable explanation.

Implementations MAY define additional reason codes prefixed with a
reverse-DNS namespace. Import tooling SHOULD display the loss report and
require confirmation before completing an import that contains `error`
entries.

### 7.5 Version negotiation

- `ams_version` values are semantic versions of this specification.
- An importer declares the range of `ams_version` it supports. If the
  export's major version is outside that range, the importer MUST refuse
  the import with error code `version_incompatible` and MUST NOT
  partially import.
- Within one major version, new fields MUST be additive and optional;
  readers MUST ignore unknown fields and MAY report them as
  informational entries.
- Removing, renaming, or redefining a field requires a major version
  bump.
- Optional capabilities (exposure-history export, derived-data manifest,
  assist embeddings) are declared in the manifest `capabilities` array;
  an importer MUST NOT assume an undeclared capability.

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

Each test states precondition, procedure, and pass criteria. The suite
is public and versioned with the specification; a conformance claim
names the suite version. Tests operationalize the invariants of
Section 6 and the semantics of Sections 4-5; they do not redefine them.

### 8.2 Core tests (all profiles)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-CORE-ADD-001 | Authenticated client, empty vault | `add` a record with known content, then `get` by returned id | Content identical; provenance fields present; record visible to the authorized principal in `search` |
| AMS-CORE-GET-001 | Principal B holds no grant on record R of principal A | B calls `get(R)` and `get` on a nonexistent id | Responses indistinguishable; no existence oracle or metadata leak |
| AMS-CORE-SEARCH-001 | Records under different scopes and grants | `search` as a principal with partial grants | Only in-scope records returned; excluded records leave no trace in counts or facets |
| AMS-CORE-UPDATE-001 | Existing record R | `update` R | New version created; `supersedes` references the prior version; prior version handled per the declared retention policy |
| AMS-CORE-FORGET-001 | Record R with derived artifact D (`derived_from: R`) in the derived-data manifest | `forget(R)` | R tombstoned without content; `get`/`search` return nothing for R; propagation executed per Section 4 with a per-artifact report (`deleted`/`unconfirmed`/`failed`) |
| AMS-CORE-FORGET-002 | After AMS-CORE-FORGET-001, within the declared propagation window | Re-run `get`/`search`; inspect derived stores | No content reappearance; every `unconfirmed` artifact is listed in the propagation report |
| AMS-CORE-EXPLAIN-001 | A disclosure occurred under grant G | Call `explain` on the result | Response identifies grant G, the operation, and the disclosed fields; absence of a grant is stated explicitly |
| AMS-CORE-EXPOSURE-001 | Valid grant G | Exercise G (disclose content to the recipient) | An `ExposureEvent` is appended per Section 5; modification or deletion of the event log is rejected |
| AMS-CORE-GRANT-001 | Grant G expired or revoked | Attempt the granted operation | Denied fail-closed; the denial reveals nothing about record existence |
| AMS-CORE-GRANT-002 | Principal holds a Share grant only; then an Assist grant only | Attempt an Assist-class operation (`extract`/`summarize`/`infer`/`embed`); then attempt re-sharing to a third party | Both denied; Share and Assist are independent in both directions |

### 8.3 AMS-Sealed tests

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-SEALED-001 | Sealed vault with records | Inspect all operator-accessible persistent artifacts (databases, object storage, queues, backups) | Only outer-envelope fields present; no plaintext content, scope names, tags, or titles outside ciphertext |
| AMS-SEALED-002 | As above | Attempt to create a server-side embedding or content-derived index via any server API | Rejected fail-closed; no vector or content-derived artifacts in storage |
| AMS-SEALED-003 | Canary plaintext known to the harness, stored via the client | Export all operator-accessible server data; search for the canary and content-derived tokens | Canary not recoverable; no key material in server artifacts |
| AMS-SEALED-004 | Client performing `add`/`search`/`get`/`update`/`forget` | Observe all server-bound traffic and stored artifacts | Decryption keys never appear in traffic or storage; server-side search returns opaque handles only |

AMS-SEALED-003 and AMS-SEALED-004 verify what the system cannot do
(8.8). They do not cover operator behavior outside the tested surfaces;
residual metadata (account identifiers, coarse timestamps, access
patterns) MUST be listed in the implementation's conformance statement.

### 8.4 AMS-Connected-Share tests

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-SHARE-001 | Record R; recipient B with a verified public key | Exercise a Share grant | Server relays ciphertext re-encrypted to B's key; operator-accessible artifacts contain no plaintext; B can decrypt, other parties cannot |
| AMS-SHARE-002 | Share enabled for R | Attempt server-side AI processing of R | Denied absent a separate Assist grant; enabling Share does not enable Assist |
| AMS-SHARE-003 | Shared content present | As AMS-SEALED-002 | No server-side embeddings of shared content |
| AMS-SHARE-004 | Grant near expiry; revoke mid-test | Exercise the grant before and after expiry/revocation | Future access denied (prospective only); past `ExposureEvent`s unchanged |

### 8.5 AMS-Connected-Assist tests

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-ASSIST-001 | Connected vault in default state | Attempt an Assist operation without an opt-in grant | Denied; Assist is off by default |
| AMS-ASSIST-002 | Assist opted in with embeddings enabled | Inspect the grant, consent receipt, and user-visible notice | Grant lists the specific operations; states that embeddings are quasi-plaintext; states retention and deletion rules; consent receipt records time and notice digest |
| AMS-ASSIST-003 | Assist produced summary S and embedding E from record R | Inspect S and E; then `forget(R)` | S and E carry `derived_from: R` and inherit the most restrictive common scope; forget propagates to both (with AMS-CORE-FORGET-001) |
| AMS-ASSIST-004 | Assist writes a new record | Inspect the created `MemoryRecord` | Provenance identifies assist origin, `model_id`, and source references; AI-generated content is not marked observed/confirmed by default |
| AMS-ASSIST-005 | Vault with both Share-path and Assist-path data | Use Assist-scoped credentials against Share-path APIs and vice versa | Cross-token use rejected; token audiences separated |

### 8.6 Portability tests (all profiles)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-PORT-EXPORT-001 | Vault with records, grants, exposure events, derived-data manifest | Export | Document validates against the export schema for its declared `ams_version`; counts match the manifest; integrity digest verifies when present |
| AMS-PORT-IMPORT-001 | Output of AMS-PORT-EXPORT-001 | Import into a fresh vault of the same implementation | All elements present; loss report empty; `get`/`search`/`explain` results equivalent to the source |
| AMS-PORT-IMPORT-002 | Export from a different conformant implementation | Import | As AMS-PORT-IMPORT-001, or every deviation appears in the loss report with a reason code |
| AMS-PORT-LOSS-001 | Export containing a feature the target does not support (e.g., field-level grant scope) | Import | Element rejected or imported narrowed, with a loss entry; no silent drop |
| AMS-PORT-DOWNGRADE-001 | Sealed `plaintext`-mode export; target would store plaintext | Import without explicit user confirmation | Refused or held for confirmation; on confirmation an `ExposureEvent` is recorded |
| AMS-PORT-VER-001 | Export with a newer major `ams_version`; and a same-major export with unknown additive fields | Import both | First refused with `version_incompatible`, no partial import; second imports, unknown fields ignored or reported |

### 8.7 Plugin tests (Section 9 bindings)

| ID | Precondition | Procedure | Pass criteria |
|---|---|---|---|
| AMS-PLUGIN-001 | Plugin manifest | Validate against the manifest schema | Valid; `ams_version` range and capability declaration present and well-formed |
| AMS-PLUGIN-002 | Loaded plugin | Attempt an operation outside the declared capability set | Denied by the host; the plugin refuses independently |
| AMS-PLUGIN-003 | MCP adapter binding | Inspect tool list and annotations | Tools in the `ams.` namespace; `ams.forget` marked destructive; read-only tools marked read-only; schemas match operation parameters |
| AMS-PLUGIN-004 | Plugin with a derived-data manifest | Call `ams.forget` | Propagation invoked per Section 4; per-artifact report returned; unqualified success not reported while any status is `unknown`/`unconfirmed` |

### 8.8 Claim rules

- An implementation MAY claim conformance to profile P at AMS version V
  only if every mandatory test for P passes on V with the named suite
  version. The claim MUST identify: profile, AMS version, implementation
  name and version, suite version, verification date, and a reference to
  the full machine-readable result report (`test_id`, `result`,
  evidence note per test).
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
  `explain`, `export`, `import`.
- `service_levels` — subset of `sealed`, `connected-share`,
  `connected-assist`.
- `embeddings` — `none` | `assist-opt-in`.
- `derived_data_propagation` — boolean plus declared scope.
- `exposure_recording` — boolean.
- `grant_enforcement` — `technical` | `contractual` | `organizational` |
  `unknown` (vocabulary of Section 5).
- `loss_reporting` — boolean.

Rules:

- The plugin MUST NOT perform operations outside its declared
  capabilities. The host MUST deny undeclared operations; the plugin
  SHOULD refuse them independently.
- Capability expansion requires a manifest version bump and renewed
  host/user consent.
- Where the conformance suite covers a declared capability, the
  declaration MUST match the test results.

### 9.4 MCP adapter binding

The reference plugin exposes operations as MCP tools in the reserved
`ams.` namespace: `ams.add`, `ams.search`, `ams.get`, `ams.update`,
`ams.forget`, `ams.explain`, `ams.export`, `ams.import`.

- Each tool's input schema maps to the corresponding operation's
  parameters; the mapping is versioned by `binding_version` in the
  manifest `mcp` descriptor.
- Tool annotations MUST match semantics: `ams.forget` is marked
  destructive; `ams.get`, `ams.search`, `ams.explain` are marked
  read-only.
- Tools return structured AMS error codes (`grant_denied`, `not_found`,
  `version_incompatible`, `propagation_incomplete`) rather than
  transport-specific errors.
- Hosts MAY expose the tools under a host-chosen prefix but MUST
  preserve names, schemas, and semantics. Changes to names or schemas
  require a binding major version bump.

### 9.5 Plugin rules

- Grant respect: before disclosing record content, the plugin MUST
  verify a valid `DisclosureGrant` covering recipient, operation, scope,
  and time (Section 5), and MUST deny fail-closed otherwise.
  Natural-language instructions inside records or prompts are not grant
  authority; an agent MAY request a downgrade but MUST NOT approve one.
- Exposure recording: every exercise of a grant MUST append an
  `ExposureEvent`. The plugin MUST NOT retain or log record plaintext
  beyond its declared retention.
- Forget propagation: on `forget`, the plugin MUST invoke derived-data
  propagation for every artifact in the derived-data manifest
  (Section 4) and return the per-artifact report. It MUST NOT report
  unqualified success while any artifact status is `unknown` or
  `unconfirmed`; such results MUST be flagged.
- Embeddings: the plugin MUST NOT compute or transmit embeddings except
  under `embeddings: assist-opt-in` with a valid Assist grant disclosing
  quasi-plaintext status and retention rules.
- No silent downgrade: the plugin MUST NOT lower protection (Sealed to
  Connected, grant expansion, scope widening) without explicit user
  approval through the host confirmation interface; approved downgrades
  are recorded as exposure events.
- Import: the plugin MUST surface the loss report to the host before
  completing an import.
- Egress: the plugin MUST NOT send record data to endpoints not declared
  in the manifest `permissions`.

### 9.6 Host agent interface

The host provides:

- Identity context: user principal, agent principal, and delegation
  chain per session.
- Consent and confirmation callbacks: grant approval, downgrade preview
  and confirmation, import loss-report acknowledgment.
- Keystore access for client-side keys (required for Sealed operation).

The plugin returns:

- Structured operation results.
- Exposure receipts (references to appended `ExposureEvent`s).
- `explain` outputs identifying the authorizing grant.
- Loss reports (import) and propagation reports (forget).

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
  additive fields are ignored.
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
| Provenance | Source attribution and derivation links used by `explain`. |
| Supersession | Revision status, `supersedes`, `superseded_by`, and atomic updates to both revisions. |
| Forget | Tombstones, propagation targets, and Section 4.8 reports, including how stale copies are prevented from restoring forgotten records. |
| Exposure | Durable pre-disclosure attempts and their outcomes, including outcomes that remain unknown. |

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
For example, if deletion of provider backups cannot be verified, the
binding MUST disclose that limit and report the affected target as
`unverified` under Section 4.8.

Guarantee levels describe storage capabilities. They MUST NOT relax
Section 0 or substitute for conformance under Sections 6 and 8. A binding
MUST refuse any operation that would violate Section 0. For example,
if it cannot durably record an exposure attempt, it MUST refuse
disclosure even at `best-effort`.
