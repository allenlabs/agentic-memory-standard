# Public review — AMS v0.1 draft

This draft is open for public review. The list below consolidates the open
P1/P2 issues from the internal Astra Max review (2026-12-27), which examined
the draft from five perspectives: storage, retrieval, security and privacy,
forget and portability, and adoption and governance. The P0 (critical) issues
found in that review have already been fixed and are intentionally excluded.
Reviewers are invited to challenge any item below — the suggested directions
are the internal review's proposals, not decisions.

## How to read this list

- **P1 (high)** — data loss, concurrency errors, security exposure, or
  inter-implementation semantic mismatch. Should be resolved before v0.1 is
  finalized.
- **P2 (medium)** — defects in verifiability, extensibility, or conformance
  judgment. Should be resolved for the standard to be credible.
- Each item gives an ID, severity, the issue, and a **Direction** (the
  suggested way forward). IDs are prefixed by review area: STO (storage),
  RET (retrieval), SEC (security), FGT (forget/portability), ADP (adoption),
  ORG (principal generalization and organizational memory), DRM (dreaming,
  index injection, evaluation, and derived layouts).
  The security review graded items High/Medium; they map to P1/P2 here.
- Items marked *Related* overlap with each other or with already-fixed P0
  areas; please discuss them together and verify the P0 fixes cover the full
  scope noted.

## A. Storage (STO)

### P1

- **STO-07 · P1 — Immutable revision model conflicts with the post-deletion
  lineage invariant.** Deleting v2 from a v1→v2→v3 chain leaves v3's
  `supersedes` pointing at a nonexistent record, and tombstones do not require
  lineage or version. **Direction:** split storage objects into
  `RecordRevision` (immutable content/ciphertext/provenance), `RevisionState`
  (active/superseded/expired), and `Tombstone` (minimal deletion identity);
  define the linear-chain invariant over the union of live revisions and
  tombstones; keep opaque `owner_id`, `lineage_id`, `record_id`, `version`,
  `deletion_version` in tombstones; deleting the current head must not
  auto-activate earlier revisions.
- **STO-08 · P1 — `update` atomicity lacks a concurrency contract.** Two
  clients can read the same head, both pass pre-validation with
  `expected_version=1`, and commit conflicting revisions. **Direction:**
  require a linearizable conditional commit (e.g. `commitRevision(owner_id,
  lineage_id, expected_head_id, expected_version, expected_deletion_epoch,
  new_revision)`) that checks head identity, version match, active-and-
  unexpired state, unchanged deletion state, and non-duplication of the new
  revision's ID and version in one step; exactly one concurrent
  update succeeds, the rest fail with `CONFLICT_STALE_VERSION`; the
  implementation mechanism (DB transaction, CAS, conditional file replace)
  stays free.
- **STO-09 · P1 — No common driver contract for external storage bindings.**
  §10 lets an external store act as the single source of truth but never
  defines what the engine must provide; a crash between writing v2 and
  updating supersession state or the idempotency sidecar leaves the
  authoritative commit ambiguous. **Direction:** add a transport-independent
  logical driver contract to §10 (`readRevision`, `readHead`,
  `commitRevision`, `commitForget`, `readMutationReceipt`,
  `appendExposureAttempt`, `recordExposureOutcome`, `scan`, `recover`); each
  binding declares which operations it supports and how it equals them;
  stores without atomic multi-object writes must provide equivalent semantics
  via a journal or single commit pointer. *Related: STO-16, SEC-H-08,
  ADP-P2-2.*
- **STO-10 · P1 — Idempotency records lack atomicity and a request-identity
  definition.** No rules for concurrent same-key requests, a crash between
  record commit and idempotency record, JSON key-order differences, `null`
  vs omitted fields, a retried successful `update` hitting the stale-version
  check, or one `forget` request id targeting different records. **Direction:**
  normalize defaults and missing fields per schema; derive a request
  fingerprint by JCS-canonicalizing all meaningful parameters; enforce
  uniqueness on `(owner_id, operation, idempotency_key)`; make concurrent
  same-key requests converge to one commit; commit the record change and the
  idempotency success record atomically; re-authenticate and look up prior
  success before evaluating version preconditions on retries; define the
  24-hour window's start, expiry handling, and failure-result caching; give
  `forget` a stable client-chosen request identifier.
- **STO-11 · P1 — Tombstone removal conflicts with importing stale exports.**
  §4.4 permits tombstone GC once supported recovery/sync/replication paths
  are verified, but a user-held old export can re-import a deleted revision as
  a new normal record, and a new store cannot know past deletions.
  **Direction:** include import, offline-device, and delayed-retry paths in
  GC conditions; carry source-store identity and deletion-ordering
  information in exports; merge existing deletion/revocation state before
  processing imported records; quarantine or reject imports whose deletion
  history freshness cannot be proven; state the trust basis and guarantee
  scope for verifying past deletions on an independent store. *Related:
  SEC-H-06, FGT-04, FGT-05; overlaps a fixed P0 (pre-deletion export
  resurrection) — verify the fix covers this GC scope.*
- **STO-12 · P1 — Envelope information scope is not sufficiently
  restricted.** `namespace` allows meaningful strings, `provenance` requires
  `actor_id`/`source_type`/`observed_at`, and `evidence_refs` can hold
  document or conversation identifiers — while §7.1 prohibits server exposure
  of scope names and policy fields. Even with a perfectly encrypted payload,
  this metadata can leak a memory's meaning. **Direction:** define a
  server-visible field allowlist for Sealed and Share (public: opaque
  record/lineage/owner IDs, version, profile, lifecycle state, minimal
  timestamps, crypto format info; encrypted: human-readable namespace, real
  actor identity, evidence references, tags/kind/title/content, sensitive
  provenance and policy fields); split `provenance` into public operational
  and encrypted detail parts with separate required fields; specify allowed
  leakage characteristics and key-management scope for `blind_tokens`.
  *Related: SEC-M-01.*
- **STO-13 · P1 — Expiry, supersession, and deletion collide in one status
  field.** `status` is `active | superseded | expired | forgotten`, but a
  superseded revision can later expire and precedence is undefined; §2.4
  demands `CONFLICT_STALE_VERSION` for updating inactive revisions while §3.5
  demands `INVALID_STATE` on expiry/deletion. **Direction:** separate
  independent axes (`revision_state`: head|superseded; `retention_state`:
  valid|expired; `deletion_state`: live|forgotten) or define a derived
  priority `forgotten > expired > superseded > active`; evaluate expiry at
  every read and write; unify the `get(lineage_id)` result when no active
  head exists, historical-revision retrieval conditions, and error codes.

### P2

- **STO-14 · P2 — No machine-verifiable complete schema for `MemoryRecord`.**
  Field tables and examples disagree (`expires_at` string vs `null`;
  `supersession_reason` OPTIONAL yet required when `version > 1`; `add`
  allows `null`); integer version bounds and JSON precision rules are
  missing; verbatim preservation of unknown `payload.structured` extension
  fields is unclear; no rules for global `record_id` collision, same ID with
  different owner, or reused lineage IDs. **Direction:** publish JSON Schema
  2020-12 schemas for `MemoryRecord`, `AddRequest`, `UpdateRequest`,
  `EncryptedPayload`, `Provenance`, `Tombstone`, `ExportDocument` using
  `oneOf`/`if-then`/`const`/nullable constraints; distinguish semantic
  preservation from original-byte preservation for extension fields.
  *Related: ADP-P1-3.*
- **STO-15 · P2 — Read consistency and page-iteration criteria are
  undefined.** Deterministic ordering and stable cursors are required, but
  handling of new commits during search, replication lag, and index lag is
  unclear. **Direction:** define minimum guarantees — read-your-writes for
  the same principal after a successful write; linearizable state for
  same-lineage head reads; superseded/forgotten results excluded right before
  return even under index lag; cursors bound to a snapshot reference point,
  sort position, query scope, and expiry; deletion and permission revocation
  always take priority over an existing snapshot. *Related: RET-P1-2.*
- **STO-16 · P2 — `guarantee_level` declarations are weakly connected to
  actual conformance judgment.** It is not mechanically decidable which
  operations a binding must block when it lacks a storage feature; a
  CAS-lacking binding and a durable-audit-lacking binding need different
  operation constraints. **Direction:** add machine-readable capabilities to
  binding declarations (`atomic_revision_commit`, `durable_idempotency`,
  `deletion_fencing`, `durable_exposure_attempt`, `snapshot_scan`) plus
  `unsupported_operations`; tie support to test results; `partial` and
  `best-effort` never imply full profile conformance; refuse before execution
  any operation that cannot honor §0; unify enum spellings
  (`connected-share` vs `connected_share`). *Related: ADP-P1-7, SEC-H-08.*
- **STO-17 · P2 — Examples and conformance tests do not verify the spec.**
  Measured against the draft: 14/14 examples parse as JSON, but 0/7 Share
  examples comply with the §0 plaintext prohibition, 0/5 plaintext
  `content_hash` values match the §3.2 computation rule, Sealed ciphertext is
  not valid Base64url, the same v2 revision carries `evidence_refs` in the
  `update` response but not in `get`, and `unverified`/`unconfirmed`/
  `unknown` are used inconsistently. **Direction:** replace all normative
  examples with verifiable test vectors and run schema, hash,
  encrypt/decrypt, round-trip, and state-transition checks in CI. *Related:
  SEC-M-04, FGT-07, ADP-P1-5.*

## B. Retrieval (RET)

### P1

- **RET-P1-1 · P1 — No client-side search contract for Sealed.** §6.3.1
  describes the server returning encrypted candidates for client-side
  filtering/ranking only as a MAY-level example, with no completion criteria;
  §3.3 does not distinguish candidate search from final result search.
  Counterexample: with 21 sealed records where only the last matches, the
  default `limit=20` yields 0 client-side results although 1 exists.
  **Direction:** add a Client-side Retrieval Contract to §3.3 — the server
  enumerates candidates by allowed metadata with opaque handles; the client
  fetches, verifies, and decrypts authorized candidates, then filters and
  ranks locally; `limit` and logical pagination apply to final results;
  completeness may be claimed only after full candidate inspection or an
  equivalent-complete index; return `query_metadata` with `retrieval_mode`,
  `execution_location`, `coverage` (`complete`/`partial`/`unknown`),
  `snapshot_id`, `embeddings_used`, `excluded_service_levels`; never assert
  non-existence on `partial`/`unknown` coverage; document the structural
  costs (O(N) transfer/decryption, multi-device index sync, offline
  deletion-status limits) and invalidate client indexes on update, deletion,
  revocation, and profile change; local embeddings are permitted per §6.3.2
  but must never be uploaded to provider storage.
- **RET-P1-2 · P1 — `next_cursor` alone cannot guarantee stable
  pagination.** §3.3 requires default ordering and an opaque cursor but never
  fixes the result set at a point in time; demonstrated counterexamples show
  duplicates and omissions when records are inserted or deleted between
  pages, even with an offset inside the cursor. **Direction:** define a
  snapshot fixing the result set and order at the first request; exclude new
  records from existing search sessions; require a unique tie-breaker; bind
  cursors to user, grant, query, filter, sort, profile, and snapshot, with no
  cross-query or cross-user reuse; define `CURSOR_EXPIRED`,
  `INVALID_CURSOR`, `SNAPSHOT_INVALIDATED`; current deletion and permission
  state always take priority over the search snapshot (the §5.4 grant
  membership snapshot determines permission scope, not the result-set
  snapshot); external storage bindings declare snapshot support and
  change-detection method. *Related: STO-15, ADP-P1-6.*
- **RET-P1-3 · P1 — Matching rules of the embedding-free core are not
  deterministic.** `lexical_query` permits case-insensitive substring search
  OR token-based search, which return different results (e.g. `aisle seats`
  vs query `seat`; Korean token-boundary cases). Undefined: Unicode
  normalization and case folding, language-specific token boundaries, empty
  `tags_any`/`tags_all` arrays, AND/OR combination across filters,
  `namespace_prefix` boundaries, missing-field matching, unsupported-filter
  handling. **Direction:** fix a simple reproducible minimum for v0.1 —
  `retrieval_mode` defaults to `core`; NFC normalization plus default case
  folding under an explicit Unicode version; `lexical_query` is a normalized
  substring match on `statement` or each tag; AND across different filters,
  `*_any` = OR, `*_all` = AND; explicit empty-query/empty-array rules;
  explicit error for unsupported filters; tokenization, morphological
  analysis, synonyms, BM25 as separately declared capabilities; specify blind
  token generation targets, normalization, version compatibility, and
  re-indexing on key rotation (64 tokens/record limit); document the core's
  semantic-recall limits — required in the core: ID/metadata search,
  time-range search, deterministic string search; optional capabilities:
  synonym/paraphrase search, multilingual semantic search, natural-language
  relevance ranking, inference-based memory linking. *Related: ADP-P1-6.*
- **RET-P1-4 · P1 — `get` history and expiry boundaries are incomplete.**
  The `get(record_id)` vs `get(lineage_id)` distinction is good, but boundary
  cases are under-specified: superseded or expired exact IDs, an expired
  latest revision, `include_expired=true`, a forgotten latest revision,
  missing permission, unauthorized revisions in history. **Direction:**
  normative boundary table — exact-ID superseded returns the revision after a
  permission check; expired latest returns `NOT_FOUND` by default and the
  latest expired revision with `include_expired=true`; forgotten latest
  returns `NOT_FOUND` with no auto-recovery of earlier revisions;
  no-permission returns `NOT_FOUND` indistinguishable from non-existence;
  unauthorized revisions and their references are excluded; specify
  `get(record_id)` to reproduce a searched revision vs `get(lineage_id)` for
  the currently valid memory, with client-visible change indication; apply
  the `expires_at <= now` rule consistently in `get` and `explain`.
  *Related: SEC-M-02.*
- **RET-P1-5 · P1 — `explain` is insufficient as an independent operation
  contract.** Six lines in §3.6 cannot cover the requirements of
  §3.4/§4.9/§5.8/§8.2/§9.6, and `explain(record_id)` cannot answer why a
  memory was selected in a specific search. **Direction:** distinguish three
  explanation scopes — `record` (provenance, revision history, derivation),
  `retrieval` (selection basis, matched conditions, rank for a specific
  result), `deletion` (tombstone and propagation state); accept `mode` plus
  `result_ref`; return `matched_by`, `rank`, `ranking_method`,
  `snapshot_id`, `grant_id`, `exposure_refs`, `completeness`, `limitations`
  within permission scope; explain deleted memories via minimal deletion
  state without content restoration; never require retaining original queries
  or plaintext memories in server logs.

### P2

- **RET-P2-1 · P2 — Ranking semantics are effectively empty.** The default
  order `created_at DESC, record_id DESC` is a recency sort — older but more
  relevant memories rank lower, and re-encryption or migration that creates
  new revisions resurfaces old facts as new; `score`, `matched_by`,
  `embeddings_used` appear in examples without a normative field contract.
  **Direction:** define a core vs Assist ranking table — core: explicit
  time-based sort, `score` = `null`, tie-break by `record_id`; Assist:
  declared `ranking_method` and version, finite score or `null`, score
  direction and range, `top_k` vs `limit` relation, approximate-search flag,
  index/ranking snapshot, partial-search flag; enumerate allowed core sort
  fields (`created_at`, `effective_at`, `version`, …) with meaning and
  direction, noting that `version` carries temporal meaning only within a
  lineage; compare times as real UTC instants, not string order (RFC 3339
  fractional seconds); never assume raw scores are comparable across models
  or providers.
- **RET-P2-2 · P2 — No pass criteria for search portability.**
  `AMS-PORT-IMPORT-001` requires equivalent `get`/`search`/`explain` after
  migration, but the export envelope's preservation of `created_at`,
  `effective_at`, searchable namespace, and blind tokens is unclear, and
  §7.3 does not define result-equivalence criteria. **Direction:** separate
  the criteria — core search: identical result ID set and order under the
  same permission and logical time; `get`: revision and semantic content
  preserved; `explain`: provenance/history preservation and gaps marked;
  Assist: capability and quality differences reported since algorithms may
  differ; index and blind-token rebuild needs recorded in the loss report;
  add `local_filtering`, `local_ranking`, `snapshot_pagination`,
  `lexical_match_mode` to plugin capabilities.

## C. Security and privacy (SEC)

### P1

- **SEC-H-01 · P1 — Nonce uniqueness and AAD specification are
  incomplete.** §0 requires nonce uniqueness across the actual encryption
  key, but the field definition requires only `(key_id, record_id)` scope;
  required AAD covers only five fields (`record_id`, `lineage_id`, `version`,
  `owner_id`, `service_level`), leaving `namespace`, `expires_at`,
  `supersedes` integrity unprotected, and no byte serialization for AAD is
  defined. **Direction:** unify the uniqueness scope to the actual encryption
  key; require safe nonce management across device coordination, failure
  recovery, and retry (force a new key when safe state restoration is
  impossible); include access-control-relevant immutable fields in AAD;
  define canonical AAD serialization and client verification; manage mutable
  `status`/`superseded_by` as a separate authenticated state. *Related:
  ADP-P1-4; overlaps fixed P0 storage items on nonce and AAD — verify the
  fixes cover this full scope.*
- **SEC-H-02 · P1 — The grant single-evaluation principle is not reflected
  in the actual schema.** §0 requires one grant authorizing the whole
  request and allows record-level permission only, yet §5.2/§5.4/§5.5 define
  field-level permission, §5.2 lacks a required `operations` field, §7.5/§9.7
  ignore unknown fields, and `constraints` is excluded from grant
  immutability. Attack: an agent holding separate summarization grants on
  records A and B combines them into an inference the user never consented
  to. **Direction:** codify the standard authorization procedure —
  authenticate caller, Principal, recipient, and delegation; check the
  profile allows the operation; verify ONE grant covers the entire request
  and all derived-data origins; check operation, purpose, target revision,
  execution context, expiry, revocation, and consumption state; reject
  unknown or unenforceable security constraints; re-evaluate immediately
  before disclosure and persistence; make `operations` and security-
  constraint immutability mandatory; remove field-level grants in v0.1
  (field selection client-side only); rejecting unknown security-relevant
  fields follows the precedent of RFC 9396 §5.
- **SEC-H-03 · P1 — Assist activation is incompletely linked to actual
  processing permission.** §0 requires three concurrent conditions
  (Connected-Assist profile + Principal's active opt-in + an active Assist
  grant covering the operation), but §3 rules emphasize opt-in only and
  §6.5.2 allows embedding permission as a separate setting. Attack: a
  one-time summarization approval plus an account-level Assist setting lets a
  background job create embeddings or persist summaries. **Direction:** a
  condition table — server summarization/classification/search requires
  profile + opt-in + operation-scoped assist grant; embedding creation
  additionally requires `embedding_allowed=true` in the same grant;
  derivative retention requires `persistent=true` plus a retention deadline;
  reuse in later runs requires `future=true`; training/fine-tuning requires
  explicit `training=true`; disclosure to an independent recipient requires
  explicit `share`; all conditions must hold at request acceptance, work
  start, disclosure, and persistence; opt-in withdrawal must affect queued
  and running work.
- **SEC-H-04 · P1 — Principal-only modification rights are
  inconsistent.** §0 restricts `add`/`update`/`forget`, profile changes, and
  grant issuance to the Principal, yet §3.1 authenticates all operations as
  Principal-or-grant and §8.5 contains a test where Assist writes new
  records. Attack: an agent reading instructions from a poisoned external
  document modifies or deletes memories, or acts as Principal through a
  delegated user session. **Direction:** separate the Principal
  authentication path from the agent delegation path; explicitly reject
  modification via read/process grants; treat Assist-created memories as
  pending approval, confirmed only with Principal authority; do not recognize
  direct edits in external storage as AMS changes until verified.
- **SEC-H-05 · P1 — `ExposureEvent` insufficiently handles transmission and
  recording failures.** §0 requires a durable attempt record before
  disclosure, but §5.7 describes pre-recording and result recording as MAY;
  the schema lacks a mandatory identifier linking attempt and result and
  rules for recovering incomplete records. Attack: a process dies right after
  delivering a memory to an external recipient, so the user's disclosure
  history misses the actual disclosure. **Direction:** normative state
  transition — authorization check → durable attempt record →
  disclosure/processing → `disclosed`/`processed`/`failed`/`unknown`;
  mandatory `attempt_id` linkage; refuse disclosure when pre-recording fails;
  keep `unknown` when transmission completion cannot be confirmed; recover
  incomplete attempts on restart; never use `authorized` as proof of
  completed disclosure; append outcomes as follow-up events instead of
  mutating existing events; allow user-controlled encryption of Sealed audit
  records; add tests for record-store failure, crash right after
  transmission, duplicate retry, and lost result responses.
- **SEC-H-06 · P1 — Deletion and revocation state can re-emerge during
  retry and import.** §3.1 requires returning the original result for
  identical requests for at least 24 hours, and §0's exception (re-verify
  deletion and current permission) is not reflected in the detailed rules;
  the export format lacks a mandatory structure proving the freshness of
  revocation and deletion state. Attack: a pre-deletion response cache or old
  export document is restored, re-exposing a deleted memory or interpreting a
  past grant as active. **Direction:** separate duplicate-write prevention
  from returning past response content; check current permission, tombstone,
  and expiry state before serving cached responses; preserve version
  information enabling deletion/revocation ordering verification; imported
  grants always start inactive; never auto-activate restored data whose
  latest deletion state cannot be confirmed; specify origin authentication
  and integrity verification for import documents. *Related: STO-11, FGT-04,
  FGT-05, FGT-10; overlaps fixed P0 items on idempotent resurrection and
  export import.*
- **SEC-H-07 · P1 — Protection scope is unclear in key recovery and profile
  transitions.** §6.9 appropriately prohibits operator-only recovery in
  Sealed, but §6.7 allows explicitly approved key-permission transfer and
  §6.9 allows operator-assisted recovery across Connected. Attack:
  transitioning one record to Assist grants key permissions shared by
  multiple Sealed records, or backup-retained recoverable keys undermine
  cryptographic-deletion claims. **Direction:** prohibit operator-only
  content recovery in Sealed and Share; re-encrypt only the target records
  client-side on profile change; prohibit transfers of common root keys or
  key permissions that decrypt other records; separate key access by tenant,
  profile, and purpose; add recovery-device registration, key rotation,
  revocation/disposal, and backup restoration to test targets; recommend
  independently disposable data keys where individual deletion is needed;
  when switching Assist→Sealed, give users a list of residual plaintext
  copies and separate deletion options.
- **SEC-H-08 · P1 — External storage bindings insufficiently cover access
  paths outside AMS.** §10 allows external stores as the source of truth but
  lacks requirements for paths that bypass AMS: shared links exposing Assist
  plaintext with no `ExposureEvent`, deleted memories restored from file
  history or trash, sync rolling records and separate state files to
  different points, provider search/preview retaining sensitive data.
  §10.1's mandatory state list also omits the authoritative storage location
  for grant, revocation, consumption state, and consent evidence.
  **Direction:** verify guarantee grades against added criteria — `full`:
  prove permission/audit/deletion/recovery consistency across all declared
  access paths and auxiliary stores; `partial`: machine-readable split of
  guaranteed vs non-guaranteed operations; `best-effort`: declare
  non-guaranteed behavior and refuse operations that cannot meet
  security-mandatory conditions; declare the source store's direct-read,
  share, versioning, trash, and backup boundaries; verify integrity and
  freshness of auxiliary state files; block access when data/state
  consistency cannot be confirmed; publish the guarantee grade per profile,
  operation, and storage location; report `unverified` when provider-
  controlled backup deletion cannot be confirmed. `best-effort` cannot relax
  §0; a binding unable to pre-record exposure must refuse disclosure; a
  store-level `full` declaration alone claims no profile conformance.
  *Related: STO-09, STO-16, ADP-P2-2.*

### P2

- **SEC-M-01 · P2 — Metadata can leak sensitive inferences even under
  encryption.** `namespace` reveals interest areas (health, finance, secret
  projects); `actor_id`/`client_id` reveal services and relationships;
  `observed_at`/`effective_at` reveal activity patterns; `lineage_id`/
  `version` reveal modification frequency; `blind_tokens` reveal repeated and
  co-occurring attributes; `recipient_id`/`purpose` reveal sharing
  relationships; ciphertext length hints at memory size and type.
  **Direction:** apply a server-visible field allowlist to Sealed and Share;
  strengthen namespace opaqueness from SHOULD to MUST; encrypt detailed
  provenance and evidence references; separate blind-token keys per tenant
  and purpose; declare identity/frequency/access-pattern leakage as residual
  risk; minimize audit-record purposes and identifiers (RFC 6973 §6.1 data
  minimization). *Related: STO-12.*
- **SEC-M-02 · P2 — `get` and `explain` can reveal the existence of
  unauthorized records.** `include_lineage_summary` returns identifiers,
  states, and creation times of non-deleted revisions, and the rule to check
  each revision's permission separately is unclear. Attack: a recipient with
  read permission on only the current revision learns the existence,
  modification times, and disclosure history of earlier revisions.
  **Direction:** permission-check each lineage revision and audit event
  individually; exclude unauthorized results from counts, pagination info,
  and error details; allow the full disclosure history in `explain` to the
  Principal only by default; make responses for unauthorized records
  indistinguishable from nonexistent records. *Related: RET-P1-4,
  ADP-P1-5.*
- **SEC-M-03 · P2 — Web client and plugin supply-chain risk remains.** §6.8
  correctly acknowledges that an operator can replace web client code, but
  independently verifiable deployment is recommendation-level and plugin
  signing is optional. Attack: a modified web client or plugin accesses
  plaintext in the user's decryption environment while server encryption
  tests still pass. **Direction:** apply changeable-client trust assumptions
  to Share as well; make origin and integrity verification mandatory for
  plugins with keystore access; restrict key-material export and provide only
  the needed crypto operations; let the host independently enforce network
  destinations and permissions; state client-code tamper protection in
  conformance claims.
- **SEC-M-04 · P2 — Conformance tests and normative terminology
  mismatch.** Deletion results use `unverified` (§4.8) vs `unknown`/
  `unconfirmed` (§8, §9); §8.4's Share test can be misread as allowing Share
  processing with a separate Assist grant; field-level permission is used in
  §5/§8.6 though excluded by §0; plugin refusal is SHOULD in §9.3 but
  independently required by the §8.7 test; several §0 security decisions are
  written without RFC 2119 normative words; no dedicated tests verify §10
  guarantee grades. **Direction:** assign a unique requirement ID to every
  security rule and link normative clause ↔ JSON schema ↔ example ↔ test.
  *Related: STO-17, FGT-07, ADP-P1-5.*

## D. Forget and portability (FGT)

### P1

- **FGT-04 · P1 — Tombstone required fields, portable format, and disposal
  conditions are incomplete.** §4.4 requires sufficient deletion-state
  retention as MUST, but tombstone fields are only SHOULD, and §7.1
  re-expresses them as an ambiguous `deleted` field; `deleted_at`,
  `deletion_version`, `request_id`, and deletion-history origin are missing
  from §7.1, and GC conditions do not explicitly include old-export
  re-import risk. **Direction:** define a separate tombstone schema
  (`schema_version`, `source_store_id`, `record_id`, `lineage_id`,
  `deleted_at`, `deletion_version`, `request_id`); promote required
  identifiers and ordering information to MUST; prohibit `payload`,
  `sealed_payload`, `content_hash`, `blind_tokens`, and sensitive provenance
  in tombstones; deletion always wins on the same record ID — never reactivate
  by naive timestamp comparison; dispose of individual tombstones only when
  all supported restore/sync/re-import paths are proven safe or equivalent
  deletion state is maintained; verify origin and Principal authority before
  applying imported tombstones (arbitrary import documents must not be able
  to delete existing data). *Related: STO-11, SEC-H-06, FGT-05.*
- **FGT-05 · P1 — Import's deletion-first merge procedure and atomicity are
  undefined.** §7.2 requires schema validation and meaning preservation but
  not the processing order for deletion-state conflicts; importing records
  before applying tombstones opens a window for search, embedding generation,
  and external disclosure. **Direction:** normative order — (1) verify
  Principal authority, origin, schema, and integrity; (2) stage import data
  in a private temporary area; (3) merge local deletion state with verified
  external tombstones and revocations; (4) exclude deletion targets and
  related derivatives or propagate deletion to existing data; (5) set all
  imported grants inactive; (6) generate a loss report and obtain required
  approvals; (7) re-verify deletion state immediately before commit and
  publish atomically; prohibit imports that bypass existing tombstones via
  auto-issued new IDs (distinguish from an explicitly approved new `add`
  under §4.4). *Related: STO-11, SEC-H-06, FGT-06.*
- **FGT-06 · P1 — The loss report insufficiently controls imports that lose
  deletion safety.** §7.4 has no standard error types for deletion and
  permission revocation; §7.3 permits reporting when derivation relations
  cannot be preserved; §7.4 makes confirmation of erroneous imports SHOULD;
  §7.5 requires ignoring unknown same-major fields — deletion-critical
  unsupported information risks being treated as generic function loss.
  **Direction:** standardize reason codes with handling —
  `tombstone_unsupported` (reject the affected import),
  `deletion_state_unavailable` (activation prohibited), `stale_record_blocked`
  (exclude the record), `revocation_state_missing` (grant activation
  prohibited), `derivation_links_lost` (quarantine derived records),
  `identity_mapping_ambiguous` (reject the merge),
  `deletion_guarantee_weakened` (declare the downgrade and re-verify mandatory
  conditions); add `tombstone`/`revocation`/`deletion_state` element types;
  add a `blocking` or `import_action` field declaring whether the import may
  proceed; deletion-safety violations must not be overridable by user
  confirmation alone; handle deletion-related mandatory features as
  `must-understand` in version negotiation; provide the loss report before
  actual disclosure and return an empty report even when there is no loss.
  Reporting a loss must never waive the no-resurrection obligation.
- **FGT-07 · P1 — Deletion propagation reports and conformance tests use
  different status values.** Directly observed: §4.8 uses `unverified`;
  `AMS-CORE-FORGET-001/002` use `unconfirmed`; `AMS-PLUGIN-004` and §9.5 use
  `unknown`/`unconfirmed`; §4.8 requires per-category reporting while tests
  and plugins require per-artifact reporting. **Direction:** unify the
  unconfirmed deletion-result state to §4.8's `unverified`; keep `unknown`
  distinct for §5 `ExposureEvent` results; define `artifact_id` or a
  verifiable set identifier, `holder`, `disposition`, `reason_code` for
  individual targets; apply §4.8.1 aggregation rules uniformly to all plugins
  and tests; define when `invalidated` transitions to final deletion —
  §4.3 requires only cache invalidation, but §4.8 blocks `completed` while
  `invalidated` remains, so the final cache-removal condition must be
  clarified. *Related: STO-17, SEC-M-04, ADP-P1-5.*
- **FGT-08 · P1 — `forget` is ambiguous between single-version deletion and
  whole-logical-memory deletion.** `forget` is specified around a single
  `MemoryRecord` with no request format for lineage-wide deletion; after
  `forget(R3)` in R1→R2→R3, R1 and R2 remain readable by their IDs, so the
  user's expectation of forgetting the whole memory diverges from the actual
  deletion scope. **Direction:** an explicit `scope` field (`revision` vs
  `lineage`); lineage deletion propagates to all prior versions and related
  derivatives; prohibit auto-activating earlier versions to replace a deleted
  latest version; show the deletion scope and remaining prior versions in the
  propagation report.

### P2

- **FGT-09 · P2 — The export schema cannot fully reconstruct the original
  `MemoryRecord`.** No normative mapping exists between §7.1's
  `vault_id`/`profile`/`revision`/`cipher_suite` and §2.2's fields, and the
  preservation of `lineage_id`, `owner_id`, `nonce`, `aad_fields`,
  `supersedes` is unclear — affecting ciphertext portability, deletion-target
  identity judgment, and version-history recovery. **Direction:** publish a
  formal export JSON Schema and field mapping table; define `MemoryRecord`
  and `Tombstone` as distinct types; make preservation of original identifiers
  and encryption metadata mandatory when transferring ciphertext as-is.
  *Related: STO-11; overlaps fixed P0 items on export restoration — verify
  the fixes cover field-level mapping and digest scope.*
- **FGT-10 · P2 — Idempotent retry rules do not clearly define post-deletion
  responses.** §3.1 requires returning the original result for identical
  requests, and original `add`/`update` results contain the record body; §0.5
  already prohibits re-returning deleted bodies, but the alternative response
  is undefined. **Direction:** specify that post-deletion retries create no
  new record, return no past body, and return `NOT_FOUND` or a standard
  content-free retry result. *Related: SEC-H-06; overlaps a fixed P0 item on
  idempotent resurrection.*

## E. Adoption, conformance, and governance (ADP)

### P1

- **ADP-P1-1 · P1 — The MCP boundary is appropriate but the binding contract
  is incomplete.** Keeping AMS transport-independent is right, but the
  binding leaves `ams.` reserved too broadly, the supported MCP version
  unspecified, `inputSchema`/`outputSchema`/`structuredContent` mapping
  undefined, JSON-RPC errors and AMS business errors unseparated, tool
  annotations (`readOnlyHint`/`destructiveHint`) confused with actual
  permission checks, and non-MCP bindings subject to MCP tests. The current
  MCP specification (2026-07-28) has also removed protocol sessions and the
  `initialize` handshake in favor of per-request `_meta`. **Direction:**
  split §9 into separate specifications — `AMS MCP Binding v0.1` and
  `AMS Plugin Manifest v0.1`; limit `ams.` reservation to AMS-internal
  naming; declare the supported MCP revision and a binding compatibility
  table; define the schema mapping; carry AMS errors as `isError: true` with
  a structured AMS error, separate from JSON-RPC errors; keep annotations
  distinct from permission enforcement; split `AMS-PLUGIN-*` and `AMS-MCP-*`
  test suites; limit §9.6 session-start negotiation to the logical
  host–plugin contract and support per-request verification with explicit
  state identifiers for remote MCP bindings; if the binding evolves into a
  standardized MCP extension, apply the formal extension identifier rules;
  AMS Core conformance must not require any specific plugin installation. *This includes the open question
  of whether Section 9 should leave the core spec.*
- **ADP-P1-2 · P1 — Version negotiation rules contradict each other.** Seven
  version targets exist (spec `v0.1`, record schema `ams.record/0.1`, export
  `ams_version`, plugin supported range, plugin `version`, MCP
  `binding_version`, test `suite_version`) with no selection algorithm; a
  host at `0.2.0` with a plugin range `>=0.1.0 <0.2.0` is rejected by §9.2
  but loaded by §9.7; SemVer defines `0.y.z` as initial development, so
  compatibility between `0.1` and `0.2` cannot be assumed. **Direction:**
  before v1.0, fix `0.MINOR` as the compatibility unit; adopt a decision
  table (`0.1.0`↔`0.1.3` allowed when declared ranges overlap; `0.1.x`↔
  `0.2.x` rejected without explicit mutual support; `1.2.x`↔`1.4.x` requires
  supported-range and required-feature intersection; `1.x`↔`2.x` rejected
  without a common supported version; unsupported optional general fields
  ignored or preserved; unsupported permission/security restrictions
  rejected); fix the negotiation algorithm — intersect supported spec version
  ranges, return `VERSION_INCOMPATIBLE` if empty, select the highest common
  stable version, verify the record/export/binding compatibility table,
  reject missing required features, and state the selected version and
  features in the response; a feature-intersection computation that weakens
  permission requirements or deletion guarantees must always fail.
- **ADP-P1-3 · P1 — No machine-readable normative schemas.** §7.2 and §9.2
  require schema validation as MUST, but no schema files exist in the
  repository, CI checks only manifest JSON syntax, and the reference manifest
  lacks the `id`, `ams_version`, `entry`, `mcp`, `permissions` that §9.2
  requires. **Direction:** ship JSON Schema 2020-12 artifacts with the spec —
  `memory-record`, `disclosure-grant`, `exposure-event`,
  `propagation-report`, `export`, `loss-report`, `plugin-manifest`, `error`
  schemas plus per-operation schemas (`add`, `search`, `get`, `update`,
  `forget`, `explain`); `forget` and `explain` currently lack structured
  request/response contracts — every operation must specify input, output,
  errors, permissions, idempotency, and state transitions together; all spec
  JSON examples must pass schema and semantic validation in CI. *Related:
  STO-14.*
- **ADP-P1-4 · P1 — Byte-level rules needed for ciphertext interoperability
  are missing.** §0 requires key-level nonce uniqueness while §2.2 states
  `(key_id, record_id)` scope; `aad_fields` names fields without a
  serialization method; algorithm names and encoding rules are inconsistent;
  in Sealed `update` it is unclear who assigns the new `record_id` and when;
  the reference `crypto.mjs` uses only `ams:${recordId}` as AAD, not the
  five-field binding §2.2 requires. **Direction:** unify to key-level nonce
  uniqueness (RFC 5116); fix the authenticated fields, their order, JSON
  serialization, UTF-8 encoding, and Base64url padding rules; specify the
  minimum algorithm profile all ciphertext implementations must support in
  v0.1; secure the new revision ID before encryption in `add` and `update`;
  publish test vectors for successful decryption and for rejection of wrong
  owner/version/profile. *Related: SEC-H-01; overlaps fixed P0 storage items
  on nonce and AAD — this agenda covers the remaining byte-level
  serialization and test-vector scope.*
- **ADP-P1-5 · P1 — Terminology and error codes are not unified.** Mixed
  spellings (`connected_share`/`connected-share`, `profile`/`service_level`,
  `id`/`record_id`, `version`/`revision`, `scope`/`namespace`/`vault_id`,
  `NOT_FOUND`/`not_found`, `unconfirmed`/`unverified`,
  `Principal`/`customer`/`user`/`grantor`); §2.4 requires
  `CONFLICT_STALE_VERSION` for updating deleted or expired records while
  §3.5 requires `INVALID_STATE`; §8.2's existence-hiding tests need a
  concrete error mapping table to be executable. **Direction:** add a central
  Error Registry defining, per error, occurrence conditions, retryability,
  externally exposable fields, and the response to unauthorized callers;
  recommend an identical external response for unauthorized lookups as for
  nonexistent records, with detailed state errors only to the owner.
  *Related: SEC-M-02, SEC-M-04, STO-13, STO-17, FGT-07.*
- **ADP-P1-6 · P1 — The deterministic-search promise cannot be tested.**
  `lexical_query` allows case-insensitive substring OR tokenized search with
  different results; undefined are Unicode normalization and case handling,
  empty `tags_any`/`tags_all` arrays, `namespace_prefix` boundaries,
  multi-filter combination, cursor meaning when add/delete/revocation occurs
  mid-pagination, and unsupported-filter handling when searching multiple
  profiles at once. **Direction:** limit core deterministic search to exact
  metadata filters and explicit ordering; if content search is offered,
  define a standardized minimum string-match method or a separate optional
  capability; bind the cursor to the original query and permission scope;
  re-verify current permission and deletion state before each page return.
  *Related: RET-P1-2, RET-P1-3.*
- **ADP-P1-7 · P1 — The conformance claim unit is unclear.** Conformance
  targets are mixed across Store, Client, Plugin, Host, Storage Binding, and
  the whole deployment system; Sealed's no-decryption guarantee depends on
  the deployment configuration including client and server; MCP tool
  compatibility is testable only on the adapter; §6.5.2 defines embeddings as
  optional yet some §8.5 mandatory tests presume embeddings exist.
  **Direction:** separate conformance claims along axes — test target
  (Store/Client/Plugin/Deployment), profile (Sealed/Connected-Share/
  Connected-Assist), binding (MCP/Local/HTTP), optional features
  (Embeddings/Web Client/Recovery), evidence type (public API test/internal
  inspection/independent audit); distinguish results `PASS`/`FAIL`/
  `NOT_APPLICABLE`/`NOT_TESTED` — `NOT_TESTED` on a mandatory test permits no
  conformance claim; keep §10.2's `full`/`partial`/`best-effort` as storage
  capability declarations tied to tests, so a self-declared `full` alone
  gains no profile conformance. *Related: STO-16.*
- **ADP-P1-8 · P1 — Gap between the foundation-transfer intent and the actual
  decision-making structure.** The repo already has GOVERNANCE.md (public
  RFC-style proposals, contribution-based maintainership), CONTRIBUTING.md
  (DCO), draft Apache-2.0, a review issue template, and CI; but a dedicated
  specification IP policy is pending, and governance lacks a concrete final
  decision-maker, voting method, conflict-of-interest handling, maintainer
  replacement, and a spec-change approval procedure. AAIF Sandbox review
  (Linux Foundation, as of 2026-12) requires a permissive license with a
  clear spec IP policy, a working implementation matching the norm, active
  maintainers, a 1–2 page project description, a transferable asset list, an
  LF technical charter, and Technical Committee plus Governing Board
  approval, submitted through the AAIF project proposals process.
  **Direction:** prepare toward AAIF Sandbox while fixing the
  spec-specific IP policy first; add `CHARTER.md` (scope, neutrality,
  decision authority), expand `GOVERNANCE.md` (appointment/removal, quorum,
  voting on consensus failure, appeals), `MAINTAINERS.md`, `IP-POLICY.md`
  (copyright, patent, royalty-free implementation rights), `PROCESS.md`
  (change proposal, public review, approval, retirement), `SECURITY.md`,
  `CONFORMANCE.md` (test management, result publication, conformance marking
  and appeals), `TRADEMARK.md`; DCO confirms contribution permission but
  patent handling for spec implementation and standardization decision
  procedures need separate policies; consider LF Community Specifications and
  possibly the Joint Development Foundation path; confirm the final license
  and charter combination with the LF.

### P2

- **ADP-P2-1 · P2 — The §0 priority clause must not remain in the final
  spec.** §0 is useful for consolidating the current draft, but in the final
  spec each decision must be reflected directly in body clauses and tests.
  **Direction:** move §0's ten decisions into the relevant normative clauses;
  preserve decision history in a separate `DECISIONS.md`; delete the editing
  work memos in the draft; unify RFC 2119/RFC 8174 application wording;
  assign stable Requirement IDs to every normative clause.
- **ADP-P2-2 · P2 — The SSOT binding adoption path is unclear.** §10's
  external storage support is an adoption advantage (existing Notion,
  Obsidian, Google Drive-based systems could adopt AMS), but it must be clear
  what compatibility a binding can claim when it cannot provide atomic
  revision update, direct-edit detection, deletion propagation, and
  pre-exposure recording. **Direction:** tiered marking — export/import only
  → "AMS Portability Compatible"; partial operations and storage mapping →
  "AMS Storage Binding — Partial"; passing a specific profile's mandatory
  tests → "AMS-Sealed Conformant" etc.; passing only MCP binding tests →
  "AMS MCP Binding Compatible" — encouraging partial adoption while reducing
  misunderstanding of full security guarantees. *Related: STO-09, STO-16,
  SEC-H-08.*

## F. Principal generalization and organizational memory (ORG)

The following open issues arise from the Section 12 Principal generalization
and organizational memory extension (`individual` / `organization` unified
Principals, OU-scoped Google Workspace-style administration, Org Master Keys
and M-of-N recovery, `retention_class`, `conflict_pending` legal-hold
resolution, Dual-Plane Audit Logging, and the Section 12.8 Organizational
Policy Framework) and should be resolved before finalizing organizational
conformance.

### P1

- **ORG-P1-1 · P1 — `retention_class` is outside `ams.aad/0.1` in v0.1.**
  To preserve backward compatibility with the 12-field `ams.aad/0.1` payload
  AAD test vectors, `MemoryRecord.retention_class` sits outside payload AAD
  and relies on Store immutability plus Plane 1 Governance Audit. A
  compromised or misconfigured Store could alter `retention_class` (for
  example, downgrading `"regulated"` to `"ephemeral"` or forging a retention
  lock) without causing client AEAD decryption to fail. **Direction:**
  decide whether to introduce `ams.aad/0.2` binding `retention_class` (and
  optionally `owner_type`) into payload AAD, or define a detached signed
  governance attestation covering retention classification and `LegalHold`
  state, while clarifying how post-creation retention reclassification works
  without mutating committed ciphertext. *Related: SEC-H-01, STO-14,
  ADP-P1-4.*
- **ORG-P1-2 · P1 — OU-level key partitioning vs Org-wide KEK offboarding
  blast radius.** Under a single org-wide Organization Master Key, any
  unverified or unmanaged-BYOD employee departure triggers Section 11.6
  compromise remediation (DEK replacement + payload re-encryption) across
  the entire organization's Sealed/Share corpus, which may be operationally
  prohibitive at enterprise scale. Partitioning Org KEKs per OU or namespace
  reduces blast radius, but transferring a member or record between OUs
  then requires key migration or re-wrapping and complicates cross-OU
  client search. **Direction:** specify a normative KEK-partitioning
  profile (org-wide vs OU-scoped vs namespace-scoped KEKs), define
  transition semantics when a record or member moves across OUs, and define
  objective attestation criteria distinguishing "verified clean device wipe"
  (Section 11.4 re-wrap) from unverified departure (Section 11.6 full
  re-encryption). *Related: SEC-H-07.*
- **ORG-P1-3 · P1 — IdP / SSO / SCIM trust boundary vs operator-blindness
  in Sealed and Share.** Immediate offboarding (`revoke_membership`) and
  RBAC enforcement typically integrate with enterprise identity providers
  (Google Workspace, Okta, Entra ID). If the Store unilaterally trusts IdP
  or SCIM webhooks to enroll new `device` or `org_recovery_share` key slots,
  a compromised IdP directory sync or rogue Store could inject a shadow
  member or custodian slot to obtain the Org KEK. **Direction:** separate
  directory-driven **revocation/suspension** (which SHOULD fire immediately
  from IdP/SCIM events) from cryptographic **key-slot admission** (which
  MUST require out-of-band cryptographic signing or transparency-logged
  approval from an already-enrolled `super_admin` or `security_key_admin`
  client, analogous to Section 6.4.1 key pinning). *Related: SEC-H-07,
  SEC-M-03.*
- **ORG-P1-4 · P1 — `conflict_pending` edge cases: mixed-source derived
  records, review SLAs, gag orders, and plugin synchronization.**
  Section 12.6 defines `conflict_pending` for Legal Hold vs `forget`, but
  several operational boundaries remain open: (a) a single derived artifact
  `D1` derived from source `A` (under active `LegalHold`) and source `B`
  (subject to a mandatory erasure request with no hold); (b) review SLA
  timeouts or escalation when a `conflict_review_id` remains unresolved
  indefinitely; (c) behavior under a lawful non-disclosure / gag order
  forbidding informing the requester of an active hold; and (d) updating
  `plugin/reference/ams.mjs` (`FORGET_DISPOSITIONS`, `FORGET_STATUSES`) and
  conformance harness to stay 100% synchronized with the updated
  Section 4.8 vocabulary (Section 0.10). **Direction:** specify split/quarantine
  handling for mixed held/unheld derived inputs, optional SLA metadata on
  `conflict_review_id`, explicit Section 8.10 conformance-claim disclosure
  for legal compulsion, and lockstep updates to the reference plugin and
  JSON Schemas. *Related: FGT-07, SEC-M-04, ADP-P1-3.*
- **ORG-P1-5 · P1 — Cross-organization `ShareDelivery` ingress key
  lifecycle.** Section 12.2.3 reuses Section 5.2 `DisclosureGrant` and
  Section 6.4 `ShareDelivery` with `recipient_id = org_B`. Unlike an
  individual's single device key, `org_B` has many members and devices:
  how `org_B`'s pinned share ingress private key (`recipient_key_id`,
  `recipient_key_version`) is held, wrapped under `org_B`'s Org/OU KEK,
  rotated when an `org_B` member departs, and communicated to `org_A`
  without introducing Store-side key custody is not yet normatively
  specified. **Direction:** define a standard organizational share-ingress
  keypair wrapping pattern (sealed under `org_B`'s `connected_share` Org
  KEK) and authenticated key-continuity notification across organizations.
- **ORG-P1-6 · P1 — Client/host PEP enforcement boundary and bypass risk
  for Write Policy session taint labels.** Section 12.8.3 attaches sticky
  `SessionTaintLabel` values when a session reads `organization`-owned
  memory and enforces `deny`, `require_approval`, or `audit_only` on
  subsequent writes to an `individual` Principal's vault. However, if a
  user runs an untrusted/BYOD client or a non-conforming agent host that
  drops taint metadata, a separate personal Store cannot independently
  observe that the session read org memory. Multi-agent/subagent delegation
  chains also create edge cases around transitive taint propagation and
  authorized declassification. **Direction:** define a verifiable PEP
  attestation handshake (`taint_enforcing_client_required` /
  `require_pep_attestation`) so orgs requiring `deny` or `require_approval`
  refuse releasing org memory to unattested clients; specify transitive
  taint propagation across subagent `execution_id` chains and formal
  conditions for clean-context reset vs audited declassification.
  *Related: SEC-M-03, ORG-P2-2.*
- **ORG-P1-7 · P1 — Signal trust and spoofing model for Access Policy
  predicates across transport-independent bindings.** Section 12.8.2
  integrates `ip_allowlist`, `vpn_required`, and `device_conditions` into
  Section 5.4 grant evaluation, while AMS Core is transport-independent
  (Section 1.2). Without a normative provenance contract for network and
  device signals, reverse proxies, NAT/CGNAT, spoofed `X-Forwarded-For`
  headers, or self-asserted client posture claims can bypass Access Policy
  or cause inconsistent denials across HTTP, MCP, and local bindings.
  **Direction:** define a binding-supplied `VerifiedRequestContext`
  contract separating transport-verified peer/VPN gateway attributes from
  cryptographically attested device posture (MDM/TPM/enrolled `KeySlot`
  proof), require fail-closed denial on unverified self-asserted claims,
  and document per-binding attestation profiles in the binding specs.
  *Related: ADP-P1-1, SEC-H-08, ORG-P1-3.*
- **ORG-P1-8 · P1 — Cross-principal privacy tension in Logging Policy
  read-to-write correlation.** Section 12.8.5 links organizational reads
  to subsequent tainted personal-vault write attempts (`audit_only`,
  `require_approval`, or `deny`). Even with Section 12.8.5's prohibition
  on recording personal `record_id`, `namespace`, or payload metadata in
  org audit planes, timestamp/frequency correlation or misconfigured
  client telemetry could still expose personal vault activity to an
  employer, creating tension with Section 12.1 personal/org isolation and
  workplace privacy law. **Direction:** codify an explicit field allowlist
  for cross-principal tainted-write audit entries (opaque `session_id`,
  `correlation_id`, `taint_chain_ref`, `target_principal_type`,
  `write_policy_mode`, `decision` only), prohibit forwarding personal
  identifiers or content fingerprints to org SIEM sinks, and require
  explicit user-facing disclosure when a managed client participates in
  org taint logging. *Related: SEC-M-01, STO-12, ORG-P2-4.*

### P2

- **ORG-P2-1 · P2 — Machine-readable schemas, reference plugin parity, and
  optional `"AMS-Org"` conformance claim axis.** Section 12 introduces
  `Principal`, `OrgMembership`, `OrganizationalUnit`, `OrgRole`,
  `LegalHold`, `GovernanceAuditEvent`, `org_recovery_share` key slots,
  `retention_class`, and `conflict_pending`, plus new operations
  (`revoke_membership`, `place_legal_hold`, `release_legal_hold`,
  `resolve_forget_conflict`). Neither JSON Schema 2020-12 files nor
  `plugin/reference/ams.mjs` yet implement these objects or `AMS-ORG-*`
  tests. **Direction:** publish JSON Schema 2020-12 definitions for all
  Section 12 entities, align `plugin/reference/ams.mjs` with Section 4.8
  `conflict_pending`, and register `"AMS-Org"` as a distinct optional
  conformance axis under `ADP-P1-7` so individual-only implementations are
  not burdened with org RBAC while org-claiming deployments must pass
  `AMS-ORG-*`. *Related: ADP-P1-3, ADP-P1-7, STO-14.*
- **ORG-P2-2 · P2 — Multi-organization client context isolation and bulk
  org-to-org ownership transfer (M&A / divestiture).** An individual may
  simultaneously hold a personal vault and memberships in multiple
  organizations, creating risk of client-side cross-principal key or local
  search-index leakage. Likewise, Section 12.2.4 defines personal-to-org
  ownership transfer, whereas mergers, acquisitions, and subsidiary
  spin-offs require bulk `Org A → Org B` ownership transfer. **Direction:**
  specify client-side per-`owner_id` keystore/index isolation requirements
  and generalize Path B ownership transfer to batch `Org A → Org B`
  transfers with dual `super_admin` approval and client-side re-encryption.
- **ORG-P2-3 · P2 — External SSOT storage bindings (Section 10) for
  organizational vaults.** Enterprise external repositories (Google Drive
  Shared Drives, Notion Teamspaces, SharePoint) include native workspace
  admin override, native sharing links, and native eDiscovery/Vault hooks
  that can bypass AMS OU scoping, immediate offboarding cutoff, or Plane 2
  `ExposureEvent` pre-recording. **Direction:** require organizational
  Section 10 binding declarations to map native workspace admin powers,
  native eDiscovery holds, and offboarding propagation lag against
  `AMS-ORG-*`, barring `full` guarantee claims wherever native direct-read
  bypasses AMS enforcement. *Related: SEC-H-08, STO-16, ADP-P2-2.*
- **ORG-P2-4 · P2 — Dual-Plane Audit tamper-evidence format and departed
  employee PII minimization.** Section 12.7 recommends hash-chaining
  (`prev_event_hash`) or WORM storage for Plane 1 Governance Audit logs
  but does not yet fix an interoperable cryptographic log format or resolve
  tensions between long-term regulatory audit retention and departed-employee
  privacy requests (e.g., erasing personal identifiers from historical
  governance logs). **Direction:** specify canonical `JCS` hash-chain
  computation for `prev_event_hash`, require opaque pseudonymous
  `member_id` values in both audit planes (with real-name resolution kept
  strictly in an external enterprise directory), and publish retention vs
  pseudonymization guidance. *Related: SEC-M-01, STO-12.*
- **ORG-P2-5 · P2 — Distributed policy-cache staleness and multi-OU policy
  conflict determinism.** Section 12.8.1 requires strictest-wins policy
  composition and re-evaluation at admission, pagination, replay, and
  commit, but distributed edge nodes caching `OrgPolicy` bundles can serve
  stale allowlists or taint modes during propagation lag, and a member
  belonging to multiple OUs with distinct `retention` schedules can trigger
  ambiguous `min_retention_days > max_retention_days` intersections.
  **Direction:** introduce a monotonic `policy_epoch` per
  `(source_store_id, org_id)` paired with bounded fail-closed cache TTLs,
  specify deterministic multi-OU conflict detection at policy commit time
  and membership assignment time, and formalize error-code separation
  between `POLICY_DENIED`, `POLICY_TAINT_WRITE_DENIED`,
  `POLICY_RETENTION_VIOLATION`, `POLICY_FLOOR_VIOLATION`, and
  existence-hiding `NOT_FOUND`. *Related: STO-15, ADP-P1-5, ORG-P1-1.*
- **ORG-P2-6 · P2 — Machine-readable `OrgPolicy` schemas, policy
  portability, and out-of-policy exfiltration claim verification.**
  Section 12.8 introduces `OrgPolicy` (`ams.org_policy/0.1`),
  `SessionTaintLabel` (`ams.taint_label/0.1`), four core policy types plus
  reverse-DNS extensions, admin-level policy RBAC, and `AMS-ORG-POLICY-*`
  tests, none of which yet have JSON Schema 2020-12 files, export/import
  loss-report codes for unsupported policy types, or reference plugin
  support. **Direction:** publish JSON Schema 2020-12 schemas for
  `OrgPolicy` (discriminated by `policy_type`), `SessionTaintLabel`, and
  `VerifiedRequestContext`; standardize `org_policies[]` in
  `ams.export/0.1` with `blocking: true` import rejection when active
  mandatory policy types are unsupported; and add conformance-claim
  linting verifying that claims covering Section 12.8 limit guarantees to
  policy enforcement + audit recording and explicitly exclude screenshots
  and manual copying (Section 12.8.7). *Related: ADP-P1-3, ADP-P1-7,
  ORG-P2-1.*

## G. Dreaming, index injection, evaluation, and derived layouts (DRM)

The following open issues arise from the new Sections 13–16 (Dreaming
integration semantics, the session-start index injection pattern, usefulness
evaluation kept separate from conformance, and the filesystem-like derived
layout binding pattern) and should be resolved before those sections are
relied on for implementation or conformance claims.

### P1

- **DRM-P1-1 · P1 — Commit authority for recurring provider-side dreaming runs
  is undefined.** §13.8 lets an Assist pipeline execute dreaming within one
  active grant, but §0.2/§5.1 allow the service only to *propose* outputs;
  every output commit needs a Principal-authorized write, and background runs
  additionally need `future` on the grant (§13.8 rules 1–3). Whether a
  standing Principal authorization (a "dreaming policy" object: scope,
  schedule, method) can pre-authorize recurring commits without per-run
  approval — and how proposed outputs queue for approval and how `forget`
  during queuing is handled — is not specified. **Direction:** define a
  Principal-authorized dreaming policy object with bounded scope, schedule,
  and method that pre-authorizes commits, or require per-run confirmation;
  specify queue semantics and mid-queue forget handling; keep single-basis
  grant evaluation (§0.8) intact.
- **DRM-P1-2 · P1 — §6.4.2.4 vs client-committed dreaming outputs in Share.**
  The plain text of §6.4.2 item 4 ("generate, store or use … summaries,
  inference … from Share records") can be read to prohibit the Store from
  holding *any* summary derived from Share records, even client-committed
  ones, while §6.2 permits local client processing and `add` is a core
  operation in all profiles. §13.8 rule 6 therefore fails closed for now: an
  implementation MUST NOT commit dreaming outputs derived from Share records
  to a Share store until the relationship is clarified. **Direction:** confirm
  whether §6.4.2 item 4 targets only provider-generated artifacts and amend
  its wording accordingly (e.g., "provider-generated"), which would let
  §13.8 rule 6 permit Principal-committed outputs as ordinary ciphertext
  records — or keep the strict reading and scope Share dreaming outputs to
  non-Share stores; update the `AMS-SHARE-*` tests accordingly either way.
- **DRM-P1-3 · P1 — Cross-lineage merge vs the linear chain invariant;
  absorbed duplicates remain active.** §13.3 keeps merges as new-lineage
  records with `derived_from` because §2.4 permits supersession within one
  lineage only; absorbed duplicates therefore stay active until the Principal
  retires them (§13.3.4, §13.5.1), so merged knowledge coexists with its
  duplicates indefinitely and duplicate handling in search ranking is
  unspecified. **Direction:** define whether absorbed inputs should be
  batch-retired by the Principal, whether a merge may create a new
  cross-lineage link type (which would amend §2.4), and deterministic
  duplicate-handling rules in §3.3.
- **DRM-P1-4 · P1 — Index injection is a disclosure channel with
  prompt-injection amplification.** §14 injects derived content into the
  agent context at session start; §14.3.4 requires grant operation naming and
  §5.7 recording, but untrusted-content marking is only SHOULD-level,
  exposure-event semantics for context injection are undefined, and
  per-entry size/count bounds are declarative only. Record content containing
  natural-language instructions is not authority (§9.5), but injection
  increases exposure to it. **Direction:** make untrusted-content marking
  MUST-level for host bindings, define the `ExposureEvent` action vocabulary
  for injection, and set normative bounds on injected entries.

### P2

- **DRM-P2-1 · P2 — Provenance vocabulary, schema registration, and test
  coverage for Sections 13–16.** §13.6 uses `source_type: "agent_inferred"`
  plus a `payload.provenance.dreaming` extension rather than dedicated enum
  values (a `payload.provenance` row was added to §2.2 with §13); whether
  `"dreaming"` and a `"consolidation"` `supersession_reason` should join the
  §2.3 enums is open. The new objects (`index_injection` in §9.3/§14.1,
  `ams.index/0.1`, `ams.eval/0.1`, `ams.binding/0.1`) have no JSON Schema
  2020-12 definitions, the reference plugin and manifest schema do not implement
  them, and Section 8.1's test-coverage range still stops at Section 12.
  **Direction:** decide enum extension vs extension object; publish JSON
  Schemas for the new objects; update `plugin/reference/ams.mjs` and the
  manifest schema in lockstep; add `AMS-DREAM-*`/`AMS-INDEX-*` test groups and
  extend §8.1's range. *Related: ADP-P1-3, STO-14, ORG-P2-1.*
- **DRM-P2-2 · P2 — Utility evaluation claims are self-reported with no
  verification path.** §15 separates utility from conformance and mandates
  conditions disclosure, but enforcement is documentary only; nothing prevents
  unmatched-condition comparisons in marketing material. **Direction:**
  require the `ams.eval/0.1` conditions report to be published alongside any
  public claim, consider CI linting of claim artifacts, and cross-reference
  the utility-as-conformance prohibition from the §8.10 claim rules.
  *Related: ADP-P1-7.*
- **DRM-P2-3 · P2 — Filesystem layout crash consistency and filename opacity
  tension.** §16 maps records to files plus sidecars; atomic multi-file commit
  gaps force `partial` guarantee levels (related STO-09), and §2.1's
  opaque-metadata rules conflict with the human-meaningful filenames users
  expect in file-based vaults. **Direction:** define a journaled commit
  pattern for file bindings, and a filename-opacity profile for Sealed
  (opaque names with client-side local mapping) vs Assist (meaningful names
  permitted). *Related: STO-09, ADP-P2-2, STO-12.*
- **DRM-P2-4 · P2 — Session traces as dreaming inputs remain outside the
  record model.** §13.2.3 now bars provider-side trace inputs in v0.1 and
  requires disclosure for client-side use, but trace retention, authorization,
  forget coverage, and export handling are still undefined while dreaming
  outputs derive from them. **Direction:** either register traces as derived
  data with `derived_from` links to source records where applicable, or scope
  them out explicitly with disclosure requirements; define forget propagation
  from records to trace-derived outputs. *Related: FGT-07, STO-12.*

## Cross-cutting discussion threads

Several items are two or more views of the same underlying problem; reviewers
may find it productive to discuss them together:

| Thread | Items |
|---|---|
| Nonce, AAD, and ciphertext byte-level rules | SEC-H-01, ADP-P1-4 (plus fixed P0 storage items — verify coverage) |
| Deletion-state portability across export/import and retry | STO-11, SEC-H-06, FGT-04, FGT-05, FGT-06, FGT-09, FGT-10 |
| Machine-readable schemas and example verification | STO-14, STO-17, ADP-P1-3 |
| Terminology, error registry, and status-value unification | STO-13, STO-17, SEC-M-04, FGT-07, ADP-P1-5 |
| Deterministic search, snapshot pagination, read consistency | RET-P1-2, RET-P1-3, RET-P2-2, STO-15, ADP-P1-6 |
| External storage bindings and guarantee grades | STO-09, STO-16, SEC-H-08, ADP-P1-7, ADP-P2-2 |
| Metadata minimization and existence oracles | STO-12, SEC-M-01, SEC-M-02, RET-P1-4, ORG-P1-8, ORG-P2-4 |
| Client-side search, explain, and ranking contracts | RET-P1-1, RET-P1-5, RET-P2-1 |
| Organizational key custody, IdP trust, and offboarding blast radius | SEC-H-07, SEC-M-03, ORG-P1-2, ORG-P1-3, ORG-P1-5 |
| Retention classification, legal hold conflicts, and forget vocabulary | FGT-07, SEC-H-01, SEC-M-04, ORG-P1-1, ORG-P1-4, ORG-P2-5 |
| Organizational policies, taint enforcement, and access signal attestation | SEC-M-03, SEC-H-08, ADP-P1-1, ORG-P1-6, ORG-P1-7, ORG-P1-8, ORG-P2-5, ORG-P2-6 |
| Organizational schemas, conformance axes, and external workspace bindings | STO-14, SEC-H-08, ADP-P1-3, ADP-P1-7, ORG-P2-1, ORG-P2-2, ORG-P2-3, ORG-P2-6 |
| Dreaming commit authority, Share output storage, and merge semantics | DRM-P1-1, DRM-P1-2, DRM-P1-3, STO-08 |
| Index injection as a disclosure channel | DRM-P1-4, RET-P1-1, SEC-M-02 |
| Provenance vocabulary, schemas, and test coverage for Sections 13–16 | DRM-P2-1, ADP-P1-3, STO-14 |
| Utility evaluation vs conformance claims | DRM-P2-2, ADP-P1-7 |
| File-based bindings, crash consistency, and filename opacity | DRM-P2-3, STO-09, ADP-P2-2, STO-12 |
| Session traces and derived-data registration | DRM-P2-4, FGT-07, STO-12 |

Comment via GitHub Discussions or the spec-review issue template.
