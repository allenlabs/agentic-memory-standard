import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  AmsStore,
  AmsMcpAdapter,
  AmsError,
  VerifiedRecipientRegistry,
  FORGET_DISPOSITIONS,
  FORGET_STATUSES,
  RECORD_SCHEMA_VERSION,
  EXPORT_SCHEMA_VERSION,
  SHARE_DELIVERY_SUITE,
  computeContentHash,
  computeForgetStatus,
  encryptSealedRecord,
  decryptSealedRecord,
  generateShareRecipientKeyPair,
  generateShareSenderKeyPair,
  createShareDelivery,
  openShareDelivery,
  validatePluginManifest,
} from "./ams.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const MANIFEST_PATH = join(__dirname, "..", "ams-plugin.json");

const OWNER = "usr_7f9a2c41";
const PRINCIPAL = { principal_id: OWNER };
const T0 = "2026-12-27T07:40:00Z";
const T1 = "2026-12-27T07:45:00Z";
const T_FUTURE = "2027-12-27T07:45:00Z";

function makeKey(startByte = 0) {
  return Buffer.from(Array.from({ length: 32 }, (_, i) => (startByte + i) & 0xff));
}

function makeBlindRecord({
  record_id,
  lineage_id = `lin_${record_id}`,
  version = 1,
  service_level = "sealed",
  namespace = "ns_8a1f4c9d",
  supersedes = null,
  supersession_reason = undefined,
  expires_at = null,
  effective_at = T0,
  blind_tokens = undefined,
  payload = { kind: "preference", statement: "Dark mode." },
  key = makeKey(0),
  key_id = "key_01",
  nonce = undefined,
  nonceTracker = null,
}) {
  const provenance = {
    source_type: "user_explicit",
    actor_id: "actor_opaque_01",
    observed_at: effective_at ?? T0,
    ...(supersession_reason ? { supersession_reason } : {}),
  };
  const meta = {
    schema_version: RECORD_SCHEMA_VERSION,
    record_id,
    lineage_id,
    version,
    owner_id: OWNER,
    namespace,
    service_level,
    ...(effective_at !== undefined ? { effective_at } : {}),
    expires_at,
    supersedes,
    provenance,
    ...(blind_tokens !== undefined ? { blind_tokens } : {}),
  };
  return encryptSealedRecord(key, meta, payload, { key_id, nonce, nonceTracker });
}

function makeAssistRecord({
  record_id,
  lineage_id = `lin_${record_id}`,
  version = 1,
  namespace = "ns_assist",
  supersedes = null,
  supersession_reason = undefined,
  source_type = "user_explicit",
  expires_at = null,
  effective_at = T0,
  payload = { kind: "fact", statement: "Prefers direct answers.", tags: ["style"] },
}) {
  return {
    schema_version: RECORD_SCHEMA_VERSION,
    record_id,
    lineage_id,
    version,
    owner_id: OWNER,
    namespace,
    service_level: "connected_assist",
    effective_at,
    expires_at,
    supersedes,
    provenance: {
      source_type,
      actor_id: source_type === "agent_inferred" ? "svc_assist_01" : OWNER,
      observed_at: effective_at,
      ...(supersession_reason ? { supersession_reason } : {}),
    },
    payload,
    sealed_payload: null,
  };
}

function makeGrantInput({
  recipient_id = "rcp_bob",
  processor_id = undefined,
  recipient_key_id = undefined,
  recipient_key_version = undefined,
  record_ids,
  operations = ["get"],
  permissions = {},
  purpose = "test_purpose",
  expires_at = T_FUTURE,
  execution_id = "run_01",
  embedding_allowed = false,
  retention_until = undefined,
  extraConstraints = {},
  extraScope = {},
}) {
  return {
    grantor_id: OWNER,
    subject_id: OWNER,
    recipient_id,
    ...(processor_id ? { processor_id } : {}),
    ...(recipient_key_id ? { recipient_key_id } : {}),
    ...(recipient_key_version !== undefined ? { recipient_key_version } : {}),
    scope: { record_ids, membership: "snapshot", ...extraScope },
    operations,
    permissions: {
      share: false,
      assist: false,
      training: false,
      persistent: false,
      future: false,
      ...permissions,
    },
    purpose,
    expires_at,
    constraints: {
      execution_id,
      embedding_allowed,
      ...(retention_until ? { retention_until } : {}),
      ...extraConstraints,
    },
    consent_ref: "cns_01",
  };
}

function assertValidForgetReport(report) {
  for (const field of ["request_id", "record_id", "status", "requested_at", "updated_at", "results", "limitations"]) {
    assert.ok(Object.prototype.hasOwnProperty.call(report, field), `Missing report field: ${field}`);
  }
  assert.ok(FORGET_STATUSES.includes(report.status), `Invalid status: ${report.status}`);
  assert.ok(Array.isArray(report.results) && report.results.length > 0);
  assert.ok(Array.isArray(report.limitations));
  assert.ok(report.results.some(r => r.category === "primary_record"));
  for (const r of report.results) {
    assert.ok(FORGET_DISPOSITIONS.includes(r.disposition), `Invalid disposition: ${r.disposition}`);
    if (r.disposition === "deferred") {
      assert.ok(r.deadline || r.retention_policy_ref);
    }
    if (r.disposition === "failed" || r.disposition === "unverified") {
      assert.ok(r.reason_code);
    }
    if (r.artifacts) {
      for (const a of r.artifacts) {
        assert.equal(a.disposition, r.disposition);
      }
    }
  }
}

// --- Section 2.5 & Section 3 Reproducible Cryptographic Test Vectors ---

test("SPEC §2.5 & §3.2 reproducible AES-256-GCM AAD and content_hash test vectors", () => {
  const key01 = makeKey(0x00);
  const key02 = makeKey(0x20);

  // §3.2 Connected-Share v1
  const shareV1 = makeBlindRecord({
    record_id: "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    lineage_id: "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    version: 1,
    service_level: "connected_share",
    namespace: "ns_8a1f4c9d",
    effective_at: "2026-12-27T07:40:00Z",
    expires_at: null,
    supersedes: null,
    payload: { kind: "preference", statement: "Window seat." },
    key: key01,
    key_id: "key_01",
    nonce: "AAAAAAAAAAAAAAAB",
  });
  assert.equal(
    shareV1.sealed_payload.ciphertext,
    "bvTUlSqQEiQsXiNcisNIknv8eXZIkCfwEnRmtENeB3wAtDCYRkjrS3mspmAYyiVOX4Rzg6Xk2CEDBJCQiW9xhg",
  );
  assert.equal(
    computeContentHash(shareV1),
    "sha256:8a9ca1cc960154b27477816c32f9666884674de9e046f335e449a4120047bca7",
  );
  assert.deepEqual(decryptSealedRecord(key01, shareV1), { kind: "preference", statement: "Window seat." });

  // §2.5 Example 1 Connected-Share v2
  const shareV2 = makeBlindRecord({
    record_id: "rec_01JFR9K8V2X7M4N6P8Q0R2S4T6",
    lineage_id: "lin_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    version: 2,
    service_level: "connected_share",
    namespace: "ns_8a1f4c9d",
    effective_at: "2026-12-27T07:44:12Z",
    expires_at: null,
    supersedes: "rec_01JFQ2A1B3C5D7E9F1G3H5J7K9",
    supersession_reason: "correction",
    payload: { kind: "preference", statement: "Aisle seat." },
    key: key01,
    key_id: "key_01",
    nonce: "AAAAAAAAAAAAAAAC",
  });
  assert.equal(
    shareV2.sealed_payload.ciphertext,
    "slNFFNov-OubfU50ESSZ6eh0UPLCi3zb7wk3VxS1L6beAbimVQ1NxGqug0S8QedvDNVCcjvgKfuc5aTZpDC-",
  );
  assert.equal(
    computeContentHash(shareV2),
    "sha256:350a24bc81b14ced7c723f54f424400cd670a91a292d9e4edf2f4761f370b0e2",
  );
  assert.deepEqual(decryptSealedRecord(key01, shareV2), { kind: "preference", statement: "Aisle seat." });

  // §2.5 Example 2 Sealed v1
  const sealedV1 = makeBlindRecord({
    record_id: "rec_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
    lineage_id: "lin_01JFR9P4W9Y2Z5A8B1C4D7E0F3",
    version: 1,
    service_level: "sealed",
    namespace: "ns_hmac_8a1f4c9d",
    effective_at: "2026-12-27T07:46:05Z",
    expires_at: "2027-12-27T07:46:10Z",
    supersedes: null,
    blind_tokens: [
      "bt:v1:K8mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9",
      "bt:v1:H2jL5nP8qR1sT4uV7wX0yZ3aB6cD9eF2",
    ],
    payload: { kind: "preference", statement: "Dark mode." },
    key: key02,
    key_id: "key_02",
    nonce: "AAAAAAAAAAAAAAAB",
  });
  assert.equal(
    sealedV1.sealed_payload.ciphertext,
    "cMkD1he-bZxitudEty82RmzRIKzmQGUGcSBSBSIKkr__hvAJB_HIvfxNlbW-FByM-ByKbvKOL2bsCPNIVKo",
  );
  assert.equal(
    computeContentHash(sealedV1),
    "sha256:1bf20b98af67298fb09aa269a347e38f9600e70e70d51811fa8d331a7ae9ca4b",
  );
  assert.deepEqual(decryptSealedRecord(key02, sealedV1), { kind: "preference", statement: "Dark mode." });
});

// --- Section 8.2 Core Conformance Tests ---

test("AMS-CORE-ADD-001: add/get/search integrity, provenance, reject reused IDs and lifecycle fields", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(1);
  const recInput = makeBlindRecord({
    record_id: "rec_01",
    lineage_id: "lin_01",
    service_level: "sealed",
    blind_tokens: ["bt:v1:tokenA"],
    payload: { kind: "fact", statement: "Allen prefers direct answers." },
    key,
  });

  const { record } = store.add(PRINCIPAL, { record: recInput });
  assert.equal(record.status, "active");
  assert.equal(record.superseded_by, null);
  assert.equal(record.payload, null);
  assert.equal(record.content_hash, computeContentHash(recInput));
  assert.equal(record.provenance.source_type, "user_explicit");

  const got = store.get(PRINCIPAL, { record_id: "rec_01" });
  assert.deepEqual(decryptSealedRecord(key, got.record), {
    kind: "fact",
    statement: "Allen prefers direct answers.",
  });

  const found = store.search(PRINCIPAL, {
    filter: { namespaces: ["ns_8a1f4c9d"], blind_tokens_any: ["bt:v1:tokenA"] },
  });
  assert.equal(found.results.length, 1);
  assert.equal(found.results[0].record.record_id, "rec_01");
  assert.equal(found.query_metadata.embeddings_used, false);

  // Reject reused record_id
  assert.throws(
    () => store.add(PRINCIPAL, { record: recInput }),
    err => err instanceof AmsError && err.code === "INVALID_REQUEST",
  );

  // Reject client-supplied lifecycle state
  const bad = makeBlindRecord({ record_id: "rec_02", lineage_id: "lin_02", key });
  bad.status = "active";
  assert.throws(
    () => store.add(PRINCIPAL, { record: bad }),
    err => err instanceof AmsError && err.code === "INVALID_REQUEST",
  );
});

test("AMS-CORE-GET-001: indistinguishable NOT_FOUND and filtered lineage_summary", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(2);
  const r1 = makeBlindRecord({ record_id: "rec_v1", lineage_id: "lin_L", version: 1, key });
  store.add(PRINCIPAL, { record: r1 });
  const r2 = makeBlindRecord({
    record_id: "rec_v2",
    lineage_id: "lin_L",
    version: 2,
    supersedes: "rec_v1",
    supersession_reason: "correction",
    key,
  });
  store.update(PRINCIPAL, { target_record_id: "rec_v1", expected_version: 1, record: r2 });

  const stranger = { actor_id: "usr_stranger", is_principal: false };
  let errUnauth, errMissing;
  try { store.get(stranger, { record_id: "rec_v2" }); } catch (e) { errUnauth = e; }
  try { store.get(stranger, { record_id: "rec_nonexistent" }); } catch (e) { errMissing = e; }
  assert.equal(errUnauth.code, "NOT_FOUND");
  assert.equal(errMissing.code, "NOT_FOUND");
  assert.deepEqual(errUnauth.toJSON(), errMissing.toJSON());

  // Grantee with grant covering ONLY rec_v2 (not rec_v1)
  const { grant } = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_partial",
      record_ids: ["rec_v2"],
      operations: ["get"],
      permissions: { share: true },
    }),
  });
  const res = store.get(
    { actor_id: "rcp_partial", is_principal: false, grant_id: grant.grant_id },
    { lineage_id: "lin_L", include_lineage_summary: true },
  );
  assert.equal(res.record.record_id, "rec_v2");
  // Summary MUST omit unauthorized rec_v1 without counts or placeholders
  assert.equal(res.lineage_summary.length, 1);
  assert.equal(res.lineage_summary[0].record_id, "rec_v2");
});

test("AMS-CORE-SEARCH-001: grantee search scoped strictly to single grant before filtering/pagination", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(3);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_a", key }) });
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_b", key }) });
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_c", key }) });

  const { grant } = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_search",
      record_ids: ["rec_b"],
      operations: ["search"],
      permissions: { share: true },
    }),
  });

  const out = store.search(
    { actor_id: "rcp_search", is_principal: false, grant_id: grant.grant_id },
    { filter: { namespaces: ["ns_8a1f4c9d"] }, limit: 1 },
  );
  assert.equal(out.results.length, 1);
  assert.equal(out.results[0].record.record_id, "rec_b");
  // Excluded records rec_a and rec_c leave NO trace in next_cursor
  assert.equal(out.next_cursor, null);
});

test("AMS-CORE-UPDATE-001 & AMS-CORE-CAS-001: atomic supersession and single-winner CAS", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(4);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_1", lineage_id: "lin_cas", version: 1, key }) });

  const updA = makeBlindRecord({
    record_id: "rec_2a",
    lineage_id: "lin_cas",
    version: 2,
    supersedes: "rec_1",
    supersession_reason: "correction",
    key,
  });
  const updB = makeBlindRecord({
    record_id: "rec_2b",
    lineage_id: "lin_cas",
    version: 2,
    supersedes: "rec_1",
    supersession_reason: "refinement",
    key,
  });

  const res = store.update(PRINCIPAL, { target_record_id: "rec_1", expected_version: 1, record: updA });
  assert.equal(res.superseded_record_id, "rec_1");
  assert.equal(res.record.version, 2);
  assert.equal(res.record.status, "active");

  const old = store.get(PRINCIPAL, { record_id: "rec_1" }).record;
  assert.equal(old.status, "superseded");
  assert.equal(old.superseded_by, "rec_2a");

  // Competing update at stale expected_version MUST fail with CONFLICT_STALE_VERSION
  assert.throws(
    () => store.update(PRINCIPAL, { target_record_id: "rec_1", expected_version: 1, record: updB }),
    err => err instanceof AmsError && err.code === "CONFLICT_STALE_VERSION",
  );

  // At most one active revision in lineage
  const active = store.search(PRINCIPAL, { filter: { statuses: ["active"] } }).results;
  assert.equal(active.length, 1);
  assert.equal(active[0].record.record_id, "rec_2a");
});

test("AMS-CORE-IDEM-001: idempotency never resurrects forgotten data; conflict returns IDEMPOTENCY_CONFLICT", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(5);
  const rec = makeBlindRecord({ record_id: "rec_idem", key });

  const first = store.add(PRINCIPAL, { record: rec, idempotency_key: "idem_k1" });
  const replayBeforeForget = store.add(PRINCIPAL, { record: rec, idempotency_key: "idem_k1" });
  assert.equal(replayBeforeForget.record.record_id, first.record.record_id);

  // Different payload under same key -> IDEMPOTENCY_CONFLICT
  const diff = makeBlindRecord({ record_id: "rec_idem_other", key });
  assert.throws(
    () => store.add(PRINCIPAL, { record: diff, idempotency_key: "idem_k1" }),
    err => err instanceof AmsError && err.code === "IDEMPOTENCY_CONFLICT",
  );

  // Forget then replay identical request -> NOT_FOUND without content, no resurrection
  store.forget(PRINCIPAL, { request_id: "fgt_idem", record_id: "rec_idem" });
  assert.throws(
    () => store.add(PRINCIPAL, { record: rec, idempotency_key: "idem_k1" }),
    err => err instanceof AmsError && err.code === "NOT_FOUND",
  );
  assert.throws(
    () => store.get(PRINCIPAL, { record_id: "rec_idem" }),
    err => err instanceof AmsError && err.code === "NOT_FOUND",
  );
});

test("AMS-CORE-FORGET-001: Section 4.8 report format, get_forget_report, tombstone, and deletion explain", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(6);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_src", key }) });
  store.add(PRINCIPAL, {
    record: makeBlindRecord({ record_id: "rec_der", key }),
    derived_from: ["rec_src"],
  });

  const report = store.forget(PRINCIPAL, { request_id: "fgt_001", record_id: "rec_src" });
  assertValidForgetReport(report);
  assert.equal(report.request_id, "fgt_001");
  assert.equal(report.record_id, "rec_src");
  assert.equal(report.status, "completed");
  assert.ok(report.effective_at);

  const derRes = report.results.find(r => r.category === "derived_records");
  assert.equal(derRes.disposition, "deleted");
  assert.deepEqual(derRes.artifacts.map(a => a.artifact_id), ["rec_der"]);

  // get_forget_report returns exact same Section 4.8 format
  const polled = store.get_forget_report(PRINCIPAL, { request_id: "fgt_001" });
  assert.deepEqual(polled, report);

  // Idempotent repeat returns same report; reuse for different target -> IDEMPOTENCY_CONFLICT
  assert.deepEqual(store.forget(PRINCIPAL, { request_id: "fgt_001", record_id: "rec_src" }), report);
  assert.throws(
    () => store.forget(PRINCIPAL, { request_id: "fgt_001", record_id: "rec_other" }),
    err => err instanceof AmsError && err.code === "IDEMPOTENCY_CONFLICT",
  );

  // Target and derived return NOT_FOUND on get/search/normal explain
  assert.throws(() => store.get(PRINCIPAL, { record_id: "rec_src" }), e => e.code === "NOT_FOUND");
  assert.throws(() => store.get(PRINCIPAL, { record_id: "rec_der" }), e => e.code === "NOT_FOUND");
  assert.throws(() => store.explain(PRINCIPAL, { record_id: "rec_src" }), e => e.code === "NOT_FOUND");
  assert.equal(store.search(PRINCIPAL, { filter: {} }).results.length, 0);

  // Principal deletion view returns content-free tombstone + Section 4.8 report
  const delView = store.explain(PRINCIPAL, { record_id: "rec_src", mode: "deletion" });
  assert.equal(delView.tombstone.record_id, "rec_src");
  assert.equal(delView.tombstone.payload, undefined);
  assert.equal(delView.tombstone.sealed_payload, undefined);
  assert.equal(delView.tombstone.content_hash, undefined);
  assert.deepEqual(delView.forget_report, report);
});

test("AMS-CORE-FORGET-002: multi-source superseded derivation, transitive erasure, deferred/unverified -> partial", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(7);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_A", key }) });
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_B", key }) });
  store.add(PRINCIPAL, {
    record: makeBlindRecord({ record_id: "rec_D1", lineage_id: "lin_D", version: 1, key }),
    derived_from: ["rec_A", "rec_B"],
  });
  // Even if D1 is superseded by D1v2, forget(A) MUST still tombstone and erase D1 and downstream E!
  store.update(PRINCIPAL, {
    target_record_id: "rec_D1",
    expected_version: 1,
    record: makeBlindRecord({
      record_id: "rec_D1v2",
      lineage_id: "lin_D",
      version: 2,
      supersedes: "rec_D1",
      supersession_reason: "refinement",
      key,
    }),
  });
  store.add(PRINCIPAL, {
    record: makeBlindRecord({ record_id: "rec_E", key }),
    derived_from: ["rec_D1"],
  });

  // Register a deferred backup, an unverified controlled copy, and an independent external recipient
  store.registerDerivedArtifact(PRINCIPAL, {
    artifact_id: "bak_01",
    category: "backups",
    derived_from: ["rec_A"],
    disposition_on_forget: "deferred",
    deadline: "2027-01-27T07:40:00Z",
  });
  store.registerDerivedArtifact(PRINCIPAL, {
    artifact_id: "sub_01",
    category: "search_indexes",
    derived_from: ["rec_A"],
    holder: "subprocessor_x",
    set_id: "set_1",
    disposition_on_forget: "unverified",
    reason_code: "subprocessor_timeout",
  });
  store.registerDerivedArtifact(PRINCIPAL, {
    artifact_id: "ext_01",
    category: "deliveries",
    derived_from: ["rec_A"],
    external_recipient: {
      recipient_id: "rcp_ext",
      disposition: "unverified",
      reason: "recipient_confirmation_unavailable",
    },
  });

  const report = store.forget(PRINCIPAL, { request_id: "fgt_002", record_id: "rec_A" });
  assertValidForgetReport(report);
  // MUST NOT be "completed" while deferred/unverified controlled actions remain -> "partial"
  assert.equal(report.status, "partial");

  // D1, D1v2, and E all tombstoned & erased immediately
  for (const erasedId of ["rec_A", "rec_D1", "rec_D1v2", "rec_E"]) {
    assert.throws(() => store.get(PRINCIPAL, { record_id: erasedId }), e => e.code === "NOT_FOUND");
  }
  // Independent source B remains intact
  assert.equal(store.get(PRINCIPAL, { record_id: "rec_B" }).record.record_id, "rec_B");

  // Clean replacement D2 based solely on B uses a fresh record_id via Principal add
  const { record: d2 } = store.add(PRINCIPAL, {
    record: makeBlindRecord({ record_id: "rec_D2_clean", key }),
    derived_from: ["rec_B"],
  });
  assert.equal(d2.record_id, "rec_D2_clean");

  // Limitations explicitly report independent external recipient
  assert.equal(report.limitations.length, 1);
  assert.equal(report.limitations[0].recipient_id, "rcp_ext");

  // Verify computeForgetStatus never returns "completed" for non-final controlled dispositions
  for (const nonFinal of ["pending", "invalidated", "deferred", "failed", "unverified"]) {
    const extra = nonFinal === "deferred"
      ? { deadline: T_FUTURE }
      : (nonFinal === "failed" || nonFinal === "unverified" ? { reason_code: "err" } : {});
    const s = computeForgetStatus([
      { category: "primary_record", disposition: "deleted" },
      { category: "backups", disposition: nonFinal, ...extra },
    ]);
    assert.notEqual(s, "completed");
  }
});

test("AMS-CORE-FORGET-003: backup restore applies current deletion history and quarantines unverifiable history", () => {
  const store = new AmsStore({ store_id: "st_bak", owner_id: OWNER, clock: () => T0 });
  const key = makeKey(8);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_live", key }) });
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_will_forget", key }) });
  store.add(PRINCIPAL, {
    record: makeBlindRecord({ record_id: "rec_der_bak", key }),
    derived_from: ["rec_will_forget"],
  });

  const backup = store.createBackupSnapshot(PRINCIPAL);
  store.forget(PRINCIPAL, { request_id: "fgt_bak", record_id: "rec_will_forget" });

  // Restore into same store -> forgotten record & derivative MUST NOT reappear
  const restored = store.restoreBackupSnapshot(PRINCIPAL, backup);
  assert.equal(restored.imported, true);
  assert.throws(() => store.get(PRINCIPAL, { record_id: "rec_will_forget" }), e => e.code === "NOT_FOUND");
  assert.throws(() => store.get(PRINCIPAL, { record_id: "rec_der_bak" }), e => e.code === "NOT_FOUND");
  assert.equal(store.get(PRINCIPAL, { record_id: "rec_live" }).record.record_id, "rec_live");

  // Restore into fresh store without verifiable current deletion history -> quarantined fail-closed
  const freshStore = new AmsStore({ store_id: "st_fresh", owner_id: OWNER, clock: () => T0 });
  const quarantined = freshStore.restoreBackupSnapshot(PRINCIPAL, backup);
  assert.equal(quarantined.imported, false);
  assert.equal(quarantined.quarantined, true);
  assert.ok(quarantined.loss_report.some(e => e.reason_code === "deletion_state_unavailable" && e.blocking === true));
});

test("AMS-CORE-EXPLAIN-001: explain audit visibility for Principal vs grantee and deletion view", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const key = makeKey(9);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_exp", key }) });

  const g1 = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_1",
      record_ids: ["rec_exp"],
      operations: ["get", "explain"],
      permissions: { share: true },
    }),
  }).grant;
  const g2 = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_2",
      record_ids: ["rec_exp"],
      operations: ["get"],
      permissions: { share: true },
    }),
  }).grant;

  store.get({ actor_id: "rcp_1", is_principal: false, grant_id: g1.grant_id }, { record_id: "rec_exp" });
  store.get({ actor_id: "rcp_2", is_principal: false, grant_id: g2.grant_id }, { record_id: "rec_exp" });

  // Principal sees both grants & both recipients' exposure events
  const principalExp = store.explain(PRINCIPAL, { record_id: "rec_exp" });
  assert.equal(principalExp.grants.length, 2);
  assert.ok(principalExp.exposure_events.some(e => e.grant_id === g1.grant_id));
  assert.ok(principalExp.exposure_events.some(e => e.grant_id === g2.grant_id));

  // Grantee rcp_1 sees ONLY g1 and its own events — NEVER g2 or rcp_2!
  const granteeExp = store.explain(
    { actor_id: "rcp_1", is_principal: false, grant_id: g1.grant_id },
    { record_id: "rec_exp" },
  );
  assert.deepEqual(granteeExp.grants.map(g => g.grant_id), [g1.grant_id]);
  assert.ok(granteeExp.exposure_events.every(e => e.grant_id === g1.grant_id && e.recipient_id === "rcp_1"));
});

test("AMS-CORE-EXPOSURE-001 & 002: durable attempt-outcome pair, immutability, audit failure blocks, crash -> unknown", () => {
  let failAudit = false;
  const store = new AmsStore({
    owner_id: OWNER,
    clock: () => T0,
    onAuditAppend: () => {
      if (failAudit) throw new Error("audit disk full");
    },
  });
  const key = makeKey(10);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_aud", key }) });
  const { grant } = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_aud",
      record_ids: ["rec_aud"],
      operations: ["get"],
      permissions: { share: true, future: true },
    }),
  });

  // Normal exercise appends authorized BEFORE disclosed with same attempt_id and distinct event_id
  store.get({ actor_id: "rcp_aud", is_principal: false, grant_id: grant.grant_id }, { record_id: "rec_aud" });
  const events = store.getExposureEvents(PRINCIPAL);
  assert.equal(events.length, 2);
  assert.equal(events[0].outcome, "authorized");
  assert.equal(events[1].outcome, "disclosed");
  assert.equal(events[0].attempt_id, events[1].attempt_id);
  assert.notEqual(events[0].event_id, events[1].event_id);

  // Modification and deletion of exposure log MUST be rejected
  assert.throws(() => store.modifyExposureEvent(), e => e.code === "GRANT_DENIED");
  assert.throws(() => store.deleteExposureEvent(), e => e.code === "GRANT_DENIED");

  // Injected audit-log write failure prevents disclosure completely
  failAudit = true;
  assert.throws(
    () => store.get({ actor_id: "rcp_aud", is_principal: false, grant_id: grant.grant_id }, { record_id: "rec_aud" }),
    /audit disk full/,
  );
  failAudit = false;

  // Simulated post-transmit crash leaves incomplete attempt -> recovery reconciles as "unknown"
  assert.throws(() =>
    store.get(
      { actor_id: "rcp_aud", is_principal: false, grant_id: grant.grant_id, simulate_uncertain_delivery: true },
      { record_id: "rec_aud" },
    ),
  );
  const reconciled = store.reconcileIncompleteAttempts();
  assert.equal(reconciled.length, 1);
  assert.equal(reconciled[0].outcome, "unknown");
});

test("AMS-CORE-GRANT-001, 002, 003: expiry/revocation, Share vs Assist separation, Principal-only mutations, no grant merging, reject scope.fields & unknown constraints", () => {
  let currentNow = T0;
  const store = new AmsStore({ owner_id: OWNER, clock: () => currentNow });
  const key = makeKey(11);
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_g1", key }) });
  store.add(PRINCIPAL, { record: makeBlindRecord({ record_id: "rec_g2", key }) });

  // AMS-CORE-GRANT-003: Reject scope.fields and unknown security constraints fail-closed
  assert.throws(
    () => store.issue_grant(PRINCIPAL, {
      grant: makeGrantInput({
        record_ids: ["rec_g1"],
        permissions: { share: true },
        extraScope: { fields: ["statement"] },
      }),
    }),
    e => e.code === "GRANT_DENIED",
  );
  assert.throws(
    () => store.issue_grant(PRINCIPAL, {
      grant: makeGrantInput({
        record_ids: ["rec_g1"],
        permissions: { share: true },
        extraConstraints: { must_understand_geo_fence: "KR" },
      }),
    }),
    e => e.code === "GRANT_DENIED",
  );

  // AMS-CORE-GRANT-001: Revocation, expiration, and Assist opt-in withdrawal halt access immediately
  const gRev = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_rev",
      record_ids: ["rec_g1"],
      operations: ["get"],
      permissions: { share: true, future: true },
    }),
  }).grant;
  assert.equal(
    store.get({ actor_id: "rcp_rev", is_principal: false, grant_id: gRev.grant_id }, { record_id: "rec_g1" }).record.record_id,
    "rec_g1",
  );
  store.revoke_grant(PRINCIPAL, { grant_id: gRev.grant_id });
  assert.throws(
    () => store.get({ actor_id: "rcp_rev", is_principal: false, grant_id: gRev.grant_id }, { record_id: "rec_g1" }),
    e => e.code === "NOT_FOUND",
  );

  // Expiration check
  const gExp = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_exp",
      record_ids: ["rec_g1"],
      operations: ["get"],
      permissions: { share: true, future: true },
      expires_at: T1,
    }),
  }).grant;
  currentNow = T1; // At or after expires_at -> expired
  assert.throws(
    () => store.get({ actor_id: "rcp_exp", is_principal: false, grant_id: gExp.grant_id }, { record_id: "rec_g1" }),
    e => e.code === "NOT_FOUND",
  );
  currentNow = T0;

  // AMS-CORE-GRANT-002: Share vs Assist independence in both directions + Principal-only mutations
  store.setAssistOptIn(PRINCIPAL, { enabled: true, notice_digest: "sha256:n2", consent_ref: "cns_2" });
  store.reserveRecordIds(PRINCIPAL, {
    record_ids: ["rec_ast_g"],
    namespace: "ns_assist",
    service_level: "connected_assist",
    expires_at: T_FUTURE,
  });
  const gIng = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_a",
      processor_id: "svc_a",
      record_ids: ["rec_ast_g"],
      operations: ["ingest"],
      permissions: { assist: true },
    }),
  }).grant;
  store.add(PRINCIPAL, { record: makeAssistRecord({ record_id: "rec_ast_g" }), grant_id: gIng.grant_id });

  const shareOnlyGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_a",
      record_ids: ["rec_ast_g"],
      operations: ["summarize"],
      permissions: { share: true, assist: false },
    }),
  }).grant;
  assert.throws(
    () => store.generateAssistArtifact(
      { actor_id: "svc_a", is_principal: false, grant_id: shareOnlyGrant.grant_id },
      { type: "summary", source_record_ids: ["rec_ast_g"] },
    ),
    e => e.code === "GRANT_DENIED",
  );

  const assistOnlyGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_indep",
      processor_id: "svc_a",
      record_ids: ["rec_ast_g"],
      operations: ["get"],
      permissions: { share: false, assist: true },
    }),
  }).grant;
  // Assist-only grant cannot independently disclose to a non-Principal recipient
  assert.throws(
    () => store.get({ actor_id: "rcp_indep", is_principal: false, grant_id: assistOnlyGrant.grant_id }, { record_id: "rec_ast_g" }),
    e => e.code === "NOT_FOUND",
  );

  // Withdrawing Principal Assist opt-in halts Assist processing immediately
  store.setAssistOptIn(PRINCIPAL, { enabled: false });
  assert.throws(
    () => store.get(PRINCIPAL, { record_id: "rec_ast_g", grant_id: assistOnlyGrant.grant_id }),
    e => e.code === "ASSIST_OPT_IN_REQUIRED",
  );

  const delegatedCtx = { actor_id: "agent_01", is_principal: false };
  assert.throws(() => store.add(delegatedCtx, { record: makeBlindRecord({ record_id: "rec_nope", key }) }), e => e.code === "GRANT_DENIED");
  assert.throws(() => store.update(delegatedCtx, { target_record_id: "rec_g1", expected_version: 1, record: makeBlindRecord({ record_id: "rec_nope_u", key }) }), e => e.code === "GRANT_DENIED");
  assert.throws(() => store.forget(delegatedCtx, { request_id: "f_no", record_id: "rec_g1" }), e => e.code === "GRANT_DENIED");
  assert.throws(() => store.issue_grant(delegatedCtx, { grant: makeGrantInput({ record_ids: ["rec_g1"], permissions: { share: true } }) }), e => e.code === "GRANT_DENIED");

  // AMS-CORE-GRANT-003: Two separate grants G1(A) and G2(B) cannot be merged
  const ga = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({ recipient_id: "rcp_m", record_ids: ["rec_g1"], operations: ["get"], permissions: { share: true } }),
  }).grant;
  const gb = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({ recipient_id: "rcp_m", record_ids: ["rec_g2"], operations: ["get"], permissions: { share: true } }),
  }).grant;
  assert.throws(
    () => store.get({ actor_id: "rcp_m", is_principal: false, grant_id: ga.grant_id, grant_ids: [ga.grant_id, gb.grant_id] }, { record_id: "rec_g1" }),
    e => e.code === "NOT_FOUND",
  );
});

// --- Section 8.3 AMS-Sealed Tests ---

test("AMS-SEALED-001..005: operator-blind storage, canary absent, reject content search, nonce uniqueness, client-side transition", () => {
  const store = new AmsStore({ owner_id: OWNER, clock: () => T0 });
  const sealedKey = makeKey(20);
  const nonceTracker = new Map();
  const canary = "CANARY_SECRET_987654321";

  const rec = makeBlindRecord({
    record_id: "rec_sealed_1",
    lineage_id: "lin_sealed_1",
    service_level: "sealed",
    payload: { kind: "fact", statement: canary },
    key: sealedKey,
    key_id: "key_sealed_01",
    nonce: "BBBBBBBBBBBBBBBB",
    nonceTracker,
  });
  store.add(PRINCIPAL, { record: rec });

  // AMS-SEALED-001 & 003: Canary not present anywhere in server storage or ciphertext export
  const exported = store.export(PRINCIPAL, { content_mode: "ciphertext" });
  assert.ok(!JSON.stringify(exported).includes(canary));
  assert.equal(exported.records[0].payload, null);
  assert.ok(exported.records[0].sealed_payload.ciphertext);

  // AMS-SEALED-002: Reject content/lexical search & assist_semantic with UNSUPPORTED_FOR_SERVICE_LEVEL
  assert.throws(
    () => store.search(PRINCIPAL, { filter: { service_levels: ["sealed"], lexical_query: "CANARY" } }),
    e => e.code === "UNSUPPORTED_FOR_SERVICE_LEVEL",
  );
  assert.throws(
    () => store.search(PRINCIPAL, { retrieval_mode: "assist_semantic", filter: { service_levels: ["sealed"] } }),
    e => e.code === "UNSUPPORTED_FOR_SERVICE_LEVEL",
  );

  // AMS-SEALED-005: Nonce reuse per key is rejected
  assert.throws(
    () => makeBlindRecord({
      record_id: "rec_sealed_2",
      service_level: "sealed",
      payload: { kind: "fact", statement: "other" },
      key: sealedKey,
      key_id: "key_sealed_01",
      nonce: "BBBBBBBBBBBBBBBB",
      nonceTracker,
    }),
    e => e.code === "INVALID_REQUEST",
  );

  // AMS-SEALED-005: Transition one record to Assist client-side without transferring Sealed key
  store.setAssistOptIn(PRINCIPAL, {
    enabled: true,
    notice_digest: "sha256:notice1",
    consent_ref: "cns_optin",
  });
  store.reserveRecordIds(PRINCIPAL, {
    record_ids: ["rec_sealed_1_v2"],
    namespace: "ns_8a1f4c9d",
    service_level: "connected_assist",
    expires_at: T_FUTURE,
  });
  const ingestGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_assist",
      processor_id: "svc_assist",
      record_ids: ["rec_sealed_1_v2"],
      operations: ["ingest"],
      permissions: { assist: true },
    }),
  }).grant;

  const decryptedLocally = decryptSealedRecord(sealedKey, store.get(PRINCIPAL, { record_id: "rec_sealed_1" }).record);
  const assistV2 = makeAssistRecord({
    record_id: "rec_sealed_1_v2",
    lineage_id: "lin_sealed_1",
    namespace: "ns_8a1f4c9d",
    version: 2,
    supersedes: "rec_sealed_1",
    supersession_reason: "service_level_change",
    payload: decryptedLocally,
  });
  // Without explicit Principal approval, profile transition is denied
  assert.throws(
    () => store.update(PRINCIPAL, {
      target_record_id: "rec_sealed_1",
      expected_version: 1,
      record: assistV2,
      grant_id: ingestGrant.grant_id,
    }),
    e => e.code === "GRANT_DENIED",
  );
  // With explicit Principal approval + Assist ingest grant, transition succeeds
  const transitioned = store.update(PRINCIPAL, {
    target_record_id: "rec_sealed_1",
    expected_version: 1,
    record: assistV2,
    grant_id: ingestGrant.grant_id,
    approve_service_level_change: true,
  });
  assert.equal(transitioned.record.service_level, "connected_assist");
  assert.equal(transitioned.record.payload.statement, canary);
});

// --- Section 8.4 AMS-Connected-Share Blind Relay Tests ---

test("AMS-SHARE-001..005: Connected-Share blind relay, key pinning, delivery tampering, revocation, and prohibitions", () => {
  let currentNow = T0;
  const store = new AmsStore({ owner_id: OWNER, clock: () => currentNow });
  const recordKey = makeKey(30);
  const senderKeys = generateShareSenderKeyPair();
  const bobKeysV1 = generateShareRecipientKeyPair();
  const bobKeysV2 = generateShareRecipientKeyPair();
  const strangerKeys = generateShareRecipientKeyPair();

  const registry = new VerifiedRecipientRegistry();
  // Out-of-band verification required (AMS-SHARE-001 & 005)
  assert.throws(
    () => registry.registerVerifiedKey({
      recipient_id: "rcp_bob",
      recipient_key_id: "bob_key",
      recipient_key_version: 1,
      public_key_spki: bobKeysV1.public_key_spki,
      fingerprint: bobKeysV1.fingerprint,
      confirmed_out_of_band: false,
    }),
    e => e.code === "GRANT_DENIED",
  );
  registry.registerVerifiedKey({
    recipient_id: "rcp_bob",
    recipient_key_id: "bob_key",
    recipient_key_version: 1,
    public_key_spki: bobKeysV1.public_key_spki,
    fingerprint: bobKeysV1.fingerprint,
    confirmed_out_of_band: true,
  });

  // AMS-SHARE-002: Reject non-null payload on connected_share
  const invalidShare = {
    schema_version: RECORD_SCHEMA_VERSION,
    record_id: "rec_bad_share",
    lineage_id: "lin_bad_share",
    version: 1,
    owner_id: OWNER,
    namespace: "ns_share",
    service_level: "connected_share",
    effective_at: T0,
    expires_at: null,
    supersedes: null,
    provenance: { source_type: "user_explicit", actor_id: "actor_opaque_01", observed_at: T0 },
    payload: { kind: "fact", statement: "plaintext not allowed!" },
    sealed_payload: null,
  };
  assert.throws(
    () => store.add(PRINCIPAL, { record: invalidShare }),
    e => e.code === "INVALID_SERVICE_LEVEL_PAYLOAD",
  );

  // Store ciphertext-only connected_share record
  const shareSecret = "SHARE_BLIND_SECRET_42";
  const shareRecInput = makeBlindRecord({
    record_id: "rec_share_1",
    lineage_id: "lin_share_1",
    service_level: "connected_share",
    namespace: "ns_share",
    payload: { kind: "preference", statement: shareSecret },
    key: recordKey,
    key_id: "share_key_01",
  });
  const { record: shareRec } = store.add(PRINCIPAL, { record: shareRecInput });
  assert.equal(shareRec.payload, null);
  assert.ok(shareRec.sealed_payload);

  // AMS-SHARE-002 & 003: Server lexical/content search and Assist/embedding processing prohibited on connected_share
  assert.throws(
    () => store.search(PRINCIPAL, { filter: { service_levels: ["connected_share"], lexical_query: "SECRET" } }),
    e => e.code === "UNSUPPORTED_FOR_SERVICE_LEVEL",
  );
  store.setAssistOptIn(PRINCIPAL, { enabled: true, notice_digest: "sha256:n", consent_ref: "cns_1" });
  const assistGrantOnShare = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_assist",
      processor_id: "svc_assist",
      record_ids: ["rec_share_1"],
      operations: ["summarize", "embed"],
      permissions: { assist: true },
      embedding_allowed: true,
    }),
  }).grant;
  // Even with an active Assist grant, provider AI/embedding on a connected_share revision MUST fail closed!
  assert.throws(
    () => store.generateAssistArtifact(
      { actor_id: "svc_assist", is_principal: false, grant_id: assistGrantOnShare.grant_id },
      { type: "summary", source_record_ids: ["rec_share_1"] },
    ),
    e => e.code === "UNSUPPORTED_FOR_SERVICE_LEVEL",
  );
  assert.throws(
    () => store.generateAssistArtifact(
      { actor_id: "svc_assist", is_principal: false, grant_id: assistGrantOnShare.grant_id },
      { type: "embedding", source_record_ids: ["rec_share_1"] },
    ),
    e => e.code === "UNSUPPORTED_FOR_SERVICE_LEVEL",
  );

  // AMS-SHARE-001: Pin recipient_key_id & recipient_key_version in Share grant
  const shareGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_bob",
      recipient_key_id: "bob_key",
      recipient_key_version: 1,
      record_ids: ["rec_share_1"],
      operations: ["disclose"],
      permissions: { share: true, future: true },
    }),
  }).grant;

  // Client re-encrypts locally into authenticated ShareDelivery
  const delivery = createShareDelivery({
    record: shareRec,
    recordKey,
    grant: shareGrant,
    recipientRegistry: registry,
    senderPrivateKey: senderKeys.privateKey,
    now: currentNow,
  });
  assert.equal(delivery.suite, SHARE_DELIVERY_SUITE);
  assert.ok(!JSON.stringify(delivery).includes(shareSecret));

  // Store relays ciphertext only — no plaintext or recipient keys in Store state!
  const { delivery_id } = store.submitShareDelivery(PRINCIPAL, delivery);
  const fetched = store.fetchShareDelivery(
    { actor_id: "rcp_bob", is_principal: false, grant_id: shareGrant.grant_id },
    { delivery_id },
  );
  // Bob verifies sender, metadata binding, grant, key version, revision, and expiry, then decrypts
  const opened = openShareDelivery({
    delivery: fetched.delivery,
    recipientPrivateKey: bobKeysV1.privateKey,
    expectedSenderPublicKey: senderKeys.publicKey,
    expectedGrantId: shareGrant.grant_id,
    expectedRecipientId: "rcp_bob",
    expectedKeyId: "bob_key",
    expectedKeyVersion: 1,
    expectedRecordId: "rec_share_1",
    expectedVersion: 1,
    now: currentNow,
  });
  assert.deepEqual(opened, { kind: "preference", statement: shareSecret });

  // Stranger cannot decrypt ShareDelivery
  assert.throws(() =>
    openShareDelivery({
      delivery: fetched.delivery,
      recipientPrivateKey: strangerKeys.privateKey,
      expectedSenderPublicKey: senderKeys.publicKey,
      expectedGrantId: shareGrant.grant_id,
      expectedRecipientId: "rcp_bob",
      expectedKeyId: "bob_key",
      expectedKeyVersion: 1,
      expectedRecordId: "rec_share_1",
      expectedVersion: 1,
      now: currentNow,
    }),
  );

  // AMS-SHARE-005: Tampering with ShareDelivery metadata fails closed
  const tampered = { ...fetched.delivery, expires_at: "2028-01-01T00:00:00Z" };
  assert.throws(() =>
    openShareDelivery({
      delivery: tampered,
      recipientPrivateKey: bobKeysV1.privateKey,
      expectedSenderPublicKey: senderKeys.publicKey,
      expectedGrantId: shareGrant.grant_id,
      expectedRecipientId: "rcp_bob",
      expectedKeyId: "bob_key",
      expectedKeyVersion: 1,
      expectedRecordId: "rec_share_1",
      expectedVersion: 1,
      now: currentNow,
    }),
  );

  // AMS-SHARE-004: Revoking Share grant invalidates queued deliveries; past ExposureEvents unchanged
  const delivery2 = createShareDelivery({
    record: shareRec,
    recordKey,
    grant: shareGrant,
    recipientRegistry: registry,
    senderPrivateKey: senderKeys.privateKey,
    now: currentNow,
  });
  const { delivery_id: dlv2Id } = store.submitShareDelivery(PRINCIPAL, delivery2);
  const eventsBeforeRevoke = store.getExposureEvents(PRINCIPAL).length;
  store.revoke_grant(PRINCIPAL, { grant_id: shareGrant.grant_id });
  assert.throws(
    () => store.fetchShareDelivery({ actor_id: "rcp_bob", is_principal: false, grant_id: shareGrant.grant_id }, { delivery_id: dlv2Id }),
    e => e.code === "NOT_FOUND",
  );
  assert.equal(store.getExposureEvents(PRINCIPAL).length, eventsBeforeRevoke);

  // AMS-SHARE-005: Key rotation & rollback/revocation refusal
  registry.registerVerifiedKey({
    recipient_id: "rcp_bob",
    recipient_key_id: "bob_key",
    recipient_key_version: 2,
    public_key_spki: bobKeysV2.public_key_spki,
    fingerprint: bobKeysV2.fingerprint,
    confirmed_out_of_band: true,
  });
  // Rollback to version 1 fails closed
  assert.throws(
    () => registry.registerVerifiedKey({
      recipient_id: "rcp_bob",
      recipient_key_id: "bob_key",
      recipient_key_version: 1,
      public_key_spki: bobKeysV1.public_key_spki,
      fingerprint: bobKeysV1.fingerprint,
      confirmed_out_of_band: true,
    }),
    e => e.code === "GRANT_DENIED",
  );
  // Creating delivery with superseded key version 1 fails closed
  const oldKeyGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_bob",
      recipient_key_id: "bob_key",
      recipient_key_version: 1,
      record_ids: ["rec_share_1"],
      operations: ["disclose"],
      permissions: { share: true },
    }),
  }).grant;
  assert.throws(
    () => createShareDelivery({
      record: shareRec,
      recordKey,
      grant: oldKeyGrant,
      recipientRegistry: registry,
      senderPrivateKey: senderKeys.privateKey,
      now: currentNow,
    }),
    e => e.code === "GRANT_DENIED",
  );
  // Revoked recipient key fails closed
  registry.revokeKey("rcp_bob", "bob_key", 2);
  const revokedKeyGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_bob",
      recipient_key_id: "bob_key",
      recipient_key_version: 2,
      record_ids: ["rec_share_1"],
      operations: ["disclose"],
      permissions: { share: true },
    }),
  }).grant;
  assert.throws(
    () => createShareDelivery({
      record: shareRec,
      recordKey,
      grant: revokedKeyGrant,
      recipientRegistry: registry,
      senderPrivateKey: senderKeys.privateKey,
      now: currentNow,
    }),
    e => e.code === "GRANT_DENIED",
  );
});

// --- Section 8.5 AMS-Connected-Assist Tests ---

test("AMS-ASSIST-001..005: opt-in + grant prerequisites, embeddings rules, derivation forget, Principal-only inferred write, cross-profile token separation", () => {
  const store = new AmsStore({
    owner_id: OWNER,
    clock: () => T0,
    capabilities: {
      operations: ["add", "search", "get", "update", "forget", "explain", "export", "import", "issue_grant", "get_grant", "revoke_grant", "get_forget_report"],
      service_levels: ["sealed", "connected_share", "connected_assist"],
      embeddings: "assist-opt-in",
      derived_data_propagation: { enabled: true, scope: ["primary_record", "derived_records", "summaries", "embeddings"] },
      exposure_recording: true,
      grant_enforcement: "technical",
      loss_reporting: true,
    },
  });

  // AMS-ASSIST-001: Assist is off by default -> ASSIST_OPT_IN_REQUIRED
  const assistRec = makeAssistRecord({ record_id: "rec_ast_1" });
  assert.throws(
    () => store.add(PRINCIPAL, { record: assistRec }),
    e => e.code === "ASSIST_OPT_IN_REQUIRED",
  );

  // Enable Assist opt-in WITH quasi-plaintext embedding disclosure
  store.setAssistOptIn(PRINCIPAL, {
    enabled: true,
    notice_digest: "sha256:assist_notice_v1",
    consent_ref: "cns_assist_01",
    embeddings_disclosure: {
      quasi_plaintext_disclosed: true,
      retention_policy: "delete_on_revoke_or_forget",
    },
  });

  // Reserve & grant ingest for rec_ast_1
  store.reserveRecordIds(PRINCIPAL, {
    record_ids: ["rec_ast_1"],
    namespace: "ns_assist",
    service_level: "connected_assist",
    expires_at: T_FUTURE,
  });
  const ingestGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_assist",
      processor_id: "svc_assist",
      record_ids: ["rec_ast_1"],
      operations: ["ingest"],
      permissions: { assist: true },
    }),
  }).grant;
  store.add(PRINCIPAL, { record: assistRec, grant_id: ingestGrant.grant_id });

  // AMS-ASSIST-002: Embedding without embedding_allowed=true is denied
  const badEmbedGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_assist",
      processor_id: "svc_assist",
      record_ids: ["rec_ast_1"],
      operations: ["embed", "summarize"],
      permissions: { assist: true, persistent: true },
      embedding_allowed: false,
      retention_until: T_FUTURE,
    }),
  }).grant;
  assert.throws(
    () => store.generateAssistArtifact(
      { actor_id: "svc_assist", is_principal: false, grant_id: badEmbedGrant.grant_id },
      { type: "embedding", source_record_ids: ["rec_ast_1"], persistent: true },
    ),
    e => e.code === "GRANT_DENIED",
  );

  // Valid embedding & summary grant with embedding_allowed=true + persistent + retention_until
  const goodEmbedGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_assist",
      processor_id: "svc_assist",
      record_ids: ["rec_ast_1"],
      operations: ["embed", "summarize", "search"],
      permissions: { assist: true, persistent: true, future: true },
      embedding_allowed: true,
      retention_until: T_FUTURE,
    }),
  }).grant;

  const summary = store.generateAssistArtifact(
    { actor_id: "svc_assist", is_principal: false, grant_id: goodEmbedGrant.grant_id },
    { type: "summary", source_record_ids: ["rec_ast_1"], persistent: true, artifact_id: "sum_01" },
  );
  const embedding = store.generateAssistArtifact(
    { actor_id: "svc_assist", is_principal: false, grant_id: goodEmbedGrant.grant_id },
    { type: "embedding", source_record_ids: ["rec_ast_1"], persistent: true, artifact_id: "emb_01" },
  );
  assert.deepEqual(summary.derived_from, ["rec_ast_1"]);
  assert.deepEqual(embedding.derived_from, ["rec_ast_1"]);

  // AMS-ASSIST-004: Unapproved Assist service write denied; Principal commits agent_inferred with derived_from
  store.reserveRecordIds(PRINCIPAL, {
    record_ids: ["rec_ast_inferred"],
    namespace: "ns_assist",
    service_level: "connected_assist",
    expires_at: T_FUTURE,
  });
  const infRec = makeAssistRecord({
    record_id: "rec_ast_inferred",
    source_type: "agent_inferred",
    payload: { kind: "fact", statement: "Inferred communication preference." },
  });
  assert.throws(
    () => store.add({ actor_id: "svc_assist", is_principal: false }, { record: infRec, derived_from: ["rec_ast_1"] }),
    e => e.code === "GRANT_DENIED",
  );
  const infIngestGrant = store.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_assist",
      processor_id: "svc_assist",
      record_ids: ["rec_ast_inferred"],
      operations: ["ingest"],
      permissions: { assist: true },
    }),
  }).grant;
  const committedInf = store.add(PRINCIPAL, {
    record: infRec,
    derived_from: ["rec_ast_1"],
    grant_id: infIngestGrant.grant_id,
  }).record;
  assert.equal(committedInf.provenance.source_type, "agent_inferred");

  // AMS-ASSIST-005: Cross-profile token boundary rejected
  const shareTokenCtx = {
    principal_id: OWNER,
    grant_id: goodEmbedGrant.grant_id,
    token: { service_level: "connected_share", profile: "AMS-Connected-Share", subject_id: OWNER },
  };
  assert.throws(
    () => store.search(shareTokenCtx, { filter: { service_levels: ["connected_assist"], lexical_query: "direct" } }),
    e => e.code === "GRANT_DENIED",
  );

  // AMS-ASSIST-003: forget(rec_ast_1) propagates to summary, embedding, and derived record
  const report = store.forget(PRINCIPAL, { request_id: "fgt_ast", record_id: "rec_ast_1" });
  assertValidForgetReport(report);
  assert.equal(report.status, "completed");
  assert.equal(report.results.find(r => r.category === "summaries").disposition, "deleted");
  assert.equal(report.results.find(r => r.category === "embeddings").disposition, "deleted");
  assert.equal(report.results.find(r => r.category === "derived_records").disposition, "deleted");
});

// --- Section 8.6 Portability Tests ---

test("AMS-PORT-EXPORT-001, IMPORT-001, LOSS-001, DOWNGRADE-001, VER-001, DELETE-001, GRANT-001", () => {
  const key = makeKey(40);
  const storeA = new AmsStore({ store_id: "store_A", owner_id: OWNER, clock: () => T0 });
  storeA.add(PRINCIPAL, {
    record: makeBlindRecord({ record_id: "rec_p1", service_level: "sealed", payload: { kind: "fact", statement: "portable" }, key }),
  });
  storeA.add(PRINCIPAL, {
    record: makeBlindRecord({ record_id: "rec_p2", service_level: "connected_share", payload: { kind: "fact", statement: "shared" }, key }),
  });
  const activeGrant = storeA.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_p",
      recipient_key_id: "rk_1",
      recipient_key_version: 1,
      record_ids: ["rec_p2"],
      operations: ["get"],
      permissions: { share: true },
    }),
  }).grant;
  const revokedGrant = storeA.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "rcp_rev",
      record_ids: ["rec_p1"],
      operations: ["get"],
      permissions: { share: true },
    }),
  }).grant;
  storeA.revoke_grant(PRINCIPAL, { grant_id: revokedGrant.grant_id });

  // AMS-PORT-EXPORT-001
  const expDoc = storeA.export(PRINCIPAL, { content_mode: "ciphertext", include_integrity: true });
  assert.equal(expDoc.schema_version, EXPORT_SCHEMA_VERSION);
  assert.equal(expDoc.manifest.counts.records, 2);
  assert.equal(expDoc.manifest.counts.grants, 2);
  assert.ok(expDoc.manifest.integrity.digest.startsWith("sha256:"));

  // AMS-PORT-IMPORT-001 & GRANT-001: Import into fresh Store B with verified deletion_state
  const storeB = new AmsStore({ store_id: "store_B", owner_id: OWNER, clock: () => T0 });
  const imp = storeB.import(PRINCIPAL, expDoc, { verified_deletion_state: expDoc.deletion_state });
  assert.equal(imp.imported, true);
  // Ciphertext & AAD decrypt identically on destination
  const gotP1 = storeB.get(PRINCIPAL, { record_id: "rec_p1" }).record;
  assert.deepEqual(decryptSealedRecord(key, gotP1), { kind: "fact", statement: "portable" });
  // Imported non-revoked grant MUST start inactive and deny use until Principal re-approves!
  assert.equal(storeB.get_grant(PRINCIPAL, { grant_id: activeGrant.grant_id }).state, "inactive");
  assert.throws(
    () => storeB.get({ actor_id: "rcp_p", is_principal: false, grant_id: activeGrant.grant_id }, { record_id: "rec_p2" }),
    e => e.code === "NOT_FOUND",
  );
  // Revoked grant stays revoked and cannot be re-approved
  assert.equal(storeB.get_grant(PRINCIPAL, { grant_id: revokedGrant.grant_id }).state, "revoked");
  assert.throws(
    () => storeB.reapprove_grant(PRINCIPAL, { grant_id: revokedGrant.grant_id, consent_ref: "cns_retry" }),
    e => e.code === "GRANT_DENIED",
  );
  // Re-approving inactive grant activates it
  storeB.reapprove_grant(PRINCIPAL, { grant_id: activeGrant.grant_id, consent_ref: "cns_reapprove" });
  assert.equal(
    storeB.get({ actor_id: "rcp_p", is_principal: false, grant_id: activeGrant.grant_id }, { record_id: "rec_p2" }).record.record_id,
    "rec_p2",
  );

  // AMS-PORT-VER-001: Newer major ams_version rejected with VERSION_INCOMPATIBLE
  const futureMajor = structuredClone(expDoc);
  futureMajor.manifest.ams_version = "2.0.0";
  delete futureMajor.manifest.integrity;
  assert.throws(
    () => storeB.import(PRINCIPAL, futureMajor, { verified_deletion_state: futureMajor.deletion_state }),
    e => e.code === "VERSION_INCOMPATIBLE",
  );

  // AMS-PORT-LOSS-001 & VER-001: Missing derived_from & unknown security constraint emit blocking=true even if confirmed
  const badConstraintDoc = structuredClone(expDoc);
  delete badConstraintDoc.manifest.integrity;
  badConstraintDoc.grants[0].constraints.unknown_sec_rule = true;
  const blockedConstraint = storeB.import(PRINCIPAL, badConstraintDoc, {
    verified_deletion_state: badConstraintDoc.deletion_state,
    confirm_warnings: true,
  });
  assert.equal(blockedConstraint.imported, false);
  assert.ok(blockedConstraint.loss_report.some(e => e.reason_code === "unsupported_security_constraint" && e.blocking === true));

  const badDerDoc = structuredClone(expDoc);
  delete badDerDoc.manifest.integrity;
  badDerDoc.records[0].is_derived = true;
  const blockedDer = storeB.import(PRINCIPAL, badDerDoc, {
    verified_deletion_state: badDerDoc.deletion_state,
    confirm_warnings: true,
  });
  assert.equal(blockedDer.imported, false);
  assert.ok(blockedDer.loss_report.some(e => e.reason_code === "derivation_links_lost" && e.blocking === true));

  // AMS-PORT-VER-001: Same-major export with unknown additive non-security field imports cleanly
  const additiveDoc = structuredClone(expDoc);
  delete additiveDoc.manifest.integrity;
  additiveDoc.manifest.x_custom_note = "additive_non_security_metadata";
  const storeAdditive = new AmsStore({ store_id: "store_add", owner_id: OWNER, clock: () => T0 });
  assert.equal(
    storeAdditive.import(PRINCIPAL, additiveDoc, { verified_deletion_state: additiveDoc.deletion_state }).imported,
    true,
  );

  // AMS-PORT-DOWNGRADE-001: Importing sealed/share into connected_assist refused without confirmation;
  // with confirmation requires Assist opt-in + ingest grant + durable ExposureEvent
  const storeDown = new AmsStore({ store_id: "store_down", owner_id: OWNER, clock: () => T0 });
  const deniedDown = storeDown.import(PRINCIPAL, expDoc, {
    verified_deletion_state: expDoc.deletion_state,
    target_service_level: "connected_assist",
    confirm_downgrade: false,
  });
  assert.equal(deniedDown.imported, false);

  storeDown.setAssistOptIn(PRINCIPAL, { enabled: true, notice_digest: "sha256:down", consent_ref: "cns_down" });
  storeDown.reserveRecordIds(PRINCIPAL, {
    record_ids: ["rec_p1", "rec_p2"],
    namespace: "ns_8a1f4c9d",
    service_level: "connected_assist",
    expires_at: T_FUTURE,
  });
  const downGrant = storeDown.issue_grant(PRINCIPAL, {
    grant: makeGrantInput({
      recipient_id: "svc_down",
      processor_id: "svc_down",
      record_ids: ["rec_p1", "rec_p2"],
      operations: ["ingest"],
      permissions: { assist: true, future: true },
    }),
  }).grant;
  const approvedDown = storeDown.import(PRINCIPAL, expDoc, {
    verified_deletion_state: expDoc.deletion_state,
    target_service_level: "connected_assist",
    confirm_downgrade: true,
    grant_id: downGrant.grant_id,
  });
  assert.equal(approvedDown.imported, true);
  assert.ok(storeDown.getExposureEvents(PRINCIPAL).some(e => e.action === "ingest" && e.outcome === "processed"));

  // AMS-PORT-DELETE-001: Verified tombstone export deletes live record on destination
  storeA.forget(PRINCIPAL, { request_id: "fgt_port_del", record_id: "rec_p1" });
  const postForgetExp = storeA.export(PRINCIPAL, { content_mode: "ciphertext" });
  const synced = storeB.import(PRINCIPAL, postForgetExp, { verified_deletion_state: postForgetExp.deletion_state });
  assert.equal(synced.imported, true);
  assert.throws(() => storeB.get(PRINCIPAL, { record_id: "rec_p1" }), e => e.code === "NOT_FOUND");
});

// --- Section 8.7 Plugin Manifest & MCP Adapter Tests ---

test("AMS-PLUGIN-001..004: manifest schema, capability enforcement, MCP tools/annotations/errors, and forget report", () => {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, "utf8"));

  // AMS-PLUGIN-001: Validate plugin/ams-plugin.json
  const validation = validatePluginManifest(manifest);
  assert.equal(validation.valid, true, `Manifest validation errors: ${validation.errors.join("; ")}`);
  assert.deepEqual(manifest.capabilities.service_levels, ["sealed", "connected_share", "connected_assist"]);
  assert.ok(manifest.ams_version);

  // AMS-PLUGIN-003: MCP tool list, annotations, schemas, and structured AMS error codes
  const store = new AmsStore({ owner_id: OWNER, capabilities: manifest.capabilities, clock: () => T0 });
  const mcp = new AmsMcpAdapter(store, manifest);
  const tools = mcp.listTools();
  assert.ok(tools.length >= 12);
  assert.ok(tools.every(t => t.name.startsWith("ams.") && t.inputSchema?.type === "object"));
  assert.equal(tools.find(t => t.name === "ams.forget").annotations.destructiveHint, true);
  for (const ro of ["ams.get", "ams.search", "ams.explain", "ams.get_grant", "ams.get_forget_report"]) {
    assert.equal(tools.find(t => t.name === ro).annotations.readOnlyHint, true, `${ro} must be read-only`);
  }

  // Structured uppercase AMS error response from MCP adapter
  const errResp = mcp.callTool("ams.get", { record_id: "rec_does_not_exist" }, PRINCIPAL);
  assert.equal(errResp.error.code, "NOT_FOUND");

  // AMS-PLUGIN-002: Undeclared operation denied by host manifest AND by plugin independently
  const restrictedCaps = { ...manifest.capabilities, operations: ["get", "search"] };
  const restrictedStore = new AmsStore({ owner_id: OWNER, capabilities: restrictedCaps, clock: () => T0 });
  const restrictedMcp = new AmsMcpAdapter(restrictedStore, { ...manifest, capabilities: restrictedCaps });
  const key = makeKey(50);
  const rec = makeBlindRecord({ record_id: "rec_cap", key });
  // Host blocks via MCP
  assert.equal(restrictedMcp.callTool("ams.add", { record: rec }, PRINCIPAL).error.code, "GRANT_DENIED");
  // Plugin blocks independently even when called directly
  assert.throws(() => restrictedStore.add(PRINCIPAL, { record: rec }), e => e.code === "UNSUPPORTED_FOR_SERVICE_LEVEL");
  // Non-Principal mutation blocked via MCP
  assert.equal(mcp.callTool("ams.add", { record: rec }, { actor_id: "agent_x", is_principal: false }).error.code, "GRANT_DENIED");

  // AMS-PLUGIN-004: ams.forget returns exact Section 4.8 report and never reports completed when unverified
  mcp.callTool("ams.add", { record: rec }, PRINCIPAL);
  store.registerDerivedArtifact(PRINCIPAL, {
    artifact_id: "art_unver",
    category: "backups",
    derived_from: ["rec_cap"],
    disposition_on_forget: "unverified",
    reason_code: "backup_verification_unavailable",
  });
  const fgtReport = mcp.callTool("ams.forget", { request_id: "fgt_mcp_1", record_id: "rec_cap" }, PRINCIPAL);
  assertValidForgetReport(fgtReport);
  assert.equal(fgtReport.status, "partial");
  assert.notEqual(fgtReport.status, "completed");
});
