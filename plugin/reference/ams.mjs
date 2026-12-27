// AMS v0.1 reference plugin core: dependency-free Node.js implementation
// aligned with spec/SPEC.md (Sections 0-9).
//
// Covers:
// - MemoryRecord validation, JCS (RFC 8785), AES-256-GCM AAD sealing/opening
// - Core operations: add, search, get, update, forget, get_forget_report, explain
// - Section 4.8 forget propagation report, tombstones, and transitive derivation tracking
// - Section 5 single-basis fail-closed DisclosureGrant & durable ExposureEvent protocol
// - Section 6.4 Connected-Share blind relay (client re-encryption, key pinning, ShareDelivery)
// - Section 7 export/import, loss reports, anti-resurrection, version negotiation
// - Section 9 manifest validation, capability enforcement, and MCP tool adapter
import {
  createCipheriv,
  createDecipheriv,
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";

export const AMS_SPEC_VERSION = "0.1.0";
export const RECORD_SCHEMA_VERSION = "ams.record/0.1";
export const TOMBSTONE_SCHEMA_VERSION = "ams.tombstone/0.1";
export const EXPORT_SCHEMA_VERSION = "ams.export/0.1";
export const AAD_VERSION = "ams.aad/0.1";
export const SHARE_DELIVERY_SUITE = "ams.share.ecdh-p256-aes256gcm-ecdsa-p256/0.1";

export const AAD_FIELDS = Object.freeze([
  "schema_version",
  "record_id",
  "lineage_id",
  "version",
  "owner_id",
  "namespace",
  "service_level",
  "supersedes",
  "expires_at",
  "effective_at",
  "provenance",
  "blind_tokens",
]);

export const SERVICE_LEVELS = Object.freeze([
  "sealed",
  "connected_share",
  "connected_assist",
]);

export const PROFILES = Object.freeze([
  "AMS-Sealed",
  "AMS-Connected-Share",
  "AMS-Connected-Assist",
]);

export const SERVICE_LEVEL_TO_PROFILE = Object.freeze({
  sealed: "AMS-Sealed",
  connected_share: "AMS-Connected-Share",
  connected_assist: "AMS-Connected-Assist",
});

export const PROVENANCE_SOURCE_TYPES = Object.freeze([
  "user_explicit",
  "agent_inferred",
  "external_import",
  "system_migration",
]);

export const SUPERSESSION_REASONS = Object.freeze([
  "correction",
  "refinement",
  "service_level_change",
  "re_encryption",
  "schema_migration",
]);

export const ALLOWED_GRANT_OPERATIONS = Object.freeze([
  "get",
  "search",
  "explain",
  "disclose",
  "ingest",
  "export",
  "index",
  "extract",
  "summarize",
  "classify",
  "infer",
  "rerank",
  "embed",
  "train",
]);

export const GRANT_PERMISSION_KEYS = Object.freeze([
  "share",
  "assist",
  "training",
  "persistent",
  "future",
]);

export const KNOWN_GRANT_CONSTRAINTS = Object.freeze([
  "execution_id",
  "embedding_allowed",
  "retention_until",
]);

export const FORGET_DISPOSITIONS = Object.freeze([
  "deleted",
  "crypto_erased",
  "recomputed",
  "invalidated",
  "pending",
  "deferred",
  "failed",
  "not_applicable",
  "unverified",
]);

export const FORGET_STATUSES = Object.freeze([
  "accepted",
  "in_progress",
  "completed",
  "partial",
  "failed",
]);

export const FORGET_CATEGORIES = Object.freeze([
  "primary_record",
  "derived_records",
  "summaries",
  "embeddings",
  "search_indexes",
  "caches",
  "agent_context",
  "training_datasets",
  "deliveries",
  "backups",
]);

export const EXPOSURE_OUTCOMES = Object.freeze([
  "authorized",
  "disclosed",
  "processed",
  "denied",
  "failed",
  "unknown",
]);

export const AMS_ERROR_CODES = Object.freeze([
  "GRANT_DENIED",
  "NOT_FOUND",
  "CONFLICT_STALE_VERSION",
  "IDEMPOTENCY_CONFLICT",
  "INVALID_SERVICE_LEVEL_PAYLOAD",
  "UNSUPPORTED_FOR_SERVICE_LEVEL",
  "ASSIST_OPT_IN_REQUIRED",
  "VERSION_INCOMPATIBLE",
  "INVALID_REQUEST",
]);

const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const BLIND_PROVENANCE_KEYS = new Set([
  "source_type",
  "actor_id",
  "observed_at",
  "supersession_reason",
]);
const CORE_FILTER_KEYS = new Set([
  "namespaces",
  "namespace_prefix",
  "statuses",
  "service_levels",
  "effective_range",
  "created_range",
  "blind_tokens_any",
  "blind_tokens_all",
]);
const CONTENT_FILTER_KEYS = new Set([
  "kinds",
  "tags_any",
  "tags_all",
  "lexical_query",
]);

export class AmsError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = "AmsError";
    this.code = code;
    if (details !== undefined) this.details = details;
  }

  toJSON() {
    const error = { code: this.code, message: this.message };
    if (this.details !== undefined) error.details = this.details;
    return { error };
  }
}

function notFound() {
  // Section 3.1.2: missing, forgotten, blocked, and unauthorized lookups
  // MUST return an indistinguishable NOT_FOUND response.
  return new AmsError("NOT_FOUND", "Resource not found.");
}

// --- RFC 8785 JCS, Base64url, SHA-256, and AES-256-GCM helpers ---

export function jcs(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new AmsError("INVALID_REQUEST", "Non-finite number is invalid in JCS.");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map(item => (item === undefined ? "null" : jcs(item))).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value)
      .filter(k => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + keys.map(k => `${JSON.stringify(k)}:${jcs(value[k])}`).join(",") + "}";
  }
  throw new AmsError("INVALID_REQUEST", `Unsupported JCS value type: ${t}`);
}

export function base64urlEncode(buf) {
  return Buffer.from(buf).toString("base64url");
}

export function base64urlDecode(str) {
  if (typeof str !== "string" || str.length === 0 || !B64URL_RE.test(str)) {
    throw new AmsError("INVALID_REQUEST", "Invalid unpadded base64url encoding.");
  }
  if (str.length % 4 === 1) {
    throw new AmsError("INVALID_REQUEST", "Invalid base64url length.");
  }
  const buf = Buffer.from(str, "base64url");
  if (buf.toString("base64url") !== str) {
    throw new AmsError("INVALID_REQUEST", "Non-canonical base64url encoding.");
  }
  return buf;
}

export function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

export function isValidId(id) {
  return typeof id === "string" && ID_RE.test(id);
}

export function isValidTimestamp(ts) {
  if (typeof ts !== "string") return false;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(ts)) {
    return false;
  }
  return !Number.isNaN(Date.parse(ts));
}

function parseTimeMs(ts) {
  return Date.parse(ts);
}

function clone(obj) {
  return obj === undefined ? undefined : structuredClone(obj);
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function arraysEqual(a, b) {
  return Array.isArray(a) && Array.isArray(b) &&
    a.length === b.length && a.every((v, i) => v === b[i]);
}

// Section 2.2.1: AAD construction over the exact 12 record fields + aad_version, alg, key_id
export function buildRecordAad(record) {
  if (!isPlainObject(record) || !isPlainObject(record.sealed_payload)) {
    throw new AmsError("INVALID_REQUEST", "Record and sealed_payload are required to build AAD.");
  }
  const obj = {
    schema_version: record.schema_version,
    record_id: record.record_id,
    lineage_id: record.lineage_id,
    version: record.version,
    owner_id: record.owner_id,
    namespace: record.namespace,
    service_level: record.service_level,
    supersedes: record.supersedes,
    expires_at: record.expires_at,
    effective_at: record.effective_at ?? null,
    provenance: record.provenance,
    blind_tokens: record.blind_tokens ?? [],
    aad_version: record.sealed_payload.aad_version,
    alg: record.sealed_payload.alg,
    key_id: record.sealed_payload.key_id,
  };
  for (const field of [
    "schema_version", "record_id", "lineage_id", "version", "owner_id",
    "namespace", "service_level", "provenance", "aad_version", "alg", "key_id",
  ]) {
    if (obj[field] === undefined || obj[field] === null) {
      throw new AmsError("INVALID_REQUEST", `Missing required AAD field: ${field}`);
    }
  }
  if (obj.supersedes === undefined || obj.expires_at === undefined) {
    throw new AmsError("INVALID_REQUEST", "supersedes and expires_at must be explicit in AAD.");
  }
  return Buffer.from(jcs(obj), "utf8");
}

export function computeContentHash(record) {
  if (record.service_level === "sealed" || record.service_level === "connected_share") {
    const raw = base64urlDecode(record.sealed_payload.ciphertext);
    return `sha256:${sha256Hex(raw)}`;
  }
  if (record.service_level === "connected_assist") {
    return `sha256:${sha256Hex(Buffer.from(jcs(record.payload), "utf8"))}`;
  }
  throw new AmsError("INVALID_REQUEST", `Unknown service_level: ${record.service_level}`);
}

// Client-side AES-256-GCM encryption/decryption conforming to Section 2.2.1
export function encryptSealedRecord(keyBytes, recordMetadata, payload, {
  key_id,
  nonce = undefined,
  nonceTracker = null,
} = {}) {
  const key = Buffer.isBuffer(keyBytes) ? keyBytes : Buffer.from(keyBytes);
  if (key.length !== 32) {
    throw new AmsError("INVALID_REQUEST", "AES-256-GCM requires a 32-byte key.");
  }
  if (typeof key_id !== "string" || key_id.length === 0) {
    throw new AmsError("INVALID_REQUEST", "key_id is required.");
  }
  validatePlaintextPayload(payload);

  const iv = nonce === undefined
    ? randomBytes(12)
    : (typeof nonce === "string" ? base64urlDecode(nonce) : Buffer.from(nonce));
  if (iv.length !== 12) {
    throw new AmsError("INVALID_REQUEST", "AES-256-GCM nonce must be 12 bytes.");
  }
  const nonceB64 = base64urlEncode(iv);
  if (nonceTracker) {
    const keyFingerprint = sha256Hex(key);
    let used = nonceTracker.get(keyFingerprint);
    if (!used) {
      used = new Set();
      nonceTracker.set(keyFingerprint, used);
    }
    if (used.has(nonceB64)) {
      throw new AmsError("INVALID_REQUEST", "Nonce reuse detected for encryption key.");
    }
    used.add(nonceB64);
  }

  const sealedStub = {
    alg: "AES-256-GCM",
    key_id,
    nonce: nonceB64,
    aad_version: AAD_VERSION,
    aad_fields: [...AAD_FIELDS],
    ciphertext: "",
  };
  const draft = { ...recordMetadata, payload: null, sealed_payload: sealedStub };
  const aad = buildRecordAad(draft);

  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([
    cipher.update(Buffer.from(jcs(payload), "utf8")),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  sealedStub.ciphertext = base64urlEncode(Buffer.concat([ct, tag]));

  return {
    ...recordMetadata,
    payload: null,
    sealed_payload: sealedStub,
  };
}

export function decryptSealedRecord(keyBytes, record) {
  const key = Buffer.isBuffer(keyBytes) ? keyBytes : Buffer.from(keyBytes);
  if (key.length !== 32) {
    throw new AmsError("INVALID_REQUEST", "AES-256-GCM requires a 32-byte key.");
  }
  if (!isPlainObject(record) || !isPlainObject(record.sealed_payload)) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "sealed_payload object is required.");
  }
  const sp = record.sealed_payload;
  if (sp.alg !== "AES-256-GCM" || sp.aad_version !== AAD_VERSION || !arraysEqual(sp.aad_fields, AAD_FIELDS)) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "Invalid sealed_payload cryptographic header.");
  }
  const iv = base64urlDecode(sp.nonce);
  if (iv.length !== 12) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "Invalid nonce length.");
  }
  const raw = base64urlDecode(sp.ciphertext);
  if (raw.length < 16) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "Ciphertext too short.");
  }
  const ct = raw.subarray(0, raw.length - 16);
  const tag = raw.subarray(raw.length - 16);
  const aad = buildRecordAad(record);

  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  let plainBuf;
  try {
    plainBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new AmsError("GRANT_DENIED", "AEAD authentication failed.");
  }
  let parsed;
  try {
    parsed = JSON.parse(plainBuf.toString("utf8"));
  } catch {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "Decrypted payload is not valid JSON.");
  }
  validatePlaintextPayload(parsed);
  return parsed;
}

// --- Section 6.4 Connected-Share client key management & ShareDelivery ---

export function generateShareRecipientKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicKeyDer = publicKey.export({ type: "spki", format: "der" });
  return {
    publicKey,
    privateKey,
    public_key_spki: base64urlEncode(publicKeyDer),
    fingerprint: `sha256:${sha256Hex(publicKeyDer)}`,
  };
}

export function generateShareSenderKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicKeyDer = publicKey.export({ type: "spki", format: "der" });
  return {
    publicKey,
    privateKey,
    public_key_spki: base64urlEncode(publicKeyDer),
    fingerprint: `sha256:${sha256Hex(publicKeyDer)}`,
  };
}

export class VerifiedRecipientRegistry {
  constructor() {
    this.bindings = new Map(); // recipient_id -> { latestVersion, keys: Map<string, binding> }
  }

  registerVerifiedKey({
    recipient_id,
    recipient_key_id,
    recipient_key_version,
    public_key_spki,
    fingerprint,
    confirmed_out_of_band = false,
  }) {
    if (!confirmed_out_of_band) {
      throw new AmsError("GRANT_DENIED", "Recipient key binding requires out-of-band Principal verification.");
    }
    if (!isValidId(recipient_id) || !isValidId(recipient_key_id)) {
      throw new AmsError("INVALID_REQUEST", "Invalid recipient_id or recipient_key_id.");
    }
    if (!Number.isInteger(recipient_key_version) || recipient_key_version < 1) {
      throw new AmsError("INVALID_REQUEST", "recipient_key_version must be a positive integer.");
    }
    const der = base64urlDecode(public_key_spki);
    const computedFp = `sha256:${sha256Hex(der)}`;
    if (fingerprint !== computedFp) {
      throw new AmsError("GRANT_DENIED", "Recipient key fingerprint verification failed.");
    }

    let entry = this.bindings.get(recipient_id);
    if (!entry) {
      entry = { latestVersion: 0, keys: new Map() };
      this.bindings.set(recipient_id, entry);
    }
    if (recipient_key_version <= entry.latestVersion) {
      throw new AmsError("GRANT_DENIED", "Recipient key version rollback is prohibited.");
    }
    for (const prev of entry.keys.values()) {
      if (prev.status === "verified") prev.status = "superseded";
    }
    const keyTag = `${recipient_key_id}:${recipient_key_version}`;
    const binding = {
      recipient_id,
      recipient_key_id,
      recipient_key_version,
      public_key_spki,
      fingerprint: computedFp,
      status: "verified",
    };
    entry.latestVersion = recipient_key_version;
    entry.keys.set(keyTag, binding);
    return clone(binding);
  }

  revokeKey(recipient_id, recipient_key_id, recipient_key_version) {
    const entry = this.bindings.get(recipient_id);
    if (!entry) throw notFound();
    const binding = entry.keys.get(`${recipient_key_id}:${recipient_key_version}`);
    if (!binding) throw notFound();
    binding.status = "revoked";
    return clone(binding);
  }

  assertValidBinding(recipient_id, recipient_key_id, recipient_key_version) {
    const entry = this.bindings.get(recipient_id);
    if (!entry) {
      throw new AmsError("GRANT_DENIED", "Unverified recipient key binding.");
    }
    const binding = entry.keys.get(`${recipient_key_id}:${recipient_key_version}`);
    if (!binding) {
      throw new AmsError("GRANT_DENIED", "Unknown or substituted recipient key binding.");
    }
    if (binding.status === "revoked") {
      throw new AmsError("GRANT_DENIED", "Recipient key has been revoked.");
    }
    if (binding.status !== "verified" || recipient_key_version < entry.latestVersion) {
      throw new AmsError("GRANT_DENIED", "Superseded or rolled-back recipient key binding.");
    }
    return clone(binding);
  }
}

function shareDeliveryMetadata(delivery) {
  return {
    source_record_id: delivery.source_record_id,
    version: delivery.version,
    grant_id: delivery.grant_id,
    recipient_id: delivery.recipient_id,
    recipient_key_id: delivery.recipient_key_id,
    recipient_key_version: delivery.recipient_key_version,
    expires_at: delivery.expires_at,
    suite: delivery.suite,
  };
}

// Section 6.4.2: Client decrypts locally and re-encrypts to verified recipient
// without ever disclosing the stored record key.
export function createShareDelivery({
  record,
  recordKey,
  grant,
  recipientRegistry,
  senderPrivateKey,
  expires_at = undefined,
  suite = SHARE_DELIVERY_SUITE,
  now = new Date().toISOString(),
}) {
  if (suite !== SHARE_DELIVERY_SUITE) {
    throw new AmsError("INVALID_REQUEST", `Unsupported ShareDelivery suite: ${suite}`);
  }
  if (!record || record.service_level !== "connected_share") {
    throw new AmsError("UNSUPPORTED_FOR_SERVICE_LEVEL", "ShareDelivery requires a connected_share record.");
  }
  if (!grant || !grant.permissions?.share) {
    throw new AmsError("GRANT_DENIED", "Active share grant is required.");
  }
  if (!grant.scope?.record_ids?.includes(record.record_id)) {
    throw new AmsError("GRANT_DENIED", "Record is outside the share grant scope.");
  }
  const nowMs = parseTimeMs(now);
  if (nowMs < parseTimeMs(grant.issued_at) || nowMs >= parseTimeMs(grant.expires_at) || grant.revoked_at) {
    throw new AmsError("GRANT_DENIED", "Share grant is not currently valid.");
  }
  if (record.expires_at && nowMs >= parseTimeMs(record.expires_at)) {
    throw new AmsError("GRANT_DENIED", "Target record has expired.");
  }

  const binding = recipientRegistry.assertValidBinding(
    grant.recipient_id,
    grant.recipient_key_id,
    grant.recipient_key_version,
  );

  // Compute delivery expiry <= grant.expires_at and <= record.expires_at (if set)
  let effectiveExpiry = expires_at ?? grant.expires_at;
  if (parseTimeMs(effectiveExpiry) > parseTimeMs(grant.expires_at)) {
    throw new AmsError("INVALID_REQUEST", "ShareDelivery expiry exceeds grant expiry.");
  }
  if (record.expires_at && parseTimeMs(effectiveExpiry) > parseTimeMs(record.expires_at)) {
    if (expires_at) {
      throw new AmsError("INVALID_REQUEST", "ShareDelivery expiry exceeds record expiry.");
    }
    effectiveExpiry = record.expires_at;
  }
  if (parseTimeMs(effectiveExpiry) <= nowMs) {
    throw new AmsError("INVALID_REQUEST", "ShareDelivery expiry must be in the future.");
  }

  // Authenticate and decrypt locally using recordKey (never disclosed to recipient or Store)
  const payload = decryptSealedRecord(recordKey, record);

  const meta = {
    source_record_id: record.record_id,
    version: record.version,
    grant_id: grant.grant_id,
    recipient_id: grant.recipient_id,
    recipient_key_id: binding.recipient_key_id,
    recipient_key_version: binding.recipient_key_version,
    expires_at: effectiveExpiry,
    suite,
  };
  const aad = Buffer.from(jcs(meta), "utf8");

  // Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM
  const eph = createECDH("prime256v1");
  eph.generateKeys();
  const ephPub = eph.getPublicKey(); // 65 bytes uncompressed
  const recipientPubObj = createPublicKey({
    key: base64urlDecode(binding.public_key_spki),
    format: "der",
    type: "spki",
  });
  // Extract uncompressed EC point from SPKI DER using Node diffieHellman
  const ephPrivObj = createPrivateKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: base64urlEncode(ephPub.subarray(1, 33)),
      y: base64urlEncode(ephPub.subarray(33, 65)),
      d: base64urlEncode(eph.getPrivateKey()),
    },
    format: "jwk",
  });
  const sharedSecret = diffieHellman({
    privateKey: ephPrivObj,
    publicKey: recipientPubObj,
  });
  const nonce = randomBytes(12);
  const encKey = Buffer.from(hkdfSync("sha256", sharedSecret, nonce, Buffer.from(suite, "utf8"), 32));

  const cipher = createCipheriv("aes-256-gcm", encKey, nonce);
  cipher.setAAD(aad);
  const ct = Buffer.concat([
    cipher.update(Buffer.from(jcs(payload), "utf8")),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  const ctAndTag = Buffer.concat([ct, tag]);

  // Cryptographically bind ciphertext and JCS(meta) to authenticated sender
  const sig = cryptoSign(
    "sha256",
    Buffer.concat([aad, ephPub, nonce, ctAndTag]),
    { key: senderPrivateKey, dsaEncoding: "ieee-p1363" },
  );

  const envelopeBytes = Buffer.concat([ephPub, nonce, sig, ctAndTag]);
  return {
    ...meta,
    ciphertext: base64urlEncode(envelopeBytes),
  };
}

export function openShareDelivery({
  delivery,
  recipientPrivateKey,
  expectedSenderPublicKey,
  expectedGrantId,
  expectedRecipientId,
  expectedKeyId,
  expectedKeyVersion,
  expectedRecordId,
  expectedVersion,
  now = new Date().toISOString(),
}) {
  if (!isPlainObject(delivery)) {
    throw new AmsError("INVALID_REQUEST", "ShareDelivery object is required.");
  }
  if (delivery.suite !== SHARE_DELIVERY_SUITE) {
    throw new AmsError("INVALID_REQUEST", `Unsupported ShareDelivery suite: ${delivery.suite}`);
  }
  if (!isValidTimestamp(delivery.expires_at) || parseTimeMs(now) >= parseTimeMs(delivery.expires_at)) {
    throw new AmsError("GRANT_DENIED", "ShareDelivery has expired.");
  }
  if (
    delivery.grant_id !== expectedGrantId ||
    delivery.recipient_id !== expectedRecipientId ||
    delivery.recipient_key_id !== expectedKeyId ||
    delivery.recipient_key_version !== expectedKeyVersion ||
    delivery.source_record_id !== expectedRecordId ||
    delivery.version !== expectedVersion
  ) {
    throw new AmsError("GRANT_DENIED", "ShareDelivery metadata does not match expected binding.");
  }

  const raw = base64urlDecode(delivery.ciphertext);
  // 65 (ephPub) + 12 (nonce) + 64 (ECDSA P-256 ieee-p1363 sig) + >=16 (tag)
  if (raw.length < 65 + 12 + 64 + 16) {
    throw new AmsError("GRANT_DENIED", "Malformed ShareDelivery ciphertext.");
  }
  const ephPub = raw.subarray(0, 65);
  const nonce = raw.subarray(65, 77);
  const sig = raw.subarray(77, 141);
  const ctAndTag = raw.subarray(141);
  if (ephPub[0] !== 0x04) {
    throw new AmsError("GRANT_DENIED", "Invalid ephemeral public key format.");
  }

  const meta = shareDeliveryMetadata(delivery);
  const aad = Buffer.from(jcs(meta), "utf8");

  const senderPubKey = typeof expectedSenderPublicKey === "string"
    ? createPublicKey({ key: base64urlDecode(expectedSenderPublicKey), format: "der", type: "spki" })
    : expectedSenderPublicKey;
  const sigOk = cryptoVerify(
    "sha256",
    Buffer.concat([aad, ephPub, nonce, ctAndTag]),
    { key: senderPubKey, dsaEncoding: "ieee-p1363" },
    sig,
  );
  if (!sigOk) {
    throw new AmsError("GRANT_DENIED", "ShareDelivery sender signature verification failed.");
  }

  const ephPubObj = createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: base64urlEncode(ephPub.subarray(1, 33)),
      y: base64urlEncode(ephPub.subarray(33, 65)),
    },
    format: "jwk",
  });
  let sharedSecret;
  try {
    sharedSecret = diffieHellman({
      privateKey: recipientPrivateKey,
      publicKey: ephPubObj,
    });
  } catch {
    throw new AmsError("GRANT_DENIED", "ECDH key agreement failed.");
  }

  const encKey = Buffer.from(hkdfSync("sha256", sharedSecret, nonce, Buffer.from(delivery.suite, "utf8"), 32));
  const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
  const tag = ctAndTag.subarray(ctAndTag.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", encKey, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  let plainBuf;
  try {
    plainBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new AmsError("GRANT_DENIED", "ShareDelivery AEAD decryption failed.");
  }
  const parsed = JSON.parse(plainBuf.toString("utf8"));
  validatePlaintextPayload(parsed);
  return parsed;
}

// --- Validation Helpers ---

function validatePlaintextPayload(payload) {
  if (!isPlainObject(payload)) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "payload must be an object.");
  }
  if (typeof payload.kind !== "string" || payload.kind.length === 0) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "payload.kind is required.");
  }
  if (typeof payload.statement !== "string" || payload.statement.length === 0) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "payload.statement is required.");
  }
  if (payload.structured !== undefined && !isPlainObject(payload.structured)) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "payload.structured must be an object.");
  }
  if (payload.tags !== undefined && (!Array.isArray(payload.tags) || !payload.tags.every(t => typeof t === "string"))) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "payload.tags must be an array of strings.");
  }
  if (payload.locale !== undefined && typeof payload.locale !== "string") {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "payload.locale must be a string.");
  }
}

function validateSealedPayloadObject(sp) {
  if (!isPlainObject(sp)) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "sealed_payload must be an object.");
  }
  if (sp.alg !== "AES-256-GCM") {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "sealed_payload.alg must be AES-256-GCM.");
  }
  if (typeof sp.key_id !== "string" || sp.key_id.length === 0) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "sealed_payload.key_id is required.");
  }
  if (sp.aad_version !== AAD_VERSION) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", `sealed_payload.aad_version must be ${AAD_VERSION}.`);
  }
  if (!arraysEqual(sp.aad_fields, AAD_FIELDS)) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "sealed_payload.aad_fields must match Section 2.2.1 exact list.");
  }
  let nonceBuf;
  let ctBuf;
  try {
    nonceBuf = base64urlDecode(sp.nonce);
    ctBuf = base64urlDecode(sp.ciphertext);
  } catch (err) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", err.message);
  }
  if (nonceBuf.length !== 12) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "sealed_payload.nonce must decode to 12 bytes.");
  }
  if (ctBuf.length < 16) {
    throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "sealed_payload.ciphertext must include 16-byte tag.");
  }
}

function validateProvenance(prov, serviceLevel, version) {
  if (!isPlainObject(prov)) {
    throw new AmsError("INVALID_REQUEST", "provenance object is required.");
  }
  if (!PROVENANCE_SOURCE_TYPES.includes(prov.source_type)) {
    throw new AmsError("INVALID_REQUEST", "Invalid provenance.source_type.");
  }
  if (typeof prov.actor_id !== "string" || prov.actor_id.length === 0) {
    throw new AmsError("INVALID_REQUEST", "provenance.actor_id is required.");
  }
  if (!isValidTimestamp(prov.observed_at)) {
    throw new AmsError("INVALID_REQUEST", "provenance.observed_at must be a valid RFC 3339 timestamp.");
  }
  if (version === 1 && prov.supersession_reason !== undefined) {
    throw new AmsError("INVALID_REQUEST", "provenance.supersession_reason must be omitted for version 1.");
  }
  if (version > 1 && !SUPERSESSION_REASONS.includes(prov.supersession_reason)) {
    throw new AmsError("INVALID_REQUEST", "Valid provenance.supersession_reason is required for version > 1.");
  }
  if (prov.confidence !== undefined) {
    if (typeof prov.confidence !== "number" || prov.confidence < 0 || prov.confidence > 1) {
      throw new AmsError("INVALID_REQUEST", "provenance.confidence must be in [0.0, 1.0].");
    }
    if (prov.source_type === "user_explicit" && prov.confidence !== 1.0) {
      throw new AmsError("INVALID_REQUEST", "provenance.confidence must be 1.0 or omitted for user_explicit.");
    }
  }
  // Section 2.3 rule 2: In Sealed and Share, visible provenance MUST be limited to
  // source_type, opaque actor_id, observed_at, and required supersession_reason.
  if (serviceLevel === "sealed" || serviceLevel === "connected_share") {
    for (const k of Object.keys(prov)) {
      if (!BLIND_PROVENANCE_KEYS.has(k)) {
        throw new AmsError(
          "INVALID_SERVICE_LEVEL_PAYLOAD",
          `Disallowed envelope provenance field '${k}' in ${serviceLevel} profile.`,
        );
      }
    }
  }
}

// Section 4.8.1: Exact aggregate forget status computation
export function computeForgetStatus(results, logicalDeletionEffective = true, propagationStarted = true) {
  if (!logicalDeletionEffective) return "failed";
  if (!Array.isArray(results) || results.length === 0) return "failed";

  const dispositions = [];
  let primaryDisposition = null;

  for (const entry of results) {
    if (!FORGET_DISPOSITIONS.includes(entry.disposition)) {
      throw new AmsError("INVALID_REQUEST", `Invalid forget disposition: ${entry.disposition}`);
    }
    if (entry.disposition === "deferred" && !entry.deadline && !entry.retention_policy_ref) {
      throw new AmsError("INVALID_REQUEST", "deferred result requires deadline or retention_policy_ref.");
    }
    if ((entry.disposition === "failed" || entry.disposition === "unverified") && !entry.reason_code) {
      throw new AmsError("INVALID_REQUEST", `${entry.disposition} result requires machine-readable reason_code.`);
    }
    if (entry.category === "primary_record") {
      primaryDisposition = entry.disposition;
    }
    dispositions.push(entry.disposition);

    if (Array.isArray(entry.artifacts)) {
      for (const art of entry.artifacts) {
        if (!FORGET_DISPOSITIONS.includes(art.disposition)) {
          throw new AmsError("INVALID_REQUEST", `Invalid artifact disposition: ${art.disposition}`);
        }
        if (art.disposition !== entry.disposition) {
          throw new AmsError("INVALID_REQUEST", "Artifact disposition must agree with parent category disposition.");
        }
        dispositions.push(art.disposition);
      }
    }
  }

  if (dispositions.some(d => d === "failed" || d === "deferred" || d === "unverified")) {
    return "partial";
  }
  if (dispositions.some(d => d === "pending" || d === "invalidated")) {
    return propagationStarted ? "in_progress" : "accepted";
  }
  const allFinal = dispositions.every(
    d => d === "deleted" || d === "crypto_erased" || d === "recomputed" || d === "not_applicable",
  );
  if (allFinal && (primaryDisposition === "deleted" || primaryDisposition === "crypto_erased")) {
    return "completed";
  }
  return "partial";
}

// Section 9.2-9.4 manifest validation (AMS-PLUGIN-001)
export function validatePluginManifest(manifest, hostSpecVersion = AMS_SPEC_VERSION) {
  const errors = [];
  if (!isPlainObject(manifest)) {
    return { valid: false, errors: ["Manifest must be a JSON object."] };
  }
  if (typeof manifest.id !== "string" || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(manifest.id)) {
    errors.push("id must be a reverse-DNS identifier.");
  }
  if (typeof manifest.name !== "string" || manifest.name.length === 0) {
    errors.push("name is required.");
  }
  if (typeof manifest.version !== "string" || !/^\d+\.\d+\.\d+/.test(manifest.version)) {
    errors.push("version must be a semantic version.");
  }
  if (typeof manifest.ams_version !== "string" || manifest.ams_version.length === 0) {
    errors.push("ams_version range is required.");
  } else if (!isSpecVersionCompatible(hostSpecVersion, manifest.ams_version)) {
    errors.push(`ams_version range '${manifest.ams_version}' excludes host spec version ${hostSpecVersion}.`);
  }
  if (!Array.isArray(manifest.profiles) || manifest.profiles.length === 0 ||
      !manifest.profiles.every(p => PROFILES.includes(p))) {
    errors.push("profiles must be a non-empty subset of AMS profiles.");
  }
  if (!isPlainObject(manifest.capabilities)) {
    errors.push("capabilities object is required.");
  } else {
    const cap = manifest.capabilities;
    const validOps = new Set([
      "add", "search", "get", "update", "forget", "explain",
      "export", "import", "issue_grant", "get_grant", "revoke_grant", "get_forget_report",
    ]);
    if (!Array.isArray(cap.operations) || cap.operations.length === 0 ||
        !cap.operations.every(op => validOps.has(op))) {
      errors.push("capabilities.operations must be a non-empty valid operation subset.");
    }
    if (!Array.isArray(cap.service_levels) || cap.service_levels.length === 0 ||
        !cap.service_levels.every(sl => SERVICE_LEVELS.includes(sl))) {
      errors.push("capabilities.service_levels must be a non-empty subset of sealed, connected_share, connected_assist.");
    }
    if (cap.embeddings !== "none" && cap.embeddings !== "assist-opt-in") {
      errors.push("capabilities.embeddings must be 'none' or 'assist-opt-in'.");
    }
    const ddp = cap.derived_data_propagation;
    if (
      !isPlainObject(ddp) ||
      typeof ddp.enabled !== "boolean" ||
      !Array.isArray(ddp.scope)
    ) {
      errors.push("capabilities.derived_data_propagation must declare { enabled: boolean, scope: string[] }.");
    }
    if (typeof cap.exposure_recording !== "boolean") {
      errors.push("capabilities.exposure_recording must be boolean.");
    }
    if (!["technical", "contractual", "organizational", "unknown"].includes(cap.grant_enforcement)) {
      errors.push("capabilities.grant_enforcement must be technical|contractual|organizational|unknown.");
    }
    if (typeof cap.loss_reporting !== "boolean") {
      errors.push("capabilities.loss_reporting must be boolean.");
    }
  }
  if (typeof manifest.entry !== "string" || manifest.entry.length === 0) {
    errors.push("entry is required.");
  }
  if (!isPlainObject(manifest.mcp)) {
    errors.push("mcp binding descriptor is required.");
  } else {
    if (typeof manifest.mcp.binding_version !== "string") {
      errors.push("mcp.binding_version is required.");
    }
    if (manifest.mcp.namespace !== "ams.") {
      errors.push("mcp.namespace must be 'ams.'.");
    }
    if (!Array.isArray(manifest.mcp.tools) || manifest.mcp.tools.length === 0) {
      errors.push("mcp.tools must be a non-empty array.");
    } else {
      for (const tool of manifest.mcp.tools) {
        if (!tool.name?.startsWith("ams.")) {
          errors.push(`Tool '${tool.name}' must be in 'ams.' namespace.`);
        }
        if (tool.name === "ams.forget" && tool.annotations?.destructiveHint !== true) {
          errors.push("ams.forget must be annotated destructiveHint: true.");
        }
        if (["ams.get", "ams.search", "ams.explain", "ams.get_grant", "ams.get_forget_report"].includes(tool.name) &&
            tool.annotations?.readOnlyHint !== true) {
          errors.push(`${tool.name} must be annotated readOnlyHint: true.`);
        }
      }
    }
  }
  if (!isPlainObject(manifest.permissions)) {
    errors.push("permissions object is required.");
  }
  return { valid: errors.length === 0, errors };
}

function parseSemver(v) {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(String(v));
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

export function isSpecVersionCompatible(version, range) {
  const ver = parseSemver(version);
  if (!ver) return false;
  const parts = String(range).trim().split(/\s+/);
  for (const part of parts) {
    const m = /^(>=|<=|>|<|=)?(\d+\.\d+\.\d+)$/.exec(part);
    if (!m) return false;
    const op = m[1] || "=";
    const target = parseSemver(m[2]);
    const cmp = compareSemver(ver, target);
    if (op === ">=" && !(cmp >= 0)) return false;
    if (op === "<=" && !(cmp <= 0)) return false;
    if (op === ">" && !(cmp > 0)) return false;
    if (op === "<" && !(cmp < 0)) return false;
    if (op === "=" && !(cmp === 0)) return false;
  }
  return true;
}

// --- Core AMS Store Reference Implementation ---

const DEFAULT_CAPABILITIES = Object.freeze({
  operations: [
    "add", "search", "get", "update", "forget", "explain",
    "export", "import", "issue_grant", "get_grant", "revoke_grant", "get_forget_report",
  ],
  service_levels: ["sealed", "connected_share", "connected_assist"],
  embeddings: "none",
  derived_data_propagation: {
    enabled: true,
    scope: [...FORGET_CATEGORIES],
  },
  exposure_recording: true,
  grant_enforcement: "technical",
  loss_reporting: true,
});

export class AmsStore {
  constructor({
    store_id = `store_${randomUUID().slice(0, 8)}`,
    owner_id = "usr_default",
    capabilities = DEFAULT_CAPABILITIES,
    clock = () => new Date().toISOString(),
    onAuditAppend = null,
    supported_ams_major = 0,
  } = {}) {
    this.store_id = store_id;
    this.owner_id = owner_id;
    this.capabilities = clone(capabilities);
    this.clock = clock;
    this.onAuditAppend = onAuditAppend;
    this.supported_ams_major = supported_ams_major;

    this.records = new Map(); // record_id -> MemoryRecord
    this.lineages = new Map(); // lineage_id -> string[] (record_ids in version order)
    this.usedIds = new Set(); // permanently blocks ID reuse (Section 3.2 & 4.4)
    this.derivedFrom = new Map(); // record_id -> string[] (mandatory durable derivation links)
    this.derivedArtifacts = new Map(); // artifact_id -> artifact descriptor
    this.tombstones = new Map(); // record_id -> Tombstone
    this.revocations = []; // durable grant & opt-in revocations
    this.deletionEpoch = 0;
    this.forgetReports = new Map(); // request_id -> { target_record_id, report }
    this.grants = new Map(); // grant_id -> { grant, state, consumed_execution_id }
    this.reservations = new Map(); // record_id -> { owner_id, namespace, service_level, expires_at, consumed }
    this.exposures = []; // append-only ExposureEvent[]
    this.idempotencyReceipts = new Map(); // key -> { fingerprint, record_id, committed_at, erased }
    this.cursors = new Map(); // cursor -> descriptor
    this.shareDeliveries = new Map(); // delivery_id -> { delivery_id, delivery, derived_from, grant_id, active }
    this.assistOptIn = {
      enabled: false,
      opted_in_at: null,
      notice_digest: null,
      consent_ref: null,
      disclosure_summary: null,
      embeddings_disclosure: null,
    };
  }

  now(ctx = null) {
    return ctx?.now ?? this.clock();
  }

  _requireCapability(op) {
    if (!this.capabilities.operations.includes(op)) {
      throw new AmsError("UNSUPPORTED_FOR_SERVICE_LEVEL", `Operation '${op}' is not declared in plugin capabilities.`);
    }
  }

  _requireServiceLevelCapability(sl) {
    if (!SERVICE_LEVELS.includes(sl)) {
      throw new AmsError("INVALID_REQUEST", `Unknown service_level: ${sl}`);
    }
    if (!this.capabilities.service_levels.includes(sl)) {
      throw new AmsError("UNSUPPORTED_FOR_SERVICE_LEVEL", `Service level '${sl}' is not supported by this plugin.`);
    }
  }

  _isPrincipal(ctx) {
    if (!ctx) return false;
    if (ctx.delegated === true || ctx.is_principal === false) return false;
    if (ctx.principal_id && ctx.principal_id === this.owner_id) return true;
    if (ctx.is_principal === true && ctx.actor_id === this.owner_id) return true;
    return false;
  }

  _requirePrincipal(ctx, operation = "operation") {
    if (!this._isPrincipal(ctx)) {
      throw new AmsError("GRANT_DENIED", `Authenticated owning Principal is required for ${operation}.`);
    }
  }

  _validateTokenBoundary(ctx, requiredServiceLevel) {
    if (!ctx?.token) return;
    const tok = ctx.token;
    if (tok.expires_at && parseTimeMs(this.now(ctx)) >= parseTimeMs(tok.expires_at)) {
      throw new AmsError("GRANT_DENIED", "Access token has expired.");
    }
    if (tok.subject_id && tok.subject_id !== this.owner_id) {
      throw new AmsError("GRANT_DENIED", "Token subject mismatch.");
    }
    const expectedProfile = SERVICE_LEVEL_TO_PROFILE[requiredServiceLevel];
    if (tok.service_level && tok.service_level !== requiredServiceLevel) {
      throw new AmsError("GRANT_DENIED", `Token for '${tok.service_level}' cannot access '${requiredServiceLevel}'.`);
    }
    if (tok.profile && tok.profile !== expectedProfile) {
      throw new AmsError("GRANT_DENIED", `Token audience/profile '${tok.profile}' cannot access '${expectedProfile}'.`);
    }
    if (tok.audience && tok.audience !== expectedProfile && tok.audience !== requiredServiceLevel) {
      throw new AmsError("GRANT_DENIED", `Token audience '${tok.audience}' mismatch for '${expectedProfile}'.`);
    }
  }

  _effectiveStatus(rec, nowIso) {
    if (!rec || this.tombstones.has(rec.record_id)) return "forgotten";
    if (rec.status === "superseded") return "superseded";
    if (rec.expires_at && parseTimeMs(nowIso) >= parseTimeMs(rec.expires_at)) {
      return "expired";
    }
    return rec.status;
  }

  _materializeRecord(rec, nowIso) {
    const out = clone(rec);
    out.status = this._effectiveStatus(rec, nowIso);
    return out;
  }

  _allTransitiveSources(recordId, visited = new Set()) {
    const direct = this.derivedFrom.get(recordId) || [];
    for (const src of direct) {
      if (!visited.has(src)) {
        visited.add(src);
        this._allTransitiveSources(src, visited);
      }
    }
    return [...visited];
  }

  // --- Durable ExposureEvent protocol (Section 5.7 & 5.8) ---

  _appendExposureEvent(evt) {
    if (!EXPOSURE_OUTCOMES.includes(evt.outcome)) {
      throw new AmsError("INVALID_REQUEST", `Invalid exposure outcome: ${evt.outcome}`);
    }
    const record = Object.freeze({
      event_id: `exp_${randomUUID().replace(/-/g, "").slice(0, 16)}`,
      attempt_id: evt.attempt_id,
      occurred_at: evt.occurred_at,
      subject_id: this.owner_id,
      ...(evt.grant_id ? { grant_id: evt.grant_id } : {}),
      actor_id: evt.actor_id,
      recipient_id: evt.recipient_id,
      action: evt.action,
      scope_ref: evt.scope_ref,
      purpose: evt.purpose,
      profile: evt.profile,
      outcome: evt.outcome,
      ...(evt.execution_id ? { execution_id: evt.execution_id } : {}),
      ...(evt.reason_code ? { reason_code: evt.reason_code } : {}),
    });
    if (typeof this.onAuditAppend === "function") {
      // If audit log persistence fails, throw to block disclosure/processing fail-closed!
      this.onAuditAppend(record);
    }
    this.exposures.push(record);
    return clone(record);
  }

  getExposureEvents(ctx) {
    this._requirePrincipal(ctx, "audit_history");
    return this.exposures.map(e => clone(e));
  }

  // Reject attempts to modify or delete exposure log (AMS-CORE-EXPOSURE-001)
  modifyExposureEvent() {
    throw new AmsError("GRANT_DENIED", "ExposureEvent log is append-only and immutable.");
  }

  deleteExposureEvent() {
    throw new AmsError("GRANT_DENIED", "ExposureEvent log is append-only and immutable.");
  }

  // Section 5.7: On recovery reconcile incomplete attempts as "unknown"
  reconcileIncompleteAttempts(ctx = null) {
    const nowIso = this.now(ctx);
    const byAttempt = new Map();
    for (const ev of this.exposures) {
      if (!byAttempt.has(ev.attempt_id)) byAttempt.set(ev.attempt_id, []);
      byAttempt.get(ev.attempt_id).push(ev);
    }
    const reconciled = [];
    for (const [attemptId, list] of byAttempt.entries()) {
      const hasOutcome = list.some(e => e.outcome !== "authorized");
      if (!hasOutcome) {
        const start = list[0];
        const unk = this._appendExposureEvent({
          attempt_id: attemptId,
          occurred_at: nowIso,
          grant_id: start.grant_id,
          actor_id: start.actor_id,
          recipient_id: start.recipient_id,
          action: start.action,
          scope_ref: start.scope_ref,
          purpose: start.purpose,
          profile: start.profile,
          outcome: "unknown",
          execution_id: start.execution_id,
          reason_code: "reconciled_incomplete_attempt",
        });
        reconciled.push(unk);
      }
    }
    return reconciled;
  }

  // --- Assist Opt-in & ID Reservations (Sections 5.1, 5.2.1, 6.5) ---

  setAssistOptIn(ctx, {
    enabled,
    notice_digest = null,
    consent_ref = null,
    disclosure_summary = null,
    embeddings_disclosure = null,
  }) {
    this._requirePrincipal(ctx, "set_assist_opt_in");
    if (typeof enabled !== "boolean") {
      throw new AmsError("INVALID_REQUEST", "enabled must be a boolean.");
    }
    const nowIso = this.now(ctx);
    if (enabled) {
      if (!notice_digest || !consent_ref) {
        throw new AmsError("INVALID_REQUEST", "Assist opt-in requires notice_digest and consent_ref.");
      }
      this.assistOptIn = {
        enabled: true,
        opted_in_at: nowIso,
        notice_digest,
        consent_ref,
        disclosure_summary,
        embeddings_disclosure,
      };
    } else {
      this.assistOptIn = {
        enabled: false,
        opted_in_at: null,
        notice_digest: null,
        consent_ref: null,
        disclosure_summary: null,
        embeddings_disclosure: null,
      };
      this.deletionEpoch += 1;
      this.revocations.push({
        source_store_id: this.store_id,
        owner_id: this.owner_id,
        target_type: "assist_opt_in",
        target_id: "assist_opt_in",
        revoked_at: nowIso,
        revocation_version: this.deletionEpoch,
      });
    }
    return clone(this.assistOptIn);
  }

  reserveRecordIds(ctx, { record_ids, namespace, service_level, expires_at }) {
    this._requirePrincipal(ctx, "reserve_record_ids");
    this._requireServiceLevelCapability(service_level);
    if (!Array.isArray(record_ids) || record_ids.length === 0) {
      throw new AmsError("INVALID_REQUEST", "record_ids must be a non-empty array.");
    }
    if (!isValidTimestamp(expires_at) || parseTimeMs(expires_at) <= parseTimeMs(this.now(ctx))) {
      throw new AmsError("INVALID_REQUEST", "Reservation expires_at must be a future timestamp.");
    }
    const reserved = [];
    for (const id of record_ids) {
      if (!isValidId(id) || this.usedIds.has(id) || this.reservations.has(id) || this.tombstones.has(id)) {
        throw new AmsError("INVALID_REQUEST", `Record ID '${id}' cannot be reserved.`);
      }
      const res = {
        record_id: id,
        owner_id: this.owner_id,
        namespace,
        service_level,
        expires_at,
        consumed: false,
      };
      this.reservations.set(id, res);
      reserved.push(clone(res));
    }
    return { reservations: reserved };
  }

  // --- DisclosureGrant Operations (Section 5.2, 5.2.1, 5.3, 5.4, 5.6) ---

  _computeGrantState(entry, nowIso) {
    if (entry.state === "revoked" || entry.grant.revoked_at) return "revoked";
    if (entry.state === "exhausted") return "exhausted";
    if (parseTimeMs(nowIso) >= parseTimeMs(entry.grant.expires_at)) return "expired";
    return entry.state; // "active" or "inactive"
  }

  _validateGrantSchema(grantInput, nowIso, { allowImportedTerminal = false } = {}) {
    if (!isPlainObject(grantInput)) {
      throw new AmsError("INVALID_REQUEST", "grant object is required.");
    }
    if (grantInput.grantor_id !== this.owner_id || grantInput.subject_id !== this.owner_id) {
      throw new AmsError("GRANT_DENIED", "grantor_id and subject_id must equal owning Principal.");
    }
    if (typeof grantInput.recipient_id !== "string" || grantInput.recipient_id.length === 0) {
      throw new AmsError("INVALID_REQUEST", "grant.recipient_id is required.");
    }
    if (typeof grantInput.purpose !== "string" || grantInput.purpose.length === 0) {
      throw new AmsError("INVALID_REQUEST", "grant.purpose is required.");
    }
    if (typeof grantInput.consent_ref !== "string" || grantInput.consent_ref.length === 0) {
      throw new AmsError("INVALID_REQUEST", "grant.consent_ref is required.");
    }
    if (!isValidTimestamp(grantInput.expires_at)) {
      throw new AmsError("INVALID_REQUEST", "grant.expires_at must be a valid RFC 3339 timestamp.");
    }
    if (!allowImportedTerminal && parseTimeMs(grantInput.expires_at) <= parseTimeMs(nowIso)) {
      throw new AmsError("INVALID_REQUEST", "grant.expires_at must be in the future.");
    }

    // Scope validation: record-level snapshot only, reject scope.fields or dynamic selectors
    if (!isPlainObject(grantInput.scope)) {
      throw new AmsError("INVALID_REQUEST", "grant.scope is required.");
    }
    for (const key of Object.keys(grantInput.scope)) {
      if (key !== "record_ids" && key !== "membership") {
        throw new AmsError("GRANT_DENIED", `Unsupported grant scope selector '${key}' (record-level snapshot only).`);
      }
    }
    if (grantInput.scope.membership !== "snapshot") {
      throw new AmsError("INVALID_REQUEST", "grant.scope.membership must be 'snapshot'.");
    }
    const rids = grantInput.scope.record_ids;
    if (!Array.isArray(rids) || rids.length === 0 || new Set(rids).size !== rids.length ||
        !rids.every(isValidId)) {
      throw new AmsError("INVALID_REQUEST", "grant.scope.record_ids must be a non-empty array of unique valid IDs.");
    }

    // Operations
    const ops = grantInput.operations;
    if (!Array.isArray(ops) || ops.length === 0 || !ops.every(op => ALLOWED_GRANT_OPERATIONS.includes(op))) {
      throw new AmsError("INVALID_REQUEST", "grant.operations must be a non-empty list of allowed operations.");
    }

    // Permissions: all 5 booleans MUST be explicit
    const perms = grantInput.permissions;
    if (!isPlainObject(perms)) {
      throw new AmsError("INVALID_REQUEST", "grant.permissions is required.");
    }
    for (const k of GRANT_PERMISSION_KEYS) {
      if (typeof perms[k] !== "boolean") {
        throw new AmsError("INVALID_REQUEST", `grant.permissions.${k} must be an explicit boolean.`);
      }
    }
    for (const k of Object.keys(perms)) {
      if (!GRANT_PERMISSION_KEYS.includes(k)) {
        throw new AmsError("GRANT_DENIED", `Unknown permission '${k}'.`);
      }
    }

    // Processor required for assist
    if (perms.assist && (typeof grantInput.processor_id !== "string" || grantInput.processor_id.length === 0)) {
      throw new AmsError("INVALID_REQUEST", "grant.processor_id is required when assist is enabled.");
    }

    // Constraints: fail-closed on unknown or unenforceable security constraints!
    const constraints = grantInput.constraints;
    if (!isPlainObject(constraints)) {
      throw new AmsError("INVALID_REQUEST", "grant.constraints is required.");
    }
    for (const k of Object.keys(constraints)) {
      if (!KNOWN_GRANT_CONSTRAINTS.includes(k)) {
        throw new AmsError("GRANT_DENIED", `Unknown or unsupported security constraint: '${k}'.`);
      }
    }
    if (typeof constraints.execution_id !== "string" || constraints.execution_id.length === 0) {
      throw new AmsError("INVALID_REQUEST", "grant.constraints.execution_id is required.");
    }
    if (constraints.embedding_allowed !== undefined && typeof constraints.embedding_allowed !== "boolean") {
      throw new AmsError("INVALID_REQUEST", "grant.constraints.embedding_allowed must be boolean.");
    }
    if (perms.persistent) {
      if (!isValidTimestamp(constraints.retention_until)) {
        throw new AmsError("INVALID_REQUEST", "grant.constraints.retention_until is required when persistent is true.");
      }
    } else if (constraints.retention_until !== undefined && !isValidTimestamp(constraints.retention_until)) {
      throw new AmsError("INVALID_REQUEST", "Invalid grant.constraints.retention_until.");
    }
  }

  issue_grant(ctx, { grant: grantInput }) {
    this._requireCapability("issue_grant");
    this._requirePrincipal(ctx, "issue_grant");
    const nowIso = this.now(ctx);
    if (grantInput?.grant_id !== undefined || grantInput?.issued_at !== undefined || grantInput?.revoked_at !== undefined) {
      throw new AmsError("INVALID_REQUEST", "grant_id, issued_at, and revoked_at are Store-assigned.");
    }
    this._validateGrantSchema(grantInput, nowIso);

    const hasIngest = grantInput.operations.includes("ingest");
    const hasNonIngest = grantInput.operations.some(op => op !== "ingest");
    let hasShareRecord = false;

    for (const rid of grantInput.scope.record_ids) {
      const existing = this.records.get(rid);
      const reservation = this.reservations.get(rid);
      if (existing && !this.tombstones.has(rid)) {
        if (existing.service_level === "connected_share") hasShareRecord = true;
      } else if (reservation && !reservation.consumed && parseTimeMs(reservation.expires_at) > parseTimeMs(nowIso)) {
        if (!hasIngest || hasNonIngest) {
          throw new AmsError("GRANT_DENIED", "Only 'ingest' operations may act on reserved record IDs.");
        }
        if (reservation.service_level === "connected_share") hasShareRecord = true;
      } else {
        throw new AmsError("INVALID_REQUEST", `Scope record '${rid}' does not exist or is not validly reserved.`);
      }
    }

    // Section 5.2 & 6.4.1: Connected-Share grants MUST pin recipient_key_id & recipient_key_version
    if (hasShareRecord && grantInput.permissions.share) {
      if (
        typeof grantInput.recipient_key_id !== "string" ||
        grantInput.recipient_key_id.length === 0 ||
        !Number.isInteger(grantInput.recipient_key_version) ||
        grantInput.recipient_key_version < 1
      ) {
        throw new AmsError(
          "INVALID_REQUEST",
          "Connected-Share grant requires pinned recipient_key_id and positive integer recipient_key_version.",
        );
      }
    }

    const issued = {
      grant_id: `grt_${randomUUID().replace(/-/g, "").slice(0, 16)}`,
      grantor_id: grantInput.grantor_id,
      subject_id: grantInput.subject_id,
      recipient_id: grantInput.recipient_id,
      ...(grantInput.processor_id ? { processor_id: grantInput.processor_id } : {}),
      ...(grantInput.recipient_key_id ? { recipient_key_id: grantInput.recipient_key_id } : {}),
      ...(grantInput.recipient_key_version !== undefined
        ? { recipient_key_version: grantInput.recipient_key_version }
        : {}),
      scope: {
        record_ids: [...grantInput.scope.record_ids],
        membership: "snapshot",
      },
      operations: [...grantInput.operations],
      permissions: { ...grantInput.permissions },
      purpose: grantInput.purpose,
      issued_at: nowIso,
      expires_at: grantInput.expires_at,
      constraints: {
        execution_id: grantInput.constraints.execution_id,
        embedding_allowed: grantInput.constraints.embedding_allowed ?? false,
        ...(grantInput.constraints.retention_until
          ? { retention_until: grantInput.constraints.retention_until }
          : {}),
      },
      consent_ref: grantInput.consent_ref,
    };

    const entry = { grant: issued, state: "active", consumed_execution_id: null };
    this.grants.set(issued.grant_id, entry);
    return { grant: clone(issued), state: "active" };
  }

  get_grant(ctx, { grant_id }) {
    this._requireCapability("get_grant");
    this._requirePrincipal(ctx, "get_grant");
    const entry = this.grants.get(grant_id);
    if (!entry) throw notFound();
    const state = this._computeGrantState(entry, this.now(ctx));
    return { grant: clone(entry.grant), state };
  }

  revoke_grant(ctx, { grant_id }) {
    this._requireCapability("revoke_grant");
    this._requirePrincipal(ctx, "revoke_grant");
    const entry = this.grants.get(grant_id);
    if (!entry) throw notFound();
    const nowIso = this.now(ctx);
    if (entry.state !== "revoked") {
      entry.state = "revoked";
      entry.grant.revoked_at = nowIso;
      this.deletionEpoch += 1;
      this.revocations.push({
        source_store_id: this.store_id,
        owner_id: this.owner_id,
        target_type: "grant",
        target_id: grant_id,
        revoked_at: nowIso,
        revocation_version: this.deletionEpoch,
      });
      // Section 5.6 & 6.4.2.3: invalidate queued Share deliveries depending on this grant
      for (const item of this.shareDeliveries.values()) {
        if (item.grant_id === grant_id) {
          item.active = false;
          item.delivery = null;
        }
      }
    }
    return { grant: clone(entry.grant), state: "revoked" };
  }

  // Re-approve an imported inactive grant (Section 7.2 step 5)
  reapprove_grant(ctx, { grant_id, consent_ref }) {
    this._requirePrincipal(ctx, "reapprove_grant");
    const entry = this.grants.get(grant_id);
    if (!entry) throw notFound();
    const curState = this._computeGrantState(entry, this.now(ctx));
    if (curState === "revoked" || curState === "expired" || curState === "exhausted") {
      throw new AmsError("GRANT_DENIED", `Cannot re-approve grant in terminal state '${curState}'.`);
    }
    if (curState !== "inactive") {
      throw new AmsError("INVALID_REQUEST", "Grant is already active.");
    }
    if (!consent_ref) {
      throw new AmsError("INVALID_REQUEST", "consent_ref is required for grant re-approval.");
    }
    entry.state = "active";
    return { grant: clone(entry.grant), state: "active" };
  }

  // Section 5.4: Single-basis, fail-closed grant evaluation
  _evaluateSingleGrant(ctx, {
    grant_id,
    operations,
    target_record_ids = null,
    require_share = false,
    require_assist = false,
    require_embed = false,
    require_persistent = false,
    require_training = false,
    allow_reservation = false,
    hide_existence = false,
  }) {
    const deny = (msg) => {
      throw hide_existence ? notFound() : new AmsError("GRANT_DENIED", msg);
    };
    const nowIso = this.now(ctx);
    const nowMs = parseTimeMs(nowIso);

    if (require_assist && !this.assistOptIn.enabled) {
      if (this._isPrincipal(ctx)) {
        throw new AmsError("ASSIST_OPT_IN_REQUIRED", "Active Principal opt-in is required for Connected-Assist.");
      }
      deny("Assist opt-in is not active.");
    }

    if (!grant_id || typeof grant_id !== "string") {
      deny("A single valid grant_id is required.");
    }
    // Never allow merging multiple grants
    if (Array.isArray(ctx?.grant_ids) && ctx.grant_ids.length > 1) {
      deny("Combining multiple grants is prohibited.");
    }

    const entry = this.grants.get(grant_id);
    if (!entry) deny("Grant not found.");
    const state = this._computeGrantState(entry, nowIso);
    if (state !== "active") deny(`Grant is not active (state=${state}).`);

    const g = entry.grant;
    if (nowMs < parseTimeMs(g.issued_at) || nowMs >= parseTimeMs(g.expires_at)) {
      deny("Grant is outside its validity window.");
    }

    // Fail closed on any unknown security constraint or scope selector
    for (const k of Object.keys(g.constraints || {})) {
      if (!KNOWN_GRANT_CONSTRAINTS.includes(k)) {
        deny(`Unsupported security constraint: ${k}`);
      }
    }
    for (const k of Object.keys(g.scope || {})) {
      if (k !== "record_ids" && k !== "membership") {
        deny(`Unsupported scope selector: ${k}`);
      }
    }

    // Identity bindings
    const callerRecipient = ctx?.recipient_id ?? ctx?.actor_id;
    if (!this._isPrincipal(ctx) && callerRecipient !== g.recipient_id) {
      deny("Caller does not match grant recipient_id.");
    }
    if (require_assist) {
      const proc = ctx?.processor_id ?? (this._isPrincipal(ctx) ? g.processor_id : ctx?.actor_id);
      if (!g.processor_id || proc !== g.processor_id) {
        deny("Processor does not match grant processor_id.");
      }
    }
    if (ctx?.purpose && ctx.purpose !== g.purpose) {
      deny("Purpose does not match grant purpose.");
    }

    // Execution context binding (Section 5.3.5)
    const execId = ctx?.execution_id ?? g.constraints.execution_id;
    if (!g.permissions.future) {
      if (execId !== g.constraints.execution_id) {
        deny("Grant is bound to a single execution context (future=false).");
      }
      if (entry.consumed_execution_id && entry.consumed_execution_id !== execId) {
        deny("Grant already consumed in another execution context.");
      }
    }

    // Operations check
    for (const op of operations) {
      if (!g.operations.includes(op)) {
        deny(`Grant does not authorize operation '${op}'.`);
      }
    }

    // Independent permissions check (Section 5.3)
    if (require_share && g.permissions.share !== true) {
      deny("Grant does not enable 'share' permission.");
    }
    if (require_assist && g.permissions.assist !== true) {
      deny("Grant does not enable 'assist' permission.");
    }
    if (require_embed) {
      if (!g.permissions.assist || !g.operations.includes("embed") || g.constraints.embedding_allowed !== true) {
        deny("Embeddings require assist=true, 'embed' operation, and constraints.embedding_allowed=true.");
      }
    }
    if (require_persistent) {
      if (
        g.permissions.persistent !== true ||
        !g.constraints.retention_until ||
        nowMs >= parseTimeMs(g.constraints.retention_until)
      ) {
        deny("Persistent retention requires persistent=true and valid retention_until.");
      }
    }
    if (require_training) {
      if (!g.permissions.assist || !g.permissions.training || !g.operations.includes("train")) {
        deny("Training requires assist=true, training=true, and 'train' operation.");
      }
    }

    // Scope coverage: target records AND complete transitive derived_from sources
    if (target_record_ids !== null) {
      const allowedSet = new Set(g.scope.record_ids);
      for (const rid of target_record_ids) {
        if (!allowedSet.has(rid)) {
          deny(`Record '${rid}' is outside grant scope.`);
        }
        if (this.tombstones.has(rid)) {
          deny(`Record '${rid}' has been forgotten.`);
        }
        const rec = this.records.get(rid);
        if (!rec) {
          if (allow_reservation) {
            const res = this.reservations.get(rid);
            if (!res || res.consumed || parseTimeMs(res.expires_at) <= nowMs) {
              deny(`Reservation for '${rid}' is invalid or expired.`);
            }
          } else {
            deny(`Record '${rid}' not found.`);
          }
        } else {
          // Validate all transitive sources under the SAME grant (Section 5.4.4)
          for (const srcId of this._allTransitiveSources(rid)) {
            if (this.tombstones.has(srcId)) {
              deny(`Source record '${srcId}' has been forgotten.`);
            }
            if (!allowedSet.has(srcId)) {
              deny(`Transitive source '${srcId}' is not covered by the same grant.`);
            }
          }
        }
      }
    }

    if (!g.permissions.future) {
      entry.consumed_execution_id = execId;
    }
    return { grant: g, entry, execution_id: execId };
  }

  // --- Core Record Operations (Section 3) ---

  _validateRecordInput(record, { isUpdate = false, expectedVersion = 1, expectedSupersedes = null, nowIso }) {
    if (!isPlainObject(record)) {
      throw new AmsError("INVALID_REQUEST", "record object is required.");
    }
    // Section 3.2.1: Reject client-supplied Store-managed lifecycle fields
    for (const forbidden of ["status", "superseded_by", "created_at"]) {
      if (record[forbidden] !== undefined) {
        throw new AmsError("INVALID_REQUEST", `Client must not supply Store-managed field '${forbidden}'.`);
      }
    }
    if (record.schema_version !== RECORD_SCHEMA_VERSION) {
      throw new AmsError("INVALID_REQUEST", `schema_version must be '${RECORD_SCHEMA_VERSION}'.`);
    }
    if (!isValidId(record.record_id) || !isValidId(record.lineage_id) || !isValidId(record.owner_id)) {
      throw new AmsError("INVALID_REQUEST", "record_id, lineage_id, and owner_id must be valid opaque identifiers.");
    }
    if (record.owner_id !== this.owner_id) {
      throw new AmsError("GRANT_DENIED", "record.owner_id does not match authenticated Principal.");
    }
    if (typeof record.namespace !== "string" || record.namespace.length === 0) {
      throw new AmsError("INVALID_REQUEST", "record.namespace is required.");
    }
    this._requireServiceLevelCapability(record.service_level);

    if (record.version !== expectedVersion) {
      throw new AmsError("INVALID_REQUEST", `record.version must be ${expectedVersion}.`);
    }
    if (record.supersedes !== expectedSupersedes) {
      throw new AmsError("INVALID_REQUEST", `record.supersedes must be ${expectedSupersedes}.`);
    }
    if (record.effective_at !== undefined && !isValidTimestamp(record.effective_at)) {
      throw new AmsError("INVALID_REQUEST", "record.effective_at must be a valid RFC 3339 timestamp.");
    }
    if (record.expires_at !== null) {
      if (!isValidTimestamp(record.expires_at)) {
        throw new AmsError("INVALID_REQUEST", "record.expires_at must be null or RFC 3339 timestamp.");
      }
      if (parseTimeMs(record.expires_at) <= parseTimeMs(nowIso)) {
        throw new AmsError("INVALID_REQUEST", "Cannot commit an already expired record.");
      }
    }
    if (record.blind_tokens !== undefined) {
      if (!Array.isArray(record.blind_tokens) || record.blind_tokens.length > 64 ||
          !record.blind_tokens.every(t => typeof t === "string" && t.length > 0)) {
        throw new AmsError("INVALID_REQUEST", "blind_tokens must be an array of up to 64 non-empty strings.");
      }
    }

    // Both payload and sealed_payload MUST be present; exactly one is an object (Section 2.1, 6.2)
    if (!Object.prototype.hasOwnProperty.call(record, "payload") ||
        !Object.prototype.hasOwnProperty.call(record, "sealed_payload")) {
      throw new AmsError("INVALID_SERVICE_LEVEL_PAYLOAD", "Both payload and sealed_payload must be explicitly present.");
    }
    if (record.service_level === "sealed" || record.service_level === "connected_share") {
      if (record.payload !== null || !isPlainObject(record.sealed_payload)) {
        throw new AmsError(
          "INVALID_SERVICE_LEVEL_PAYLOAD",
          `${record.service_level} requires payload: null and a valid sealed_payload object.`,
        );
      }
      validateSealedPayloadObject(record.sealed_payload);
    } else if (record.service_level === "connected_assist") {
      if (!isPlainObject(record.payload) || record.sealed_payload !== null) {
        throw new AmsError(
          "INVALID_SERVICE_LEVEL_PAYLOAD",
          "connected_assist requires a payload object and sealed_payload: null.",
        );
      }
      validatePlaintextPayload(record.payload);
    }

    validateProvenance(record.provenance, record.service_level, expectedVersion);

    const computedHash = computeContentHash(record);
    if (record.content_hash !== undefined && record.content_hash !== computedHash) {
      throw new AmsError("INVALID_REQUEST", "Supplied content_hash does not match computed digest.");
    }

    if (!isUpdate && (this.usedIds.has(record.record_id) || this.tombstones.has(record.record_id))) {
      throw new AmsError("INVALID_REQUEST", `record_id '${record.record_id}' has already been used.`);
    }
    if (!isUpdate && this.lineages.has(record.lineage_id)) {
      throw new AmsError("INVALID_REQUEST", `lineage_id '${record.lineage_id}' already exists.`);
    }
    if (isUpdate && (this.usedIds.has(record.record_id) || this.tombstones.has(record.record_id))) {
      throw new AmsError("INVALID_REQUEST", `Replacement record_id '${record.record_id}' has already been used.`);
    }

    return computedHash;
  }

  _checkIdempotency(operation, idempotencyKey, requestPayload, ctx) {
    if (idempotencyKey === undefined || idempotencyKey === null) return null;
    if (typeof idempotencyKey !== "string" || idempotencyKey.length < 1 || idempotencyKey.length > 128) {
      throw new AmsError("INVALID_REQUEST", "idempotency_key must be 1-128 characters.");
    }
    const key = `${this.owner_id}:${operation}:${idempotencyKey}`;
    const fingerprint = sha256Hex(Buffer.from(jcs(requestPayload), "utf8"));
    const existing = this.idempotencyReceipts.get(key);
    if (!existing) {
      return { key, fingerprint, replay: null };
    }
    if (existing.fingerprint !== fingerprint) {
      throw new AmsError("IDEMPOTENCY_CONFLICT", "idempotency_key reused with different request parameters.");
    }
    // Identical replay: Section 3.1.4 & AMS-CORE-IDEM-001
    // Revalidate deletion, expiration, and authorization state; never resurrect!
    if (existing.erased || this.tombstones.has(existing.record_id)) {
      throw notFound();
    }
    const rec = this.records.get(existing.record_id);
    if (!rec) throw notFound();
    if (rec.service_level === "connected_assist" && !this.assistOptIn.enabled) {
      throw new AmsError("ASSIST_OPT_IN_REQUIRED", "Assist opt-in has been withdrawn.");
    }
    const materialized = this._materializeRecord(rec, this.now(ctx));
    const response = operation === "update"
      ? { superseded_record_id: existing.superseded_record_id, record: materialized }
      : { record: materialized };
    return { key, fingerprint, replay: response };
  }

  add(ctx, { record, derived_from = [], idempotency_key = undefined, grant_id = undefined } = {}) {
    this._requireCapability("add");
    this._requirePrincipal(ctx, "add");
    const nowIso = this.now(ctx);

    const idem = this._checkIdempotency("add", idempotency_key, { record, derived_from }, ctx);
    if (idem?.replay) return idem.replay;

    const contentHash = this._validateRecordInput(record, {
      isUpdate: false,
      expectedVersion: 1,
      expectedSupersedes: null,
      nowIso,
    });
    this._validateTokenBoundary(ctx, record.service_level);

    if (!Array.isArray(derived_from) || !derived_from.every(isValidId)) {
      throw new AmsError("INVALID_REQUEST", "derived_from must be an array of valid record IDs.");
    }
    for (const src of derived_from) {
      if (this.tombstones.has(src)) {
        throw new AmsError("CONFLICT_STALE_VERSION", `Cannot derive from forgotten record '${src}'.`);
      }
      if (!this.records.has(src)) {
        throw new AmsError("INVALID_REQUEST", `Source record '${src}' in derived_from does not exist.`);
      }
    }

    // Assist plaintext ingest requires opt-in + single active ingest grant + ExposureEvent
    let assistAuth = null;
    let attemptId = null;
    if (record.service_level === "connected_assist") {
      const effectiveGrantId = grant_id ?? ctx?.grant_id;
      assistAuth = this._evaluateSingleGrant(ctx, {
        grant_id: effectiveGrantId,
        operations: ["ingest"],
        target_record_ids: [record.record_id],
        require_assist: true,
        allow_reservation: true,
      });
      attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: assistAuth.grant.grant_id,
        actor_id: assistAuth.grant.processor_id,
        recipient_id: assistAuth.grant.recipient_id,
        action: "ingest",
        scope_ref: record.record_id,
        purpose: assistAuth.grant.purpose,
        profile: "AMS-Connected-Assist",
        outcome: "authorized",
        execution_id: assistAuth.execution_id,
      });
    }

    // Consume reservation if present
    const res = this.reservations.get(record.record_id);
    if (res) {
      if (res.namespace !== record.namespace || res.service_level !== record.service_level) {
        throw new AmsError("INVALID_REQUEST", "Record does not match its reservation metadata.");
      }
      res.consumed = true;
    }

    const committed = {
      schema_version: RECORD_SCHEMA_VERSION,
      record_id: record.record_id,
      lineage_id: record.lineage_id,
      version: 1,
      owner_id: this.owner_id,
      namespace: record.namespace,
      service_level: record.service_level,
      status: "active",
      created_at: nowIso,
      ...(record.effective_at !== undefined ? { effective_at: record.effective_at } : {}),
      expires_at: record.expires_at,
      supersedes: null,
      superseded_by: null,
      content_hash: contentHash,
      provenance: clone(record.provenance),
      ...(record.blind_tokens !== undefined ? { blind_tokens: [...record.blind_tokens] } : {}),
      payload: clone(record.payload),
      sealed_payload: clone(record.sealed_payload),
    };

    this.records.set(committed.record_id, committed);
    this.lineages.set(committed.lineage_id, [committed.record_id]);
    this.usedIds.add(committed.record_id);
    if (derived_from.length > 0) {
      this.derivedFrom.set(committed.record_id, [...new Set(derived_from)]);
    }
    if (idem) {
      this.idempotencyReceipts.set(idem.key, {
        fingerprint: idem.fingerprint,
        record_id: committed.record_id,
        committed_at: nowIso,
        erased: false,
      });
    }

    if (assistAuth && attemptId) {
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: assistAuth.grant.grant_id,
        actor_id: assistAuth.grant.processor_id,
        recipient_id: assistAuth.grant.recipient_id,
        action: "ingest",
        scope_ref: committed.record_id,
        purpose: assistAuth.grant.purpose,
        profile: "AMS-Connected-Assist",
        outcome: "processed",
        execution_id: assistAuth.execution_id,
      });
    }

    return { record: clone(committed) };
  }

  get(ctx, {
    record_id = undefined,
    lineage_id = undefined,
    include_expired = false,
    include_lineage_summary = false,
    grant_id = undefined,
  } = {}) {
    this._requireCapability("get");
    const hasRec = record_id !== undefined && record_id !== null;
    const hasLin = lineage_id !== undefined && lineage_id !== null;
    if (hasRec === hasLin) {
      throw new AmsError("INVALID_REQUEST", "Provide exactly one of record_id or lineage_id.");
    }

    const nowIso = this.now(ctx);
    const isPrincipal = this._isPrincipal(ctx);
    let rec = null;

    if (hasRec) {
      if (this.tombstones.has(record_id)) throw notFound();
      rec = this.records.get(record_id);
      if (!rec) throw notFound();
    } else {
      const chain = this.lineages.get(lineage_id);
      if (!chain || chain.length === 0) throw notFound();
      // Section 3.4.2: resolve lineage_id ONLY to actual latest revision; never fall back.
      const headId = chain[chain.length - 1];
      if (this.tombstones.has(headId)) throw notFound();
      const head = this.records.get(headId);
      if (!head) throw notFound();
      const headStatus = this._effectiveStatus(head, nowIso);
      if (headStatus !== "active" && !(headStatus === "expired" && include_expired)) {
        throw notFound();
      }
      rec = head;
    }

    this._validateTokenBoundary(ctx, rec.service_level);

    // Authorization & ExposureEvent (Sections 3.1, 5.1, 5.4, 5.7)
    let authGrant = null;
    let attemptId = null;
    const isAssist = rec.service_level === "connected_assist";

    if (!isPrincipal || isAssist) {
      const effectiveGrantId = grant_id ?? ctx?.grant_id;
      authGrant = this._evaluateSingleGrant(ctx, {
        grant_id: effectiveGrantId,
        operations: ["get"],
        target_record_ids: [rec.record_id],
        require_share: !isPrincipal,
        require_assist: isAssist,
        hide_existence: !isPrincipal,
      });
      attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: authGrant.grant.grant_id,
        actor_id: isPrincipal ? authGrant.grant.processor_id : (ctx?.actor_id ?? authGrant.grant.recipient_id),
        recipient_id: authGrant.grant.recipient_id,
        action: "get",
        scope_ref: rec.record_id,
        purpose: authGrant.grant.purpose,
        profile: SERVICE_LEVEL_TO_PROFILE[rec.service_level],
        outcome: "authorized",
        execution_id: authGrant.execution_id,
      });
      // Revalidate before disclosure
      if (this.tombstones.has(rec.record_id)) throw notFound();
    }

    const outRecord = this._materializeRecord(rec, nowIso);

    // Section 3.4.4: Check supersedes/superseded_by references for non-Principal reads
    // Never alter an authenticated field; omit inaccessible refs from summaries.
    let lineageSummary = undefined;
    if (include_lineage_summary) {
      const chain = this.lineages.get(rec.lineage_id) || [];
      const allowedIds = authGrant ? new Set(authGrant.grant.scope.record_ids) : null;
      lineageSummary = [];
      for (const id of chain) {
        if (this.tombstones.has(id)) continue;
        if (!isPrincipal && allowedIds && !allowedIds.has(id)) continue;
        const item = this.records.get(id);
        if (!item) continue;
        lineageSummary.push({
          record_id: item.record_id,
          version: item.version,
          status: this._effectiveStatus(item, nowIso),
          created_at: item.created_at,
        });
      }
    }

    if (authGrant && attemptId) {
      if (ctx?.simulate_uncertain_delivery) {
        // Leave incomplete attempt or mark unknown (AMS-CORE-EXPOSURE-002)
        if (ctx.simulate_uncertain_delivery === "reconcile_now") {
          this._appendExposureEvent({
            attempt_id: attemptId,
            occurred_at: nowIso,
            grant_id: authGrant.grant.grant_id,
            actor_id: isPrincipal ? authGrant.grant.processor_id : (ctx?.actor_id ?? authGrant.grant.recipient_id),
            recipient_id: authGrant.grant.recipient_id,
            action: "get",
            scope_ref: rec.record_id,
            purpose: authGrant.grant.purpose,
            profile: SERVICE_LEVEL_TO_PROFILE[rec.service_level],
            outcome: "unknown",
            execution_id: authGrant.execution_id,
            reason_code: "post_transmit_uncertain",
          });
        }
        throw new AmsError("INVALID_REQUEST", "Simulated post-transmit crash.");
      }
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: authGrant.grant.grant_id,
        actor_id: isPrincipal ? authGrant.grant.processor_id : (ctx?.actor_id ?? authGrant.grant.recipient_id),
        recipient_id: authGrant.grant.recipient_id,
        action: "get",
        scope_ref: rec.record_id,
        purpose: authGrant.grant.purpose,
        profile: SERVICE_LEVEL_TO_PROFILE[rec.service_level],
        outcome: isPrincipal ? "processed" : "disclosed",
        execution_id: authGrant.execution_id,
      });
    }

    return {
      record: outRecord,
      ...(include_lineage_summary ? { lineage_summary: lineageSummary } : {}),
    };
  }

  search(ctx, {
    retrieval_mode = "core",
    filter = {},
    sort = { field: "created_at", direction: "desc" },
    limit = 20,
    cursor = null,
    grant_id = undefined,
  } = {}) {
    this._requireCapability("search");
    const nowIso = this.now(ctx);
    const isPrincipal = this._isPrincipal(ctx);

    if (!["core", "assist_semantic"].includes(retrieval_mode)) {
      throw new AmsError("INVALID_REQUEST", `Unsupported retrieval_mode: ${retrieval_mode}`);
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw new AmsError("INVALID_REQUEST", "limit must be an integer in 1..100.");
    }
    if (!isPlainObject(filter)) {
      throw new AmsError("INVALID_REQUEST", "filter must be an object.");
    }

    // Validate filter keys and non-empty lists (Section 3.3.2)
    let usesContentFilter = false;
    for (const [k, v] of Object.entries(filter)) {
      if (CONTENT_FILTER_KEYS.has(k)) {
        usesContentFilter = true;
      } else if (!CORE_FILTER_KEYS.has(k)) {
        throw new AmsError("INVALID_REQUEST", `Unknown filter key: '${k}'.`);
      }
      if (Array.isArray(v) && v.length === 0) {
        throw new AmsError("INVALID_REQUEST", `Filter '${k}' must not be an empty list.`);
      }
    }

    // Section 3.3.3: Execution boundary — content filters & assist_semantic ONLY on connected_assist
    if (usesContentFilter || retrieval_mode === "assist_semantic") {
      if (
        !Array.isArray(filter.service_levels) ||
        filter.service_levels.length !== 1 ||
        filter.service_levels[0] !== "connected_assist"
      ) {
        throw new AmsError(
          "UNSUPPORTED_FOR_SERVICE_LEVEL",
          "Content filters and assist_semantic require filter.service_levels: ['connected_assist'].",
        );
      }
      if (retrieval_mode === "assist_semantic" && this.capabilities.embeddings === "none") {
        throw new AmsError(
          "UNSUPPORTED_FOR_SERVICE_LEVEL",
          "assist_semantic is unavailable when embeddings capability is 'none'.",
        );
      }
    }

    // Validate requested service_levels against token boundary
    if (Array.isArray(filter.service_levels)) {
      for (const sl of filter.service_levels) {
        this._requireServiceLevelCapability(sl);
        this._validateTokenBoundary(ctx, sl);
      }
    }

    const effectiveGrantId = grant_id ?? ctx?.grant_id;
    const requiresAssist = usesContentFilter ||
      retrieval_mode === "assist_semantic" ||
      (Array.isArray(filter.service_levels) && filter.service_levels.includes("connected_assist"));

    // Section 3.3.1: Establish authorized, live revision set BEFORE filtering/ranking/pagination!
    let authGrant = null;
    let eligibleRecords = [];

    if (!isPrincipal || requiresAssist) {
      authGrant = this._evaluateSingleGrant(ctx, {
        grant_id: effectiveGrantId,
        operations: retrieval_mode === "assist_semantic" ? ["search", "embed"] : ["search"],
        target_record_ids: null,
        require_share: !isPrincipal,
        require_assist: requiresAssist,
        require_embed: retrieval_mode === "assist_semantic",
      });
      const allowedSet = new Set(authGrant.grant.scope.record_ids);
      for (const rid of allowedSet) {
        if (this.tombstones.has(rid)) continue;
        const rec = this.records.get(rid);
        if (!rec) continue;
        // Also ensure transitive sources are eligible under the SAME grant
        const srcs = this._allTransitiveSources(rid);
        if (srcs.some(s => this.tombstones.has(s) || !allowedSet.has(s))) continue;
        eligibleRecords.push(rec);
      }
    } else {
      for (const rec of this.records.values()) {
        if (this.tombstones.has(rec.record_id)) continue;
        // Principal own core search over connected_assist without Assist grant skips assist records
        // unless Assist grant is provided (Section 5.1)
        if (rec.service_level === "connected_assist") continue;
        eligibleRecords.push(rec);
      }
    }

    // Cursor validation bound to caller, grant, query, sort, snapshot (Section 3.3.4)
    const callerId = isPrincipal ? this.owner_id : (ctx?.actor_id ?? authGrant?.grant.recipient_id ?? "anon");
    const queryFingerprint = sha256Hex(Buffer.from(jcs({ retrieval_mode, filter, sort }), "utf8"));
    let offset = 0;
    if (cursor !== null) {
      const c = this.cursors.get(cursor);
      if (
        !c ||
        c.callerId !== callerId ||
        c.grantId !== (authGrant?.grant.grant_id ?? null) ||
        c.queryFingerprint !== queryFingerprint ||
        c.deletionEpoch !== this.deletionEpoch
      ) {
        throw new AmsError("INVALID_REQUEST", "Invalid or invalidated search cursor.");
      }
      offset = c.offset;
    }

    const statuses = filter.statuses ?? ["active"];
    if (statuses.includes("forgotten")) {
      throw new AmsError("INVALID_REQUEST", "Search never returns forgotten records.");
    }

    const matched = [];
    for (const rec of eligibleRecords) {
      const effStatus = this._effectiveStatus(rec, nowIso);
      if (effStatus === "forgotten") continue;
      if (!statuses.includes(effStatus)) continue;

      const matchedBy = ["statuses"];

      if (filter.service_levels) {
        if (!filter.service_levels.includes(rec.service_level)) continue;
        matchedBy.push("service_levels");
      }
      if (filter.namespaces) {
        const nsOk = filter.namespace_prefix
          ? filter.namespaces.some(p => rec.namespace.startsWith(p))
          : filter.namespaces.includes(rec.namespace);
        if (!nsOk) continue;
        matchedBy.push("namespaces");
      }
      if (filter.effective_range) {
        const effTime = parseTimeMs(rec.effective_at ?? rec.created_at);
        if (filter.effective_range.from && effTime < parseTimeMs(filter.effective_range.from)) continue;
        if (filter.effective_range.to && effTime >= parseTimeMs(filter.effective_range.to)) continue;
        matchedBy.push("effective_range");
      }
      if (filter.created_range) {
        const crTime = parseTimeMs(rec.created_at);
        if (filter.created_range.from && crTime < parseTimeMs(filter.created_range.from)) continue;
        if (filter.created_range.to && crTime >= parseTimeMs(filter.created_range.to)) continue;
        matchedBy.push("created_range");
      }
      if (filter.blind_tokens_any) {
        const tokens = rec.blind_tokens || [];
        if (!filter.blind_tokens_any.some(t => tokens.includes(t))) continue;
        matchedBy.push("blind_tokens_any");
      }
      if (filter.blind_tokens_all) {
        const tokens = rec.blind_tokens || [];
        if (!filter.blind_tokens_all.every(t => tokens.includes(t))) continue;
        matchedBy.push("blind_tokens_all");
      }

      // Assist-only content filters
      if (usesContentFilter) {
        const p = rec.payload;
        if (!p) continue;
        if (filter.kinds) {
          if (!filter.kinds.includes(p.kind)) continue;
          matchedBy.push("kinds");
        }
        if (filter.tags_any) {
          const tags = p.tags || [];
          if (!filter.tags_any.some(t => tags.includes(t))) continue;
          matchedBy.push("tags_any");
        }
        if (filter.tags_all) {
          const tags = p.tags || [];
          if (!filter.tags_all.every(t => tags.includes(t))) continue;
          matchedBy.push("tags_all");
        }
        if (filter.lexical_query) {
          const q = String(filter.lexical_query).toLowerCase();
          if (!p.statement.toLowerCase().includes(q)) continue;
          matchedBy.push("lexical_query");
        }
      }

      matched.push({ rec, matchedBy });
    }

    // Deterministic sorting (Section 3.3.4): default created_at desc, tie-break record_id desc
    const sortField = sort?.field ?? "created_at";
    const sortDir = sort?.direction === "asc" ? 1 : -1;
    matched.sort((a, b) => {
      const av = sortField === "effective_at"
        ? (a.rec.effective_at ?? a.rec.created_at)
        : a.rec.created_at;
      const bv = sortField === "effective_at"
        ? (b.rec.effective_at ?? b.rec.created_at)
        : b.rec.created_at;
      if (av !== bv) return (av < bv ? -1 : 1) * sortDir;
      return a.rec.record_id < b.rec.record_id ? 1 : -1;
    });

    const page = matched.slice(offset, offset + limit);
    let nextCursor = null;
    if (offset + limit < matched.length) {
      nextCursor = base64urlEncode(randomBytes(12));
      this.cursors.set(nextCursor, {
        callerId,
        grantId: authGrant?.grant.grant_id ?? null,
        queryFingerprint,
        deletionEpoch: this.deletionEpoch,
        offset: offset + limit,
      });
    }

    // Durable ExposureEvent for delegated search or Assist plaintext search
    if (authGrant) {
      const attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const profile = requiresAssist
        ? "AMS-Connected-Assist"
        : (page[0] ? SERVICE_LEVEL_TO_PROFILE[page[0].rec.service_level] : "AMS-Connected-Share");
      const scopeRef = page.length > 0
        ? page.map(p => p.rec.record_id).join(",")
        : `grant:${authGrant.grant.grant_id}`;
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: authGrant.grant.grant_id,
        actor_id: isPrincipal ? authGrant.grant.processor_id : (ctx?.actor_id ?? authGrant.grant.recipient_id),
        recipient_id: authGrant.grant.recipient_id,
        action: "search",
        scope_ref: scopeRef,
        purpose: authGrant.grant.purpose,
        profile,
        outcome: "authorized",
        execution_id: authGrant.execution_id,
      });
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: authGrant.grant.grant_id,
        actor_id: isPrincipal ? authGrant.grant.processor_id : (ctx?.actor_id ?? authGrant.grant.recipient_id),
        recipient_id: authGrant.grant.recipient_id,
        action: "search",
        scope_ref: scopeRef,
        purpose: authGrant.grant.purpose,
        profile,
        outcome: isPrincipal ? "processed" : "disclosed",
        execution_id: authGrant.execution_id,
      });
    }

    return {
      results: page.map(({ rec, matchedBy }) => ({
        record: this._materializeRecord(rec, nowIso),
        match_metadata: {
          matched_by: matchedBy,
          score: retrieval_mode === "assist_semantic" ? 1.0 : null,
        },
      })),
      next_cursor: nextCursor,
      query_metadata: {
        retrieval_mode,
        embeddings_used: retrieval_mode === "assist_semantic",
      },
    };
  }

  update(ctx, {
    target_record_id,
    expected_version,
    record,
    derived_from = [],
    idempotency_key = undefined,
    grant_id = undefined,
    approve_service_level_change = false,
  } = {}) {
    this._requireCapability("update");
    this._requirePrincipal(ctx, "update");
    const nowIso = this.now(ctx);

    const idem = this._checkIdempotency(
      "update",
      idempotency_key,
      { target_record_id, expected_version, record, derived_from },
      ctx,
    );
    if (idem?.replay) return idem.replay;

    if (!isValidId(target_record_id) || !Number.isInteger(expected_version) || expected_version < 1) {
      throw new AmsError("INVALID_REQUEST", "target_record_id and positive integer expected_version are required.");
    }
    if (this.tombstones.has(target_record_id)) throw notFound();
    const prev = this.records.get(target_record_id);
    if (!prev) throw notFound();

    // Conditional head check (Section 2.4.4, 3.5.3, AMS-CORE-CAS-001)
    const prevStatus = this._effectiveStatus(prev, nowIso);
    if (prevStatus !== "active" || prev.superseded_by !== null || prev.version !== expected_version) {
      const chain = this.lineages.get(prev.lineage_id) || [];
      throw new AmsError("CONFLICT_STALE_VERSION", "Target record is stale, superseded, or expired.", {
        record_id: target_record_id,
        current_head_record_id: chain[chain.length - 1] ?? null,
      });
    }

    const contentHash = this._validateRecordInput(record, {
      isUpdate: true,
      expectedVersion: expected_version + 1,
      expectedSupersedes: target_record_id,
      nowIso,
    });
    this._validateTokenBoundary(ctx, record.service_level);

    if (record.lineage_id !== prev.lineage_id || record.namespace !== prev.namespace) {
      throw new AmsError("INVALID_REQUEST", "update must preserve lineage_id and namespace.");
    }

    // Profile transition rules (Section 3.5.2, 6.7)
    const profileChanged = record.service_level !== prev.service_level;
    if (profileChanged) {
      if (record.provenance.supersession_reason !== "service_level_change" || !approve_service_level_change) {
        throw new AmsError(
          "GRANT_DENIED",
          "Service-level transition requires supersession_reason='service_level_change' and explicit Principal approval.",
        );
      }
    }

    if (!Array.isArray(derived_from) || !derived_from.every(isValidId)) {
      throw new AmsError("INVALID_REQUEST", "derived_from must be an array of valid record IDs.");
    }
    for (const src of derived_from) {
      if (this.tombstones.has(src)) {
        throw new AmsError("CONFLICT_STALE_VERSION", `Cannot derive from forgotten record '${src}'.`);
      }
      if (!this.records.has(src)) {
        throw new AmsError("INVALID_REQUEST", `Source record '${src}' does not exist.`);
      }
    }

    // Assist ingest authorization for new connected_assist revision
    let assistAuth = null;
    let attemptId = null;
    if (record.service_level === "connected_assist") {
      const effectiveGrantId = grant_id ?? ctx?.grant_id;
      assistAuth = this._evaluateSingleGrant(ctx, {
        grant_id: effectiveGrantId,
        operations: ["ingest"],
        target_record_ids: [record.record_id],
        require_assist: true,
        allow_reservation: true,
      });
      attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: assistAuth.grant.grant_id,
        actor_id: assistAuth.grant.processor_id,
        recipient_id: assistAuth.grant.recipient_id,
        action: "ingest",
        scope_ref: record.record_id,
        purpose: assistAuth.grant.purpose,
        profile: "AMS-Connected-Assist",
        outcome: "authorized",
        execution_id: assistAuth.execution_id,
      });
    }

    const res = this.reservations.get(record.record_id);
    if (res) {
      if (res.namespace !== record.namespace || res.service_level !== record.service_level) {
        throw new AmsError("INVALID_REQUEST", "Replacement record does not match reservation.");
      }
      res.consumed = true;
    }

    // Atomic transition (Section 2.4.3)
    const committed = {
      schema_version: RECORD_SCHEMA_VERSION,
      record_id: record.record_id,
      lineage_id: record.lineage_id,
      version: expected_version + 1,
      owner_id: this.owner_id,
      namespace: record.namespace,
      service_level: record.service_level,
      status: "active",
      created_at: nowIso,
      ...(record.effective_at !== undefined ? { effective_at: record.effective_at } : {}),
      expires_at: record.expires_at,
      supersedes: prev.record_id,
      superseded_by: null,
      content_hash: contentHash,
      provenance: clone(record.provenance),
      ...(record.blind_tokens !== undefined ? { blind_tokens: [...record.blind_tokens] } : {}),
      payload: clone(record.payload),
      sealed_payload: clone(record.sealed_payload),
    };

    prev.status = "superseded";
    prev.superseded_by = committed.record_id;
    this.records.set(committed.record_id, committed);
    this.lineages.get(committed.lineage_id).push(committed.record_id);
    this.usedIds.add(committed.record_id);

    // Carry forward or record explicit derived_from links
    const inheritedSources = this.derivedFrom.get(prev.record_id) || [];
    const mergedSources = [...new Set([...inheritedSources, ...derived_from])];
    if (mergedSources.length > 0) {
      this.derivedFrom.set(committed.record_id, mergedSources);
    }

    // Leaving Assist: block incompatible derivatives immediately & report prior Assist revisions
    let priorAssistRevisions = undefined;
    if (prev.service_level === "connected_assist" && committed.service_level !== "connected_assist") {
      for (const art of this.derivedArtifacts.values()) {
        if (art.derived_from.includes(prev.record_id) &&
            (art.category === "embeddings" || art.category === "summaries" || art.category === "search_indexes")) {
          art.blocked = true;
          art.deleted = true;
        }
      }
      priorAssistRevisions = (this.lineages.get(committed.lineage_id) || [])
        .filter(id => {
          const r = this.records.get(id);
          return r && !this.tombstones.has(id) && r.service_level === "connected_assist";
        });
    }

    if (idem) {
      this.idempotencyReceipts.set(idem.key, {
        fingerprint: idem.fingerprint,
        record_id: committed.record_id,
        superseded_record_id: prev.record_id,
        committed_at: nowIso,
        erased: false,
      });
    }

    if (assistAuth && attemptId) {
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: assistAuth.grant.grant_id,
        actor_id: assistAuth.grant.processor_id,
        recipient_id: assistAuth.grant.recipient_id,
        action: "ingest",
        scope_ref: committed.record_id,
        purpose: assistAuth.grant.purpose,
        profile: "AMS-Connected-Assist",
        outcome: "processed",
        execution_id: assistAuth.execution_id,
      });
    }

    return {
      superseded_record_id: prev.record_id,
      record: clone(committed),
      ...(priorAssistRevisions ? { prior_assist_revisions: priorAssistRevisions } : {}),
    };
  }

  // --- Derived Artifact Tracking & Assist Helpers (Sections 4.2, 6.5.2) ---

  registerDerivedArtifact(ctx, {
    artifact_id = `art_${randomUUID().replace(/-/g, "").slice(0, 12)}`,
    category,
    derived_from,
    holder = "provider",
    set_id = undefined,
    disposition_on_forget = "deleted",
    deadline = undefined,
    retention_policy_ref = undefined,
    reason_code = undefined,
    external_recipient = null,
    metadata = {},
  }) {
    this._requirePrincipal(ctx, "register_derived_artifact");
    if (!FORGET_CATEGORIES.includes(category) && !external_recipient) {
      throw new AmsError("INVALID_REQUEST", `Unknown derived artifact category: ${category}`);
    }
    if (!Array.isArray(derived_from) || derived_from.length === 0 || !derived_from.every(isValidId)) {
      throw new AmsError("INVALID_REQUEST", "derived_from must be a non-empty array of source record IDs.");
    }
    for (const src of derived_from) {
      if (this.tombstones.has(src)) {
        throw new AmsError("CONFLICT_STALE_VERSION", `Cannot attach derived artifact to forgotten record '${src}'.`);
      }
      if (!this.records.has(src)) {
        throw new AmsError("INVALID_REQUEST", `Source record '${src}' does not exist.`);
      }
    }
    if (!FORGET_DISPOSITIONS.includes(disposition_on_forget)) {
      throw new AmsError("INVALID_REQUEST", `Invalid disposition: ${disposition_on_forget}`);
    }
    const art = {
      artifact_id,
      category,
      derived_from: [...new Set(derived_from)],
      holder,
      set_id,
      disposition_on_forget,
      deadline,
      retention_policy_ref,
      reason_code,
      external_recipient: external_recipient ? clone(external_recipient) : null,
      metadata: clone(metadata),
      blocked: false,
      deleted: false,
    };
    this.derivedArtifacts.set(artifact_id, art);
    return clone(art);
  }

  // Section 6.5.2 & AMS-ASSIST-002 / AMS-ASSIST-003: Assist summary/embedding generation
  generateAssistArtifact(ctx, {
    type, // "summary" | "embedding"
    source_record_ids,
    grant_id = undefined,
    persistent = false,
    artifact_id = `art_${randomUUID().replace(/-/g, "").slice(0, 12)}`,
    value = null,
  }) {
    const nowIso = this.now(ctx);
    if (type !== "summary" && type !== "embedding") {
      throw new AmsError("INVALID_REQUEST", "type must be 'summary' or 'embedding'.");
    }
    if (!Array.isArray(source_record_ids) || source_record_ids.length === 0) {
      throw new AmsError("INVALID_REQUEST", "source_record_ids must be non-empty.");
    }
    for (const rid of source_record_ids) {
      if (this.tombstones.has(rid)) throw notFound();
      const rec = this.records.get(rid);
      if (!rec) throw notFound();
      if (rec.service_level !== "connected_assist") {
        throw new AmsError(
          "UNSUPPORTED_FOR_SERVICE_LEVEL",
          `Assist '${type}' is prohibited for service_level '${rec.service_level}'.`,
        );
      }
      this._validateTokenBoundary(ctx, "connected_assist");
    }
    if (type === "embedding" && this.capabilities.embeddings !== "assist-opt-in") {
      throw new AmsError("UNSUPPORTED_FOR_SERVICE_LEVEL", "Provider embeddings are disabled (embeddings='none').");
    }
    if (!this.assistOptIn.enabled) {
      throw new AmsError("ASSIST_OPT_IN_REQUIRED", "Active Principal opt-in is required for Connected-Assist.");
    }
    if (type === "embedding" && !this.assistOptIn.embeddings_disclosure?.quasi_plaintext_disclosed) {
      throw new AmsError("ASSIST_OPT_IN_REQUIRED", "Embedding notice must disclose quasi-plaintext status.");
    }

    const op = type === "embedding" ? "embed" : "summarize";
    const auth = this._evaluateSingleGrant(ctx, {
      grant_id: grant_id ?? ctx?.grant_id,
      operations: [op],
      target_record_ids: source_record_ids,
      require_assist: true,
      require_embed: type === "embedding",
      require_persistent: persistent,
    });

    const attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    this._appendExposureEvent({
      attempt_id: attemptId,
      occurred_at: nowIso,
      grant_id: auth.grant.grant_id,
      actor_id: auth.grant.processor_id,
      recipient_id: auth.grant.recipient_id,
      action: op,
      scope_ref: source_record_ids.join(","),
      purpose: auth.grant.purpose,
      profile: "AMS-Connected-Assist",
      outcome: "authorized",
      execution_id: auth.execution_id,
    });

    const category = type === "embedding" ? "embeddings" : "summaries";
    const art = {
      artifact_id,
      category,
      derived_from: [...new Set(source_record_ids)],
      holder: "provider",
      disposition_on_forget: "deleted",
      persistent,
      retention_until: persistent ? auth.grant.constraints.retention_until : null,
      value,
      external_recipient: null,
      blocked: false,
      deleted: false,
    };
    if (persistent) {
      this.derivedArtifacts.set(artifact_id, art);
    }

    this._appendExposureEvent({
      attempt_id: attemptId,
      occurred_at: nowIso,
      grant_id: auth.grant.grant_id,
      actor_id: auth.grant.processor_id,
      recipient_id: auth.grant.recipient_id,
      action: op,
      scope_ref: source_record_ids.join(","),
      purpose: auth.grant.purpose,
      profile: "AMS-Connected-Assist",
      outcome: "processed",
      execution_id: auth.execution_id,
    });

    return clone(art);
  }

  // --- Connected-Share Blind Relay Operations (Section 6.4) ---

  submitShareDelivery(ctx, delivery) {
    this._requirePrincipal(ctx, "submit_share_delivery");
    const nowIso = this.now(ctx);
    const nowMs = parseTimeMs(nowIso);

    if (!isPlainObject(delivery)) {
      throw new AmsError("INVALID_REQUEST", "ShareDelivery object is required.");
    }
    const requiredFields = [
      "source_record_id", "version", "grant_id", "recipient_id",
      "recipient_key_id", "recipient_key_version", "expires_at", "suite", "ciphertext",
    ];
    for (const f of requiredFields) {
      if (delivery[f] === undefined || delivery[f] === null) {
        throw new AmsError("INVALID_REQUEST", `ShareDelivery missing required field '${f}'.`);
      }
    }
    if (delivery.suite !== SHARE_DELIVERY_SUITE) {
      throw new AmsError("INVALID_REQUEST", `Unsupported ShareDelivery suite: ${delivery.suite}`);
    }
    // Validate unpadded base64url ciphertext without decrypting (blind relay)
    base64urlDecode(delivery.ciphertext);
    if (!isValidTimestamp(delivery.expires_at) || parseTimeMs(delivery.expires_at) <= nowMs) {
      throw new AmsError("INVALID_REQUEST", "ShareDelivery expires_at must be a future timestamp.");
    }

    // Match routing metadata to source connected_share revision
    if (this.tombstones.has(delivery.source_record_id)) throw notFound();
    const rec = this.records.get(delivery.source_record_id);
    if (!rec) throw notFound();
    if (rec.service_level !== "connected_share") {
      throw new AmsError("UNSUPPORTED_FOR_SERVICE_LEVEL", "Blind relay requires a connected_share source record.");
    }
    if (rec.version !== delivery.version) {
      throw new AmsError("INVALID_REQUEST", "ShareDelivery version does not match source revision.");
    }
    if (this._effectiveStatus(rec, nowIso) === "expired") {
      throw new AmsError("GRANT_DENIED", "Source record has expired.");
    }
    if (rec.expires_at && parseTimeMs(delivery.expires_at) > parseTimeMs(rec.expires_at)) {
      throw new AmsError("INVALID_REQUEST", "ShareDelivery expires_at exceeds source record expiry.");
    }
    this._validateTokenBoundary(ctx, "connected_share");

    // Match routing metadata to active share grant and pinned key references
    const entry = this.grants.get(delivery.grant_id);
    if (!entry) throw new AmsError("GRANT_DENIED", "Referenced Share grant does not exist.");
    if (this._computeGrantState(entry, nowIso) !== "active") {
      throw new AmsError("GRANT_DENIED", "Referenced Share grant is not active.");
    }
    const g = entry.grant;
    if (!g.permissions.share || !(g.operations.includes("disclose") || g.operations.includes("get"))) {
      throw new AmsError("GRANT_DENIED", "Grant does not authorize Share disclosure.");
    }
    if (!g.scope.record_ids.includes(delivery.source_record_id)) {
      throw new AmsError("GRANT_DENIED", "Source record is outside Share grant scope.");
    }
    if (
      g.recipient_id !== delivery.recipient_id ||
      g.recipient_key_id !== delivery.recipient_key_id ||
      g.recipient_key_version !== delivery.recipient_key_version
    ) {
      throw new AmsError("GRANT_DENIED", "ShareDelivery routing metadata does not match grant key pinning.");
    }
    if (parseTimeMs(delivery.expires_at) > parseTimeMs(g.expires_at)) {
      throw new AmsError("INVALID_REQUEST", "ShareDelivery expires_at exceeds grant expiry.");
    }

    const delivery_id = `dlv_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    this.shareDeliveries.set(delivery_id, {
      delivery_id,
      delivery: clone(delivery),
      derived_from: [delivery.source_record_id],
      grant_id: delivery.grant_id,
      active: true,
    });
    return { delivery_id, status: "queued" };
  }

  fetchShareDelivery(ctx, { delivery_id, grant_id = undefined } = {}) {
    const nowIso = this.now(ctx);
    const item = this.shareDeliveries.get(delivery_id);
    if (!item || !item.active || !item.delivery) throw notFound();

    const d = item.delivery;
    if (this.tombstones.has(d.source_record_id)) {
      item.active = false;
      item.delivery = null;
      throw notFound();
    }
    if (parseTimeMs(nowIso) >= parseTimeMs(d.expires_at)) {
      item.active = false;
      item.delivery = null;
      throw new AmsError("GRANT_DENIED", "ShareDelivery has expired.");
    }
    this._validateTokenBoundary(ctx, "connected_share");

    const effectiveGrantId = grant_id ?? ctx?.grant_id ?? d.grant_id;
    if (effectiveGrantId !== d.grant_id) {
      throw new AmsError("GRANT_DENIED", "Grant mismatch for ShareDelivery.");
    }
    const auth = this._evaluateSingleGrant(ctx, {
      grant_id: effectiveGrantId,
      operations: ["disclose"],
      target_record_ids: [d.source_record_id],
      require_share: true,
      hide_existence: false,
    });

    const attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    this._appendExposureEvent({
      attempt_id: attemptId,
      occurred_at: nowIso,
      grant_id: auth.grant.grant_id,
      actor_id: ctx?.actor_id ?? auth.grant.recipient_id,
      recipient_id: d.recipient_id,
      action: "disclose",
      scope_ref: d.source_record_id,
      purpose: auth.grant.purpose,
      profile: "AMS-Connected-Share",
      outcome: "authorized",
      execution_id: auth.execution_id,
    });

    // Revalidate immediately before release (Section 5.4.5, 6.4.2.3)
    if (!item.active || this.tombstones.has(d.source_record_id)) {
      throw notFound();
    }
    const out = clone(d);
    // Discard temporary delivery data on consumption (Section 6.4.2.3)
    item.active = false;
    item.delivery = null;

    this._appendExposureEvent({
      attempt_id: attemptId,
      occurred_at: nowIso,
      grant_id: auth.grant.grant_id,
      actor_id: ctx?.actor_id ?? auth.grant.recipient_id,
      recipient_id: d.recipient_id,
      action: "disclose",
      scope_ref: d.source_record_id,
      purpose: auth.grant.purpose,
      profile: "AMS-Connected-Share",
      outcome: "disclosed",
      execution_id: auth.execution_id,
    });

    return { delivery: out };
  }

  // --- Forget & Section 4.8 Propagation Report (Section 4) ---

  _collectTransitiveDerivedRecords(rootId) {
    const affected = new Set([rootId]);
    const queue = [rootId];
    while (queue.length > 0) {
      const cur = queue.shift();
      for (const [recId, sources] of this.derivedFrom.entries()) {
        if (!affected.has(recId) && sources.includes(cur)) {
          affected.add(recId);
          queue.push(recId);
        }
      }
    }
    affected.delete(rootId);
    return [...affected];
  }

  _tombstoneRecord(recId, requestId, nowIso) {
    const existingTombstone = this.tombstones.get(recId);
    if (existingTombstone) return existingTombstone;
    const rec = this.records.get(recId);
    if (!rec) return null;
    const tombstone = {
      schema_version: TOMBSTONE_SCHEMA_VERSION,
      source_store_id: this.store_id,
      owner_id: this.owner_id,
      record_id: rec.record_id,
      lineage_id: rec.lineage_id,
      version: rec.version,
      deleted_at: nowIso,
      deletion_version: this.deletionEpoch,
      request_id: requestId,
    };
    this.tombstones.set(recId, tombstone);
    // Erase content/ciphertext completely (Section 4.3, 4.4)
    this.records.delete(recId);
    this.derivedFrom.delete(recId);
    return tombstone;
  }

  forget(ctx, { request_id, record_id } = {}) {
    this._requireCapability("forget");
    this._requirePrincipal(ctx, "forget");

    if (typeof request_id !== "string" || request_id.length === 0) {
      throw new AmsError("INVALID_REQUEST", "request_id is required for forget.");
    }
    if (!isValidId(record_id)) {
      throw new AmsError("INVALID_REQUEST", "Valid record_id is required for forget.");
    }

    // Section 4.9: Idempotent repeat returns current report; reuse for another target -> IDEMPOTENCY_CONFLICT
    const prior = this.forgetReports.get(request_id);
    if (prior) {
      if (prior.target_record_id !== record_id) {
        throw new AmsError("IDEMPOTENCY_CONFLICT", "request_id already used for a different target record.");
      }
      return clone(prior.report);
    }

    const targetRec = this.records.get(record_id);
    if (!targetRec && !this.tombstones.has(record_id)) {
      throw notFound();
    }

    const nowIso = this.now(ctx);
    const derivedRecordIds = this._collectTransitiveDerivedRecords(record_id);
    const allAffectedIds = new Set([record_id, ...derivedRecordIds]);

    // Step 1: Atomically advance deletion_epoch & persist tombstones (logical deletion effective)
    this.deletionEpoch += 1;
    this._tombstoneRecord(record_id, request_id, nowIso);

    const erasedDerivedRecords = [];
    for (const did of derivedRecordIds) {
      if (this.records.has(did)) {
        this._tombstoneRecord(did, request_id, nowIso);
        erasedDerivedRecords.push(did);
      }
    }

    // Step 2: Invalidate idempotency response caches & cursors referencing affected records
    let invalidatedCaches = 0;
    for (const receipt of this.idempotencyReceipts.values()) {
      if (allAffectedIds.has(receipt.record_id) && !receipt.erased) {
        receipt.erased = true;
        invalidatedCaches += 1;
      }
    }
    // Invalidate all live search cursors (snapshot epoch changed)
    if (this.cursors.size > 0) {
      invalidatedCaches += this.cursors.size;
      this.cursors.clear();
    }

    // Step 3: Invalidate queued Share deliveries referencing affected records
    const erasedDeliveries = [];
    for (const item of this.shareDeliveries.values()) {
      if (item.active && item.derived_from.some(src => allAffectedIds.has(src))) {
        item.active = false;
        item.delivery = null;
        erasedDeliveries.push(item.delivery_id);
      }
    }

    // Step 4: Collect affected derived artifacts & external recipient limitations
    const results = [
      {
        category: "primary_record",
        disposition: "deleted",
        artifacts: [{ artifact_id: record_id, disposition: "deleted" }],
      },
    ];

    if (erasedDerivedRecords.length > 0) {
      results.push({
        category: "derived_records",
        disposition: "deleted",
        count: erasedDerivedRecords.length,
        artifacts: erasedDerivedRecords.map(id => ({ artifact_id: id, disposition: "deleted" })),
      });
    } else {
      results.push({ category: "derived_records", disposition: "not_applicable" });
    }

    const limitations = [];
    const groupedByCatAndGroup = new Map(); // `${cat}|${holder}|${disp}|${set_id}` -> entry

    for (const art of this.derivedArtifacts.values()) {
      const affected = art.derived_from.some(src => allAffectedIds.has(src));
      if (!affected) continue;

      if (art.external_recipient) {
        limitations.push({
          category: "external_recipient",
          recipient_id: art.external_recipient.recipient_id,
          disposition: art.external_recipient.disposition ?? "unverified",
          reason: art.external_recipient.reason ?? "recipient_confirmation_unavailable",
        });
        continue;
      }

      art.blocked = true;
      const disp = art.disposition_on_forget;
      if (disp === "deleted" || disp === "crypto_erased" || disp === "recomputed") {
        art.deleted = true;
      }

      const groupKey = `${art.category}|${art.holder ?? "provider"}|${disp}|${art.set_id ?? ""}`;
      if (!groupedByCatAndGroup.has(groupKey)) {
        groupedByCatAndGroup.set(groupKey, {
          category: art.category,
          disposition: disp,
          ...(art.holder && art.holder !== "provider" ? { holder: art.holder } : {}),
          ...(art.set_id ? { set_id: art.set_id } : {}),
          ...(art.deadline ? { deadline: art.deadline } : {}),
          ...(art.retention_policy_ref ? { retention_policy_ref: art.retention_policy_ref } : {}),
          ...(art.reason_code ? { reason_code: art.reason_code } : {}),
          artifacts: [],
        });
      }
      groupedByCatAndGroup.get(groupKey).artifacts.push({
        artifact_id: art.artifact_id,
        disposition: disp,
      });
    }

    const seenCategories = new Set(["primary_record", "derived_records"]);
    for (const entry of groupedByCatAndGroup.values()) {
      seenCategories.add(entry.category);
      results.push({
        ...entry,
        count: entry.artifacts.length,
      });
    }

    // Standard categories in Section 4.8
    if (!seenCategories.has("deliveries")) {
      results.push(
        erasedDeliveries.length > 0
          ? {
              category: "deliveries",
              disposition: "deleted",
              count: erasedDeliveries.length,
              artifacts: erasedDeliveries.map(id => ({ artifact_id: id, disposition: "deleted" })),
            }
          : { category: "deliveries", disposition: "not_applicable" },
      );
      seenCategories.add("deliveries");
    }
    if (!seenCategories.has("caches")) {
      results.push(
        invalidatedCaches > 0
          ? { category: "caches", disposition: "deleted", count: invalidatedCaches }
          : { category: "caches", disposition: "not_applicable" },
      );
      seenCategories.add("caches");
    }
    for (const cat of ["summaries", "embeddings", "search_indexes", "agent_context", "training_datasets", "backups"]) {
      if (!seenCategories.has(cat)) {
        results.push({ category: cat, disposition: "not_applicable" });
      }
    }

    const status = computeForgetStatus(results, true, true);
    const report = {
      request_id,
      record_id,
      status,
      requested_at: nowIso,
      effective_at: nowIso,
      updated_at: nowIso,
      results,
      limitations,
    };

    this.forgetReports.set(request_id, { target_record_id: record_id, report });
    return clone(report);
  }

  get_forget_report(ctx, { request_id } = {}) {
    this._requireCapability("get_forget_report");
    this._requirePrincipal(ctx, "get_forget_report");
    const item = this.forgetReports.get(request_id);
    if (!item) throw notFound();
    return clone(item.report);
  }

  // --- Explain Operation (Section 3.6 & AMS-CORE-EXPLAIN-001) ---

  explain(ctx, { record_id, mode = undefined, grant_id = undefined } = {}) {
    this._requireCapability("explain");
    const nowIso = this.now(ctx);
    const isPrincipal = this._isPrincipal(ctx);

    if (!isValidId(record_id)) {
      throw new AmsError("INVALID_REQUEST", "Valid record_id is required.");
    }

    // Principal deletion view (Section 3.6 & 4.9)
    if (mode === "deletion") {
      if (!isPrincipal) throw notFound();
      const tomb = this.tombstones.get(record_id);
      if (!tomb) throw notFound();
      const forgetItem = this.forgetReports.get(tomb.request_id);
      return {
        mode: "deletion",
        tombstone: clone(tomb),
        forget_report: forgetItem ? clone(forgetItem.report) : null,
      };
    }

    if (this.tombstones.has(record_id)) throw notFound();
    const rec = this.records.get(record_id);
    if (!rec) throw notFound();
    this._validateTokenBoundary(ctx, rec.service_level);

    let authGrant = null;
    let attemptId = null;
    if (!isPrincipal) {
      authGrant = this._evaluateSingleGrant(ctx, {
        grant_id: grant_id ?? ctx?.grant_id,
        operations: ["explain"],
        target_record_ids: [record_id],
        require_share: true,
        hide_existence: true,
      });
      attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: authGrant.grant.grant_id,
        actor_id: ctx?.actor_id ?? authGrant.grant.recipient_id,
        recipient_id: authGrant.grant.recipient_id,
        action: "explain",
        scope_ref: record_id,
        purpose: authGrant.grant.purpose,
        profile: SERVICE_LEVEL_TO_PROFILE[rec.service_level],
        outcome: "authorized",
        execution_id: authGrant.execution_id,
      });
    }

    const allowedScope = authGrant ? new Set(authGrant.grant.scope.record_ids) : null;

    // Supersession lineage (authorized, non-forgotten entries only — no placeholders/counts)
    const chainIds = this.lineages.get(rec.lineage_id) || [];
    const lineage = [];
    for (const id of chainIds) {
      if (this.tombstones.has(id)) continue;
      if (allowedScope && !allowedScope.has(id)) continue;
      const item = this.records.get(id);
      if (!item) continue;
      lineage.push({
        record_id: item.record_id,
        version: item.version,
        status: this._effectiveStatus(item, nowIso),
        provenance: clone(item.provenance),
        created_at: item.created_at,
      });
    }

    // Derivation links (authorized, non-forgotten only)
    const derivedFrom = (this.derivedFrom.get(record_id) || []).filter(
      id => !this.tombstones.has(id) && (!allowedScope || allowedScope.has(id)),
    );

    // Grants & ExposureEvents: Principal sees full audit; grantee sees ONLY its own grant/events
    const grants = [];
    for (const entry of this.grants.values()) {
      if (!entry.grant.scope.record_ids.includes(record_id)) continue;
      if (!isPrincipal && entry.grant.grant_id !== authGrant.grant.grant_id) continue;
      grants.push({
        grant_id: entry.grant.grant_id,
        recipient_id: entry.grant.recipient_id,
        operations: [...entry.grant.operations],
        permissions: { ...entry.grant.permissions },
        purpose: entry.grant.purpose,
        state: this._computeGrantState(entry, nowIso),
      });
    }

    const exposureEvents = this.exposures
      .filter(ev => {
        const refsRecord = ev.scope_ref.split(",").includes(record_id);
        if (!refsRecord) return false;
        if (isPrincipal) return true;
        return ev.grant_id === authGrant.grant.grant_id && ev.recipient_id === authGrant.grant.recipient_id;
      })
      .map(e => clone(e));

    if (authGrant && attemptId) {
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: authGrant.grant.grant_id,
        actor_id: ctx?.actor_id ?? authGrant.grant.recipient_id,
        recipient_id: authGrant.grant.recipient_id,
        action: "explain",
        scope_ref: record_id,
        purpose: authGrant.grant.purpose,
        profile: SERVICE_LEVEL_TO_PROFILE[rec.service_level],
        outcome: "disclosed",
        execution_id: authGrant.execution_id,
      });
    }

    return {
      record_id: rec.record_id,
      lineage_id: rec.lineage_id,
      version: rec.version,
      status: this._effectiveStatus(rec, nowIso),
      service_level: rec.service_level,
      provenance: clone(rec.provenance),
      lineage,
      derived_from: derivedFrom,
      grants,
      exposure_events: exposureEvents,
    };
  }

  // --- Portability: Export & Import (Section 7 & AMS-PORT-*) ---

  export(ctx, {
    content_mode = "ciphertext",
    include_integrity = true,
    include_exposure_events = true,
    grant_id = undefined,
  } = {}) {
    this._requireCapability("export");
    this._requirePrincipal(ctx, "export");
    if (content_mode !== "ciphertext" && content_mode !== "plaintext") {
      throw new AmsError("INVALID_REQUEST", "content_mode must be 'ciphertext' or 'plaintext'.");
    }
    const nowIso = this.now(ctx);

    const exportedRecords = [];
    const assistIds = [];
    for (const rec of this.records.values()) {
      if (this.tombstones.has(rec.record_id)) continue;
      if (content_mode === "ciphertext") {
        // Never place plaintext in a ciphertext-mode export (Section 7.1)
        if (rec.service_level === "connected_assist") continue;
        exportedRecords.push(this._materializeRecord(rec, nowIso));
      } else {
        // Store cannot produce plaintext export of Sealed/Share records (Section 7.1)
        if (rec.service_level === "sealed" || rec.service_level === "connected_share") {
          throw new AmsError(
            "UNSUPPORTED_FOR_SERVICE_LEVEL",
            "Store cannot produce plaintext export of Sealed or Connected-Share records.",
          );
        }
        assistIds.push(rec.record_id);
        exportedRecords.push(this._materializeRecord(rec, nowIso));
      }
    }

    if (content_mode === "plaintext" && assistIds.length > 0) {
      const auth = this._evaluateSingleGrant(ctx, {
        grant_id: grant_id ?? ctx?.grant_id,
        operations: ["export"],
        target_record_ids: assistIds,
        require_assist: true,
      });
      const attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: auth.grant.grant_id,
        actor_id: auth.grant.processor_id,
        recipient_id: auth.grant.recipient_id,
        action: "export",
        scope_ref: assistIds.join(","),
        purpose: auth.grant.purpose,
        profile: "AMS-Connected-Assist",
        outcome: "authorized",
        execution_id: auth.execution_id,
      });
      this._appendExposureEvent({
        attempt_id: attemptId,
        occurred_at: nowIso,
        grant_id: auth.grant.grant_id,
        actor_id: auth.grant.processor_id,
        recipient_id: auth.grant.recipient_id,
        action: "export",
        scope_ref: assistIds.join(","),
        purpose: auth.grant.purpose,
        profile: "AMS-Connected-Assist",
        outcome: "processed",
        execution_id: auth.execution_id,
      });
    }

    const tombstones = [...this.tombstones.values()].map(clone);
    const revocations = this.revocations.map(clone);
    const grants = [...this.grants.values()].map(entry => ({
      ...clone(entry.grant),
      state: this._computeGrantState(entry, nowIso),
    }));
    const exposureEvents = include_exposure_events ? this.exposures.map(clone) : [];

    const derivedData = [];
    for (const [recId, sources] of this.derivedFrom.entries()) {
      if (this.tombstones.has(recId)) continue;
      derivedData.push({
        artifact_id: recId,
        type: "derived_record",
        derived_from: [...sources],
        holder: "provider",
        location: `record:${recId}`,
      });
    }
    for (const art of this.derivedArtifacts.values()) {
      if (art.deleted) continue;
      derivedData.push({
        artifact_id: art.artifact_id,
        type: art.category,
        derived_from: [...art.derived_from],
        holder: art.holder ?? "provider",
        location: `artifact:${art.artifact_id}`,
      });
    }

    const profileSet = new Set(exportedRecords.map(r => SERVICE_LEVEL_TO_PROFILE[r.service_level]));
    const doc = {
      schema_version: EXPORT_SCHEMA_VERSION,
      manifest: {
        ams_version: AMS_SPEC_VERSION,
        export_id: `expdoc_${randomUUID().replace(/-/g, "").slice(0, 12)}`,
        source_store_id: this.store_id,
        owner_id: this.owner_id,
        exported_at: nowIso,
        exporter: { name: "ams-reference-plugin", version: "0.1.0" },
        profiles: [...profileSet],
        content_mode,
        capabilities: [
          ...(include_exposure_events ? ["exposure_history"] : []),
          ...(derivedData.length > 0 ? ["derived_data_artifacts"] : []),
        ],
        counts: {
          records: exportedRecords.length,
          tombstones: tombstones.length,
          revocations: revocations.length,
          grants: grants.length,
          exposure_events: exposureEvents.length,
          derived_data: derivedData.length,
        },
        deletion_state_ref: {
          source_store_id: this.store_id,
          deletion_epoch: this.deletionEpoch,
          as_of: nowIso,
        },
      },
      records: exportedRecords,
      deletion_state: {
        source_store_id: this.store_id,
        owner_id: this.owner_id,
        deletion_epoch: this.deletionEpoch,
        as_of: nowIso,
        tombstones,
        revocations,
      },
      grants,
      exposure_events: exposureEvents,
      derived_data: derivedData,
    };

    if (include_integrity) {
      doc.manifest.integrity = { algorithm: "sha256" };
      const digest = `sha256:${sha256Hex(Buffer.from(jcs(doc), "utf8"))}`;
      doc.manifest.integrity.digest = digest;
    }

    return doc;
  }

  import(ctx, exportDoc, {
    verified_deletion_state = null,
    confirm_warnings = false,
    confirm_downgrade = false,
    target_service_level = null,
    grant_id = undefined,
  } = {}) {
    this._requireCapability("import");
    this._requirePrincipal(ctx, "import");
    const nowIso = this.now(ctx);
    const lossReport = [];

    const addLoss = (source_pointer, element_type, reason_code, severity, blocking, detail) => {
      lossReport.push({ source_pointer, element_type, reason_code, severity, blocking, detail });
    };

    if (!isPlainObject(exportDoc) || !isPlainObject(exportDoc.manifest)) {
      throw new AmsError("INVALID_REQUEST", "Malformed export document.");
    }

    // Step 1: Version negotiation (Section 7.5 & AMS-PORT-VER-001)
    const parsedVer = parseSemver(exportDoc.manifest.ams_version);
    if (!parsedVer || parsedVer[0] !== this.supported_ams_major) {
      addLoss(
        "/manifest/ams_version",
        "manifest_field",
        "version_incompatible",
        "error",
        true,
        `Export major version '${exportDoc.manifest.ams_version}' is outside supported major ${this.supported_ams_major}.`,
      );
      throw new AmsError("VERSION_INCOMPATIBLE", "Incompatible AMS major version.", { loss_report: lossReport });
    }

    // Verify integrity digest if present (Section 7.1 & 7.2.1)
    if (exportDoc.manifest.integrity) {
      const supplied = exportDoc.manifest.integrity.digest;
      const copy = clone(exportDoc);
      delete copy.manifest.integrity.digest;
      delete copy.manifest.integrity.signature;
      const expected = `sha256:${sha256Hex(Buffer.from(jcs(copy), "utf8"))}`;
      if (supplied !== expected) {
        addLoss("/manifest/integrity", "manifest_field", "integrity_check_failed", "error", true, "JCS integrity digest mismatch.");
        return { imported: false, quarantined: true, loss_report: lossReport };
      }
    }

    // Step 2: Verify deletion & revocation freshness (Section 7.2.2, AMS-PORT-DELETE-001, AMS-CORE-FORGET-003)
    const ds = exportDoc.deletion_state;
    if (!isPlainObject(ds) || !Array.isArray(ds.tombstones) || !Array.isArray(ds.revocations)) {
      addLoss("/deletion_state", "deletion_state", "deletion_state_unavailable", "error", true, "Mandatory deletion_state is missing.");
      return { imported: false, quarantined: true, loss_report: lossReport };
    }
    const isSameStore = ds.source_store_id === this.store_id;
    const hasVerifiedFreshness = isSameStore || (
      isPlainObject(verified_deletion_state) &&
      verified_deletion_state.source_store_id === ds.source_store_id &&
      Number.isInteger(verified_deletion_state.deletion_epoch) &&
      verified_deletion_state.deletion_epoch >= ds.deletion_epoch
    );
    if (!hasVerifiedFreshness) {
      addLoss(
        "/deletion_state",
        "deletion_state",
        "deletion_state_unavailable",
        "error",
        true,
        "Cannot verify current deletion_state freshness for external source_store_id; scope quarantined.",
      );
      return { imported: false, quarantined: true, loss_report: lossReport };
    }

    // Stage merged tombstones & revocations (tombstones and revocations ALWAYS win!)
    const incomingTombstones = [...ds.tombstones, ...(verified_deletion_state?.tombstones || [])];
    const incomingRevocations = [...ds.revocations, ...(verified_deletion_state?.revocations || [])];
    const mergedTombstoneIds = new Set(this.tombstones.keys());
    const mergedRevokedGrants = new Set(
      this.revocations.filter(r => r.target_type === "grant").map(r => r.target_id),
    );
    for (const [gid, entry] of this.grants.entries()) {
      if (entry.state === "revoked" || entry.grant.revoked_at) mergedRevokedGrants.add(gid);
    }

    for (const t of incomingTombstones) {
      if (t.owner_id !== this.owner_id) continue;
      mergedTombstoneIds.add(t.record_id);
    }
    for (const rev of incomingRevocations) {
      if (rev.owner_id !== this.owner_id) continue;
      if (rev.target_type === "grant") mergedRevokedGrants.add(rev.target_id);
    }

    // Build derived_from map from export derived_data
    const derivedLinksByRec = new Map();
    const derivedArtifactsToStage = [];
    for (let i = 0; i < (exportDoc.derived_data || []).length; i++) {
      const dd = exportDoc.derived_data[i];
      if (dd.type === "derived_record") {
        derivedLinksByRec.set(dd.artifact_id, dd.derived_from || []);
      } else {
        derivedArtifactsToStage.push({ idx: i, dd });
      }
    }

    // Stage records (Step 4)
    const stagedRecords = [];
    for (let i = 0; i < (exportDoc.records || []).length; i++) {
      const rec = exportDoc.records[i];
      if (mergedTombstoneIds.has(rec.record_id)) {
        addLoss(`/records/${i}`, "record", "stale_record_blocked", "warning", false, `Record '${rec.record_id}' blocked by tombstone.`);
        continue;
      }
      // Protection downgrade check (Section 7.3 & AMS-PORT-DOWNGRADE-001)
      if (
        (rec.service_level === "sealed" || rec.service_level === "connected_share") &&
        target_service_level === "connected_assist"
      ) {
        if (!confirm_downgrade) {
          addLoss(
            `/records/${i}`,
            "record",
            "unsupported_profile",
            "error",
            false,
            "Importing blind-profile record into connected_assist requires explicit Principal downgrade confirmation.",
          );
          return { imported: false, quarantined: true, loss_report: lossReport };
        }
        // Downgrade requires Assist opt-in, ingest grant, and durable ExposureEvent
        const auth = this._evaluateSingleGrant(ctx, {
          grant_id: grant_id ?? ctx?.grant_id,
          operations: ["ingest"],
          target_record_ids: [rec.record_id],
          require_assist: true,
          allow_reservation: true,
        });
        const attemptId = `att_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
        this._appendExposureEvent({
          attempt_id: attemptId,
          occurred_at: nowIso,
          grant_id: auth.grant.grant_id,
          actor_id: auth.grant.processor_id,
          recipient_id: auth.grant.recipient_id,
          action: "ingest",
          scope_ref: rec.record_id,
          purpose: auth.grant.purpose,
          profile: "AMS-Connected-Assist",
          outcome: "authorized",
          execution_id: auth.execution_id,
        });
        this._appendExposureEvent({
          attempt_id: attemptId,
          occurred_at: nowIso,
          grant_id: auth.grant.grant_id,
          actor_id: auth.grant.processor_id,
          recipient_id: auth.grant.recipient_id,
          action: "ingest",
          scope_ref: rec.record_id,
          purpose: auth.grant.purpose,
          profile: "AMS-Connected-Assist",
          outcome: "processed",
          execution_id: auth.execution_id,
        });
      }

      // Check mandatory derived_from preservation (Section 7.2.4, AMS-PORT-LOSS-001)
      const links = derivedLinksByRec.get(rec.record_id) || rec.derived_from || null;
      if (rec.is_derived === true && (!Array.isArray(links) || links.length === 0)) {
        addLoss(
          `/records/${i}`,
          "record",
          "derivation_links_lost",
          "error",
          true,
          `Derived record '${rec.record_id}' is missing mandatory derived_from links.`,
        );
        continue;
      }

      stagedRecords.push({ rec, links: Array.isArray(links) ? links : [] });
    }

    // Stage grants (Step 5: non-revoked start inactive; revoked stay terminal; unknown constraints block)
    const stagedGrants = [];
    for (let i = 0; i < (exportDoc.grants || []).length; i++) {
      const g = exportDoc.grants[i];
      // Check unknown security constraints or scope.fields
      let constraintBlocked = false;
      for (const k of Object.keys(g.constraints || {})) {
        if (!KNOWN_GRANT_CONSTRAINTS.includes(k)) {
          addLoss(
            `/grants/${i}/constraints/${k}`,
            "grant",
            "unsupported_security_constraint",
            "error",
            true,
            `Grant '${g.grant_id}' contains unsupported security constraint '${k}'.`,
          );
          constraintBlocked = true;
        }
      }
      for (const k of Object.keys(g.scope || {})) {
        if (k !== "record_ids" && k !== "membership") {
          addLoss(
            `/grants/${i}/scope/${k}`,
            "grant",
            "unsupported_security_constraint",
            "error",
            true,
            `Grant '${g.grant_id}' contains unsupported scope selector '${k}'.`,
          );
          constraintBlocked = true;
        }
      }
      if (constraintBlocked) continue;

      const isRevoked = mergedRevokedGrants.has(g.grant_id) || g.state === "revoked" || Boolean(g.revoked_at);
      const isExpired = parseTimeMs(nowIso) >= parseTimeMs(g.expires_at) || g.state === "expired";
      const isExhausted = g.state === "exhausted";
      let nextState = "inactive";
      if (isRevoked) nextState = "revoked";
      else if (isExhausted) nextState = "exhausted";
      else if (isExpired) nextState = "expired";
      else {
        addLoss(
          `/grants/${i}`,
          "grant",
          "grant_requires_reapproval",
          "warning",
          false,
          `Imported grant '${g.grant_id}' starts inactive and requires Principal re-approval.`,
        );
      }
      stagedGrants.push({ grant: g, state: nextState });
    }

    // Report missing exposure history (Section 7.3)
    if (!exportDoc.manifest.capabilities?.includes("exposure_history") &&
        (!exportDoc.exposure_events || exportDoc.exposure_events.length === 0)) {
      addLoss(
        "/exposure_events",
        "exposure_event",
        "exposure_history_incomplete",
        "warning",
        false,
        "Export does not include exposure history; completeness state is unknown.",
      );
    }

    // Check unsupported optional capabilities declared in export manifest (AMS-PORT-LOSS-001)
    for (let i = 0; i < (exportDoc.manifest.capabilities || []).length; i++) {
      const cap = exportDoc.manifest.capabilities[i];
      if (cap === "assist_embeddings" && this.capabilities.embeddings === "none") {
        addLoss(
          `/manifest/capabilities/${i}`,
          "manifest_field",
          "derived_data_untransferable",
          "warning",
          false,
          "Optional capability 'assist_embeddings' is not enabled on destination store.",
        );
      }
    }

    // Blocking errors MUST NOT be bypassed by confirm_warnings (Section 7.2.6, 7.4)
    const hasBlocking = lossReport.some(e => e.blocking === true);
    if (hasBlocking) {
      return { imported: false, quarantined: true, loss_report: lossReport };
    }
    const hasNonBlockingError = lossReport.some(e => e.severity === "error" && !e.blocking);
    if (hasNonBlockingError && !confirm_warnings) {
      return { imported: false, quarantined: true, loss_report: lossReport };
    }

    // Atomic Commit: merge tombstones & revocations first and propagate to existing local records!
    for (const t of incomingTombstones) {
      if (t.owner_id !== this.owner_id) continue;
      if (!this.tombstones.has(t.record_id)) {
        this.deletionEpoch = Math.max(this.deletionEpoch + 1, t.deletion_version ?? 0);
        this.tombstones.set(t.record_id, clone(t));
      }
      // Propagate to existing local record & its derivatives (AMS-PORT-DELETE-001)
      if (this.records.has(t.record_id)) {
        const affected = this._collectTransitiveDerivedRecords(t.record_id);
        this.records.delete(t.record_id);
        this.derivedFrom.delete(t.record_id);
        for (const did of affected) {
          this._tombstoneRecord(did, t.request_id, nowIso);
        }
      }
    }
    for (const rev of incomingRevocations) {
      if (rev.owner_id !== this.owner_id) continue;
      if (!this.revocations.some(r => r.target_type === rev.target_type && r.target_id === rev.target_id && r.revocation_version === rev.revocation_version)) {
        this.revocations.push(clone(rev));
      }
      if (rev.target_type === "grant" && this.grants.has(rev.target_id)) {
        const entry = this.grants.get(rev.target_id);
        entry.state = "revoked";
        entry.grant.revoked_at = entry.grant.revoked_at ?? rev.revoked_at;
      }
    }

    // Commit staged records preserving exact record_id, lineage_id, version, AAD fields
    for (const { rec, links } of stagedRecords) {
      if (this.tombstones.has(rec.record_id)) continue;
      const stored = clone(rec);
      delete stored.is_derived;
      delete stored.derived_from;
      this.records.set(stored.record_id, stored);
      this.usedIds.add(stored.record_id);
      if (!this.lineages.has(stored.lineage_id)) {
        this.lineages.set(stored.lineage_id, []);
      }
      const chain = this.lineages.get(stored.lineage_id);
      if (!chain.includes(stored.record_id)) {
        chain.push(stored.record_id);
        chain.sort((a, b) => (this.records.get(a)?.version ?? 0) - (this.records.get(b)?.version ?? 0));
      }
      if (links.length > 0) {
        this.derivedFrom.set(stored.record_id, [...new Set(links)]);
      }
    }

    // Commit staged grants
    for (const { grant, state } of stagedGrants) {
      const cleanGrant = clone(grant);
      delete cleanGrant.state;
      if (state === "revoked" && !cleanGrant.revoked_at) {
        cleanGrant.revoked_at = nowIso;
      }
      this.grants.set(cleanGrant.grant_id, {
        grant: cleanGrant,
        state,
        consumed_execution_id: null,
      });
    }

    // Preserve exposure events verbatim
    for (const ev of exportDoc.exposure_events || []) {
      if (!this.exposures.some(existing => existing.event_id === ev.event_id)) {
        this.exposures.push(Object.freeze(clone(ev)));
      }
    }

    // Stage derived_data artifacts
    for (const { dd } of derivedArtifactsToStage) {
      if (dd.derived_from.some(src => this.tombstones.has(src))) continue;
      if (!this.derivedArtifacts.has(dd.artifact_id)) {
        this.derivedArtifacts.set(dd.artifact_id, {
          artifact_id: dd.artifact_id,
          category: dd.type,
          derived_from: [...dd.derived_from],
          holder: dd.holder ?? "provider",
          disposition_on_forget: "deleted",
          external_recipient: null,
          blocked: false,
          deleted: false,
        });
      }
    }

    return { imported: true, quarantined: false, loss_report: lossReport };
  }

  // Backup snapshot & restore helper (Section 4.6, 7.2, AMS-CORE-FORGET-003)
  createBackupSnapshot(ctx) {
    this._requirePrincipal(ctx, "create_backup");
    return this.export(ctx, { content_mode: "ciphertext", include_integrity: true });
  }

  restoreBackupSnapshot(ctx, backupDoc, options = {}) {
    this._requirePrincipal(ctx, "restore_backup");
    // Apply current independent deletion & revocation history before opening restored state!
    return this.import(ctx, backupDoc, options);
  }
}

// --- Section 9.4 MCP Adapter Binding (AMS-PLUGIN-003 & AMS-PLUGIN-004) ---

const MCP_TOOL_DEFINITIONS = Object.freeze([
  {
    name: "ams.add",
    operation: "add",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["record"],
      properties: {
        record: { type: "object" },
        derived_from: { type: "array", items: { type: "string" } },
        idempotency_key: { type: "string" },
        grant_id: { type: "string" },
      },
    },
  },
  {
    name: "ams.search",
    operation: "search",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        retrieval_mode: { type: "string", enum: ["core", "assist_semantic"] },
        filter: { type: "object" },
        sort: { type: "object" },
        limit: { type: "integer", minimum: 1, maximum: 100 },
        cursor: { type: ["string", "null"] },
        grant_id: { type: "string" },
      },
    },
  },
  {
    name: "ams.get",
    operation: "get",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        record_id: { type: "string" },
        lineage_id: { type: "string" },
        include_expired: { type: "boolean" },
        include_lineage_summary: { type: "boolean" },
        grant_id: { type: "string" },
      },
    },
  },
  {
    name: "ams.update",
    operation: "update",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["target_record_id", "expected_version", "record"],
      properties: {
        target_record_id: { type: "string" },
        expected_version: { type: "integer", minimum: 1 },
        record: { type: "object" },
        derived_from: { type: "array", items: { type: "string" } },
        idempotency_key: { type: "string" },
        grant_id: { type: "string" },
        approve_service_level_change: { type: "boolean" },
      },
    },
  },
  {
    name: "ams.forget",
    operation: "forget",
    annotations: { readOnlyHint: false, destructiveHint: true },
    inputSchema: {
      type: "object",
      required: ["request_id", "record_id"],
      properties: {
        request_id: { type: "string" },
        record_id: { type: "string" },
      },
    },
  },
  {
    name: "ams.explain",
    operation: "explain",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["record_id"],
      properties: {
        record_id: { type: "string" },
        mode: { type: "string", enum: ["deletion"] },
        grant_id: { type: "string" },
      },
    },
  },
  {
    name: "ams.export",
    operation: "export",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        content_mode: { type: "string", enum: ["ciphertext", "plaintext"] },
        include_integrity: { type: "boolean" },
        include_exposure_events: { type: "boolean" },
        grant_id: { type: "string" },
      },
    },
  },
  {
    name: "ams.import",
    operation: "import",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["document"],
      properties: {
        document: { type: "object" },
        verified_deletion_state: { type: "object" },
        confirm_warnings: { type: "boolean" },
        confirm_downgrade: { type: "boolean" },
        target_service_level: { type: "string" },
        grant_id: { type: "string" },
      },
    },
  },
  {
    name: "ams.issue_grant",
    operation: "issue_grant",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["grant"],
      properties: { grant: { type: "object" } },
    },
  },
  {
    name: "ams.get_grant",
    operation: "get_grant",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["grant_id"],
      properties: { grant_id: { type: "string" } },
    },
  },
  {
    name: "ams.revoke_grant",
    operation: "revoke_grant",
    annotations: { readOnlyHint: false, destructiveHint: true },
    inputSchema: {
      type: "object",
      required: ["grant_id"],
      properties: { grant_id: { type: "string" } },
    },
  },
  {
    name: "ams.get_forget_report",
    operation: "get_forget_report",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      required: ["request_id"],
      properties: { request_id: { type: "string" } },
    },
  },
]);

export class AmsMcpAdapter {
  constructor(store, manifest = null) {
    this.store = store;
    this.manifest = manifest;
  }

  listTools() {
    const allowed = new Set(this.store.capabilities.operations);
    return MCP_TOOL_DEFINITIONS
      .filter(t => allowed.has(t.operation))
      .map(t => clone(t));
  }

  callTool(toolName, args = {}, ctx = null) {
    const def = MCP_TOOL_DEFINITIONS.find(t => t.name === toolName);
    if (!def) {
      return new AmsError("INVALID_REQUEST", `Unknown MCP tool: ${toolName}`).toJSON();
    }
    try {
      // Host-level capability gate + store-level independent refusal (AMS-PLUGIN-002)
      if (this.manifest && !this.manifest.capabilities.operations.includes(def.operation)) {
        throw new AmsError("GRANT_DENIED", `Operation '${def.operation}' denied by host manifest.`);
      }
      if (def.operation === "import") {
        const { document, ...opts } = args;
        return this.store.import(ctx, document, opts);
      }
      return this.store[def.operation](ctx, args);
    } catch (err) {
      if (err instanceof AmsError) return err.toJSON();
      return new AmsError("INVALID_REQUEST", err?.message ?? "Unexpected error.").toJSON();
    }
  }
}
