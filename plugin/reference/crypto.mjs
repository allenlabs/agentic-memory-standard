// AMS Sealed client encryption. WebCrypto only: runs in browsers,
// Node, and Workers unchanged. AES-256-GCM, random 96-bit nonce per
// record (nonce uniqueness is per key, spec Section 0.4).
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => Buffer.from(buf).toString("base64");
const unb64 = s => Buffer.from(s, "base64");

export async function generateUserKey() {
  return subtle.generateKey({ name: "AES-GCM", length: 256 }, true,
    ["encrypt", "decrypt"]);
}
export async function exportKey(key) {
  return b64(await subtle.exportKey("raw", key));
}
export async function importKey(raw) {
  return subtle.importKey("raw", unb64(raw), "AES-GCM", true,
    ["encrypt", "decrypt"]);
}

// Encrypt a memory payload for Sealed/Share storage. The provider only
// ever sees this envelope; AAD binds it to the record identity.
export async function sealRecord(key, recordId, payload) {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt(
    { name: "AES-GCM", iv: nonce,
      additionalData: enc.encode(`ams:${recordId}`) },
    key, enc.encode(JSON.stringify(payload)));
  return { alg: "A256GCM", nonce: b64(nonce), ciphertext: b64(ciphertext) };
}
export async function openRecord(key, recordId, envelope) {
  const plain = await subtle.decrypt(
    { name: "AES-GCM", iv: unb64(envelope.nonce),
      additionalData: enc.encode(`ams:${recordId}`) },
    key, unb64(envelope.ciphertext));
  return JSON.parse(dec.decode(plain));
}

// Share: wrap the record key to a recipient ECDH P-256 public key.
// The provider relays ciphertext and wrapped key; it can open neither.
export async function generateRecipientKeys() {
  return subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true,
    ["deriveKey"]);
}
export async function exportPublicKey(key) {
  return b64(await subtle.exportKey("spki", key));
}
async function sharedWrapKey(privateKey, publicKey) {
  return subtle.deriveKey(
    { name: "ECDH", public: publicKey }, privateKey,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
export async function wrapKeyForRecipient(recordKey, recipientPublicJwkB64) {
  const ephemeral = await generateRecipientKeys();
  const recipientPublic = await subtle.importKey("spki",
    unb64(recipientPublicJwkB64), { name: "ECDH", namedCurve: "P-256" },
    false, []);
  const wrapKey = await sharedWrapKey(ephemeral.privateKey, recipientPublic);
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await subtle.encrypt({ name: "AES-GCM", iv: nonce },
    wrapKey, unb64(await exportKey(recordKey)));
  return { ephemeral_public: await exportPublicKey(ephemeral.publicKey),
           nonce: b64(nonce), wrapped_key: b64(wrapped) };
}
export async function unwrapKeyAsRecipient(recipientPrivate, wrapped) {
  const ephemeralPublic = await subtle.importKey("spki",
    unb64(wrapped.ephemeral_public), { name: "ECDH", namedCurve: "P-256" },
    false, []);
  const wrapKey = await sharedWrapKey(recipientPrivate, ephemeralPublic);
  const raw = await subtle.decrypt(
    { name: "AES-GCM", iv: unb64(wrapped.nonce) },
    wrapKey, unb64(wrapped.wrapped_key));
  return importKey(b64(raw));
}

// --- Envelope encryption: per-record DEK wrapped into KEK key slots ---
// Every record gets a fresh DEK, so nonce uniqueness is per DEK and
// crypto-erasure of one record never affects others (spec 0.4, 4.5).
// The payload layer is byte-identical to the legacy single-key format;
// the DEK is wrapped once per KEK into envelope.key_slots. Rotation and
// recovery only re-wrap the DEK and never touch the payload ciphertext.
// Recovery slots follow spec 6.9: user-held recovery keys, never
// provider-escrowed material. Envelopes carry only plain data fields;
// any extra fields a caller adds are copied by reference, not cloned.

// A KEK is { id, key }: the id selects which key slot it opens.
function validateKekId(id) {
  if (typeof id !== "string" || id.length === 0) {
    throw new Error("KEK id must be a non-empty string.");
  }
}
function validateKek(kek, name) {
  if (!kek || typeof kek !== "object" || !kek.key ||
      typeof kek.key !== "object" || !kek.key.algorithm) {
    throw new Error(`${name} must be a KEK object { id, key } from ` +
      "generateKek or importKek.");
  }
  validateKekId(kek.id);
  const alg = kek.key.algorithm;
  if (alg.name !== "AES-GCM" || alg.length !== 256) {
    throw new Error(`${name}.key must be an AES-256-GCM CryptoKey.`);
  }
}
function validateRecordId(recordId) {
  if (typeof recordId !== "string" || recordId.length === 0) {
    throw new Error("recordId must be a non-empty string.");
  }
}
export async function generateKek(id) {
  validateKekId(id);
  const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true,
    ["encrypt", "decrypt"]);
  return { id, key };
}
export async function exportKek(kek) {
  validateKek(kek, "kek");
  if (kek.key.extractable !== true) {
    throw new Error("exportKek requires an extractable KEK.");
  }
  return { id: kek.id, raw: b64(await subtle.exportKey("raw", kek.key)) };
}
export async function importKek(saved) {
  if (!saved || typeof saved !== "object") {
    throw new Error("importKek expects { id, raw } from exportKek.");
  }
  validateKekId(saved.id);
  assertCanonicalB64(saved.raw, "raw");
  const raw = unb64(saved.raw);
  if (raw.length !== 32) {
    throw new Error("KEK raw must be exactly 32 bytes (AES-256).");
  }
  return { id: saved.id, key: await subtle.importKey("raw", raw, "AES-GCM",
    true, ["encrypt", "decrypt"]) };
}

// Wrap AAD binds each slot to its record and KEK id: a slot copied from
// another record, or relabeled to a different KEK id, fails to unwrap.
// JSON array encoding keeps the binding unambiguous even when ids
// contain ':' (AMS record ids may): ["a:b","c"] and ["a","b:c"] differ.
const wrapAad = (recordId, kekId) =>
  enc.encode(JSON.stringify(["ams:wrap", recordId, kekId]));

async function wrapDek(dekRaw, kek, recordId) {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: wrapAad(recordId, kek.id) },
    kek.key, dekRaw);
  return { kek_id: kek.id, alg: "A256GCM", nonce: b64(nonce),
           wrapped_key: b64(wrapped) };
}
async function unwrapDek(slot, kek, recordId) {
  const raw = await subtle.decrypt(
    { name: "AES-GCM", iv: unb64(slot.nonce),
      additionalData: wrapAad(recordId, kek.id) },
    kek.key, unb64(slot.wrapped_key));
  return subtle.importKey("raw", raw, "AES-GCM", true,
    ["encrypt", "decrypt"]);
}

// Fail-closed validation of envelope and slot shape. Every entry point
// validates before use, so malformed input never surfaces as a raw
// TypeError from WebCrypto or Buffer, and alg labels are verified
// rather than trusted.
function assertCanonicalB64(value, field) {
  if (typeof value !== "string" || b64(unb64(value)) !== value) {
    throw new Error(`Invalid base64 in ${field}.`);
  }
}
function validateSlot(slot, index) {
  const at = `key_slots[${index}]`;
  if (!slot || typeof slot !== "object") {
    throw new Error(`Malformed envelope: ${at} must be an object.`);
  }
  if (typeof slot.kek_id !== "string" || slot.kek_id.length === 0) {
    throw new Error(`Malformed envelope: ${at}.kek_id must be a non-empty string.`);
  }
  if (slot.alg !== "A256GCM") {
    throw new Error(`Malformed envelope: ${at}.alg must be "A256GCM".`);
  }
  assertCanonicalB64(slot.nonce, `${at}.nonce`);
  assertCanonicalB64(slot.wrapped_key, `${at}.wrapped_key`);
  if (unb64(slot.nonce).length !== 12) {
    throw new Error(`Malformed envelope: ${at}.nonce must decode to 12 bytes.`);
  }
  // 32-byte DEK + 16-byte GCM tag; anything else contradicts the label.
  if (unb64(slot.wrapped_key).length !== 48) {
    throw new Error(`Malformed envelope: ${at}.wrapped_key must decode to 48 bytes.`);
  }
}
// Payload-layer fields, shared by envelope validation and legacy
// migration input checks.
function validatePayloadFields(envelope) {
  if (envelope.alg !== "A256GCM") {
    throw new Error(`Unsupported envelope alg: ${envelope.alg}.`);
  }
  assertCanonicalB64(envelope.nonce, "nonce");
  assertCanonicalB64(envelope.ciphertext, "ciphertext");
  if (unb64(envelope.nonce).length !== 12) {
    throw new Error("Malformed envelope: nonce must decode to 12 bytes.");
  }
  // A GCM tag is 16 bytes; anything shorter cannot be a sealed payload.
  if (unb64(envelope.ciphertext).length < 16) {
    throw new Error("Malformed envelope: ciphertext is too short.");
  }
}
function validateEnvelope(envelope) {
  if (!envelope || typeof envelope !== "object") {
    throw new Error("Envelope must be an object.");
  }
  validatePayloadFields(envelope);
  if (!Array.isArray(envelope.key_slots)) {
    throw new Error("No key_slots: not an envelope-encrypted record. " +
      "Use openRecord for legacy single-key envelopes, or migrate " +
      "with migrateLegacyEnvelope first.");
  }
  const seen = new Set();
  envelope.key_slots.forEach((slot, i) => {
    validateSlot(slot, i);
    if (seen.has(slot.kek_id)) {
      throw new Error(`Malformed envelope: duplicate slot for KEK '${slot.kek_id}'.`);
    }
    seen.add(slot.kek_id);
  });
}
function findSlot(envelope, kekId) {
  return envelope.key_slots.find(s => s.kek_id === kekId);
}
async function unwrapRecordDek(kek, recordId, envelope) {
  const slot = findSlot(envelope, kek.id);
  if (!slot) {
    const known = envelope.key_slots.map(s => s.kek_id).join(", ");
    throw new Error(`No key slot for KEK '${kek.id}' (slot ids: ${known}).`);
  }
  return unwrapDek(slot, kek, recordId);
}
function assertDistinctKekIds(keks) {
  const ids = keks.map(k => k.id);
  if (new Set(ids).size !== ids.length) {
    throw new Error("Duplicate KEK id across primary and recovery keys.");
  }
}

// Seal a record under a fresh DEK; wrap that DEK to the primary KEK and
// to every recovery KEK. The provider stores only this envelope.
export async function sealRecordEnvelope(kek, recordId, payload,
  { recoveryKeks = [] } = {}) {
  validateKek(kek, "kek");
  validateRecordId(recordId);
  if (!Array.isArray(recoveryKeks)) {
    throw new Error("recoveryKeks must be an array of KEK objects.");
  }
  for (const k of recoveryKeks) validateKek(k, "recoveryKek");
  const keks = [kek, ...recoveryKeks];
  assertDistinctKekIds(keks);
  const dek = await generateUserKey();
  const envelope = await sealRecord(dek, recordId, payload);
  const dekRaw = unb64(await exportKey(dek));
  const key_slots = [];
  for (const k of keks) key_slots.push(await wrapDek(dekRaw, k, recordId));
  return { ...envelope, key_slots };
}

export async function openRecordEnvelope(kek, recordId, envelope) {
  validateKek(kek, "kek");
  validateRecordId(recordId);
  validateEnvelope(envelope);
  const dek = await unwrapRecordDek(kek, recordId, envelope);
  return openRecord(dek, recordId, envelope);
}

// Master key rotation: unwrap the DEK with the old KEK and re-wrap it to
// the new KEK. nonce and ciphertext are carried over unchanged; the old
// slot is replaced, all other slots (e.g. recovery) are preserved.
export async function rotateKek(oldKek, newKek, recordId, envelope) {
  validateKek(oldKek, "oldKek");
  validateKek(newKek, "newKek");
  validateRecordId(recordId);
  validateEnvelope(envelope);
  if (newKek.id === oldKek.id) {
    throw new Error("rotateKek requires a new KEK id; re-keying under the " +
      "same id would silently split id-to-key bindings across records.");
  }
  if (findSlot(envelope, newKek.id)) {
    throw new Error(`KEK '${newKek.id}' already has a slot on this record.`);
  }
  const dek = await unwrapRecordDek(oldKek, recordId, envelope);
  const slot = await wrapDek(unb64(await exportKey(dek)), newKek, recordId);
  // Copy preserved slots: outputs share no mutable state with inputs.
  const key_slots = envelope.key_slots.map(s =>
    s.kek_id === oldKek.id ? slot : { ...s });
  return { ...envelope, key_slots };
}

// Add a recovery (or additional) slot to an existing envelope. Requires
// any KEK that can already open the record; ciphertext is untouched.
export async function addRecoverySlot(unlockKek, recoveryKek, recordId,
  envelope) {
  validateKek(unlockKek, "unlockKek");
  validateKek(recoveryKek, "recoveryKek");
  validateRecordId(recordId);
  validateEnvelope(envelope);
  if (findSlot(envelope, recoveryKek.id)) {
    throw new Error(`KEK '${recoveryKek.id}' already has a slot on this record.`);
  }
  const dek = await unwrapRecordDek(unlockKek, recordId, envelope);
  const slot = await wrapDek(unb64(await exportKey(dek)), recoveryKek,
    recordId);
  return { ...envelope,
    key_slots: [...envelope.key_slots.map(s => ({ ...s })), slot] };
}

// Migrate a legacy single-key envelope to the envelope format. The
// legacy key becomes this record's DEK: it is wrapped into key slots and
// the payload ciphertext stays byte-identical, so the legacy openRecord
// API keeps working on the migrated envelope. Fails fast if legacyKey
// does not actually open the envelope. legacyKey must be extractable.
export async function migrateLegacyEnvelope(legacyKey, kek, recordId,
  envelope, { recoveryKeks = [] } = {}) {
  validateKek(kek, "kek");
  validateRecordId(recordId);
  if (!Array.isArray(recoveryKeks)) {
    throw new Error("recoveryKeks must be an array of KEK objects.");
  }
  for (const k of recoveryKeks) validateKek(k, "recoveryKek");
  if (!envelope || typeof envelope !== "object" ||
      envelope.key_slots !== undefined) {
    throw new Error("Envelope is malformed or already has key_slots; " +
      "nothing to migrate.");
  }
  // The migrated envelope must pass this module's own validation, so
  // verify the legacy payload fields (alg, nonce, ciphertext) up front.
  validatePayloadFields(envelope);
  if (!legacyKey || typeof legacyKey !== "object" ||
      legacyKey.extractable !== true) {
    throw new Error("migrateLegacyEnvelope requires an extractable legacy " +
      "key: the key becomes the record DEK and must be exportable to wrap.");
  }
  if (legacyKey.algorithm?.name !== "AES-GCM" ||
      legacyKey.algorithm?.length !== 256) {
    throw new Error("Legacy key must be an AES-256-GCM key to become a " +
      "record DEK.");
  }
  // Fail fast if the legacy key does not actually open this envelope.
  await openRecord(legacyKey, recordId, envelope);
  const keks = [kek, ...recoveryKeks];
  assertDistinctKekIds(keks);
  const dekRaw = unb64(await exportKey(legacyKey));
  const key_slots = [];
  for (const k of keks) key_slots.push(await wrapDek(dekRaw, k, recordId));
  return { ...envelope, key_slots };
}
