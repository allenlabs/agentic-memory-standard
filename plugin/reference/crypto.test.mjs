import { test } from "node:test";
import assert from "node:assert";
import { generateUserKey, exportKey, sealRecord, openRecord, generateRecipientKeys,
  exportPublicKey, wrapKeyForRecipient, unwrapKeyAsRecipient,
  generateKek, exportKek, importKek, sealRecordEnvelope, openRecordEnvelope,
  rotateKek, addRecoverySlot, migrateLegacyEnvelope } from "./crypto.mjs";

// White-box helper: unwrap a slot's DEK raw bytes directly via WebCrypto.
// Pins the wrap AAD format JSON.stringify(["ams:wrap", recordId, kekId]).
async function unwrapSlotRaw(kek, recordId, envelope, kekId = kek.id) {
  const slot = envelope.key_slots.find(s => s.kek_id === kekId);
  assert.ok(slot, `slot for ${kekId}`);
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv: Buffer.from(slot.nonce, "base64"),
      additionalData: new TextEncoder().encode(
        JSON.stringify(["ams:wrap", recordId, kekId])) },
    kek.key, Buffer.from(slot.wrapped_key, "base64"));
}

test("sealed roundtrip; wrong key and wrong record id fail", async () => {
  const key = await generateUserKey();
  const env = await sealRecord(key, "rec-1", { statement: "secret" });
  assert.ok(!JSON.stringify(env).includes("secret"));
  assert.deepEqual(await openRecord(key, "rec-1", env), { statement: "secret" });
  await assert.rejects(openRecord(await generateUserKey(), "rec-1", env));
  await assert.rejects(openRecord(key, "rec-2", env)); // AAD binding
});

test("share: recipient unwraps record key, provider cannot", async () => {
  const recordKey = await generateUserKey();
  const recipient = await generateRecipientKeys();
  const env = await sealRecord(recordKey, "rec-9", { statement: "for bob" });
  const wrapped = await wrapKeyForRecipient(recordKey,
    await exportPublicKey(recipient.publicKey));
  const opened = await unwrapKeyAsRecipient(recipient.privateKey, wrapped);
  assert.deepEqual(await openRecord(opened, "rec-9", env),
    { statement: "for bob" });
  const stranger = await generateRecipientKeys();
  await assert.rejects(unwrapKeyAsRecipient(stranger.privateKey, wrapped));
});

test("envelope: fresh DEK per record under one KEK; wrong KEK/record fail", async () => {
  const kek = await generateKek("master-1");
  const envA = await sealRecordEnvelope(kek, "rec-a", { statement: "alpha" });
  const envB = await sealRecordEnvelope(kek, "rec-b", { statement: "beta" });
  assert.equal(envA.alg, "A256GCM");
  assert.equal(envA.key_slots.length, 1);
  assert.equal(envA.key_slots[0].kek_id, "master-1");
  assert.ok(!JSON.stringify(envA).includes("alpha"));
  // Distinct DEKs per record (same KEK must not imply shared DEK).
  const dekA = await unwrapSlotRaw(kek, "rec-a", envA);
  const dekB = await unwrapSlotRaw(kek, "rec-b", envB);
  assert.notDeepEqual(Buffer.from(dekA), Buffer.from(dekB));
  assert.deepEqual(await openRecordEnvelope(kek, "rec-a", envA),
    { statement: "alpha" });
  assert.deepEqual(await openRecordEnvelope(kek, "rec-b", envB),
    { statement: "beta" });
  await assert.rejects(openRecordEnvelope(kek, "rec-b", envA)); // AAD binding
  await assert.rejects(openRecordEnvelope(await generateKek("stranger"),
    "rec-a", envA));
  // Same KEK id but different key material must fail.
  await assert.rejects(openRecordEnvelope(await generateKek("master-1"),
    "rec-a", envA));
});

test("envelope: recovery slot opens the same DEK when primary KEK is lost", async () => {
  const primary = await generateKek("master-1");
  const recovery = await generateKek("recovery-1");
  const env = await sealRecordEnvelope(primary, "rec-r", { statement: "rescue" },
    { recoveryKeks: [recovery] });
  assert.equal(env.key_slots.length, 2);
  // Both slots wrap the same DEK.
  const viaPrimary = await unwrapSlotRaw(primary, "rec-r", env);
  const viaRecovery = await unwrapSlotRaw(recovery, "rec-r", env);
  assert.deepEqual(Buffer.from(viaPrimary), Buffer.from(viaRecovery));
  // Primary KEK lost: recovery KEK still opens the record.
  assert.deepEqual(await openRecordEnvelope(recovery, "rec-r", env),
    { statement: "rescue" });
  await assert.rejects(sealRecordEnvelope(primary, "rec-r2", {},
    { recoveryKeks: [await generateKek("master-1")] })); // duplicate id
});

test("rotation: re-wrap only; payload ciphertext byte-identical", async () => {
  const oldKek = await generateKek("master-2024");
  const newKek = await generateKek("master-2025");
  const recovery = await generateKek("recovery-1");
  const env = await sealRecordEnvelope(oldKek, "rec-rot",
    { statement: "rotate me" }, { recoveryKeks: [recovery] });
  const snapshot = structuredClone(env);
  const rotated = await rotateKek(oldKek, newKek, "rec-rot", env);
  // Proof: payload ciphertext and nonce are untouched by rotation.
  assert.equal(rotated.nonce, env.nonce);
  assert.equal(rotated.ciphertext, env.ciphertext);
  assert.equal(rotated.key_slots.length, 2);
  // Recovery slot preserved bit-for-bit, but as a copy (no aliasing).
  const recBefore = env.key_slots.find(s => s.kek_id === "recovery-1");
  const recAfter = rotated.key_slots.find(s => s.kek_id === "recovery-1");
  assert.deepEqual(recAfter, recBefore);
  assert.notEqual(recAfter, recBefore);
  // Old KEK locked out; new KEK and recovery KEK open the same plaintext.
  await assert.rejects(openRecordEnvelope(oldKek, "rec-rot", rotated));
  assert.deepEqual(await openRecordEnvelope(newKek, "rec-rot", rotated),
    { statement: "rotate me" });
  assert.deepEqual(await openRecordEnvelope(recovery, "rec-rot", rotated),
    { statement: "rotate me" });
  // Input envelope was not mutated in any way.
  assert.deepEqual(env, snapshot);
  assert.deepEqual(await openRecordEnvelope(oldKek, "rec-rot", env),
    { statement: "rotate me" });
  // Rotating to a KEK that already has a slot is refused.
  await assert.rejects(rotateKek(newKek, recovery, "rec-rot", rotated));
  // Same-id re-key is refused (would split id-to-key bindings).
  await assert.rejects(rotateKek(newKek, await generateKek("master-2025"),
    "rec-rot", rotated), /new KEK id/);
});

test("addRecoverySlot: appends a slot without touching ciphertext", async () => {
  const kek = await generateKek("master-1");
  const env = await sealRecordEnvelope(kek, "rec-add", { statement: "x" });
  const recovery = await generateKek("recovery-2");
  const extended = await addRecoverySlot(kek, recovery, "rec-add", env);
  assert.equal(extended.ciphertext, env.ciphertext);
  assert.equal(extended.key_slots.length, 2);
  assert.deepEqual(await openRecordEnvelope(recovery, "rec-add", extended),
    { statement: "x" });
  await assert.rejects(addRecoverySlot(kek, recovery, "rec-add", extended));
  await assert.rejects(addRecoverySlot(await generateKek("noslot"), recovery,
    "rec-add", env));
});

test("migration: legacy envelope gains slots; ciphertext unchanged; both APIs open", async () => {
  const legacyKey = await generateUserKey();
  const legacy = await sealRecord(legacyKey, "rec-legacy",
    { statement: "old format" });
  const kek = await generateKek("master-1");
  const migrated = await migrateLegacyEnvelope(legacyKey, kek, "rec-legacy",
    legacy);
  assert.equal(migrated.nonce, legacy.nonce);
  assert.equal(migrated.ciphertext, legacy.ciphertext);
  // Legacy single-key API keeps working on the migrated envelope.
  assert.deepEqual(await openRecord(legacyKey, "rec-legacy", migrated),
    { statement: "old format" });
  // Envelope API opens via the KEK slot.
  assert.deepEqual(await openRecordEnvelope(kek, "rec-legacy", migrated),
    { statement: "old format" });
  // Wrong legacy key fails migration fast.
  await assert.rejects(migrateLegacyEnvelope(await generateUserKey(), kek,
    "rec-legacy", legacy));
  // Already-migrated envelopes are refused.
  await assert.rejects(migrateLegacyEnvelope(legacyKey, kek, "rec-legacy",
    migrated));
  // Rotation works after migration, still without touching ciphertext.
  const newKek = await generateKek("master-2");
  const rotated = await rotateKek(kek, newKek, "rec-legacy", migrated);
  assert.equal(rotated.ciphertext, legacy.ciphertext);
  assert.deepEqual(await openRecordEnvelope(newKek, "rec-legacy", rotated),
    { statement: "old format" });
});

test("KEK export/import roundtrip opens envelopes", async () => {
  const kek = await generateKek("master-export");
  const env = await sealRecordEnvelope(kek, "rec-k", { statement: "portable" });
  const restored = await importKek(await exportKek(kek));
  assert.equal(restored.id, "master-export");
  assert.deepEqual(await openRecordEnvelope(restored, "rec-k", env),
    { statement: "portable" });
});

test("slot copied from another record fails to unwrap", async () => {
  const kek = await generateKek("master-1");
  const envA = await sealRecordEnvelope(kek, "rec-a", { statement: "a" });
  const envB = await sealRecordEnvelope(kek, "rec-b", { statement: "b" });
  const forged = { ...envB, key_slots: [envA.key_slots[0]] };
  await assert.rejects(openRecordEnvelope(kek, "rec-b", forged));
  // Relabeling a slot to a different KEK id fails even when the attacker
  // holds the same key material under the new id (wrap AAD binds the id).
  const sameMaterial = await importKek(
    { id: "other", raw: (await exportKek(kek)).raw });
  const relabeled = { ...envB,
    key_slots: [{ ...envB.key_slots[0], kek_id: "other" }] };
  await assert.rejects(openRecordEnvelope(sameMaterial, "rec-b", relabeled));
  // Legacy-format envelopes are rejected by the envelope API.
  const legacyKey = await generateUserKey();
  const legacy = await sealRecord(legacyKey, "rec-l", { statement: "l" });
  await assert.rejects(openRecordEnvelope(kek, "rec-l", legacy),
    /not an envelope-encrypted record/);
});

test("wrap AAD is unambiguous for ids containing ':'", async () => {
  // (recordId="a:b", kekId="c") and (recordId="a", kekId="b:c") must never
  // share a wrap-AAD context; colon-free string concatenation collided here.
  const victim = await generateKek("c");
  const env = await sealRecordEnvelope(victim, "a:b", { statement: "v" });
  const attacker = await importKek(
    { id: "b:c", raw: (await exportKek(victim)).raw });
  const tampered = { ...env,
    key_slots: [{ ...env.key_slots[0], kek_id: "b:c" }] };
  await assert.rejects(openRecordEnvelope(attacker, "a", tampered));
  await assert.rejects(rotateKek(attacker, await generateKek("evil"), "a",
    tampered));
  // Colon-containing ids work legitimately when used consistently.
  const kekColon = await generateKek("b:c");
  const envColon = await sealRecordEnvelope(kekColon, "a", { statement: "ok" });
  assert.deepEqual(await openRecordEnvelope(kekColon, "a", envColon),
    { statement: "ok" });
});

test("validation: malformed envelopes and slots fail closed", async () => {
  const kek = await generateKek("master-1");
  const env = await sealRecordEnvelope(kek, "rec-v", { statement: "v" });
  const slot = env.key_slots[0];
  const cases = [
    [{ ...env, key_slots: "abc" }, /No key_slots/],
    [{ ...env, key_slots: {} }, /No key_slots/],
    [{ ...env, key_slots: [null] }, /must be an object/],
    [{ ...env, key_slots: [{ ...slot, kek_id: "" }] }, /kek_id/],
    [{ ...env, key_slots: [{ ...slot, alg: "A128GCM" }] }, /alg/],
    [{ ...env, key_slots: [{ ...slot, nonce: undefined }] }, /base64/],
    [{ ...env, key_slots: [{ ...slot, wrapped_key: "!!!" }] }, /base64/],
    [{ ...env, key_slots: [{ ...slot,
      nonce: Buffer.from("short").toString("base64") }] }, /12 bytes/],
    [{ ...env, key_slots: [slot, slot] }, /duplicate slot/],
    [{ ...env, alg: "none" }, /Unsupported envelope alg/],
    [{ ...env, nonce: undefined }, /base64/],
    [{ ...env, ciphertext: undefined }, /base64/],
    [{ ...env, ciphertext: env.ciphertext.slice(0, 4) + "!!!" +
      env.ciphertext.slice(4) }, /base64/],
    [{ ...env, nonce: Buffer.from("short").toString("base64") }, /12 bytes/],
    [{ ...env, ciphertext: Buffer.from("tiny").toString("base64") },
      /too short/],
    [null, /Envelope must be an object/],
  ];
  for (const [bad, pattern] of cases) {
    await assert.rejects(openRecordEnvelope(kek, "rec-v", bad), pattern);
    await assert.rejects(rotateKek(kek, await generateKek("m2"), "rec-v", bad),
      pattern);
  }
  // Junk injected into base64 strings is rejected (canonical encoding).
  const junked = { ...env, key_slots: [{ ...slot,
    wrapped_key: slot.wrapped_key.slice(0, 4) + "!!!" +
      slot.wrapped_key.slice(4) }] };
  await assert.rejects(openRecordEnvelope(kek, "rec-v", junked), /base64/);
  // Legacy envelopes give the format error from every entry point.
  const legacyKey = await generateUserKey();
  const legacy = await sealRecord(legacyKey, "rec-v", { statement: "v" });
  await assert.rejects(rotateKek(kek, await generateKek("m2"), "rec-v", legacy),
    /not an envelope-encrypted record/);
  await assert.rejects(addRecoverySlot(kek, await generateKek("r1"), "rec-v",
    legacy), /not an envelope-encrypted record/);
});

test("validation: KEK shape, id, and key length are enforced", async () => {
  const kek = await generateKek("master-1");
  const env = await sealRecordEnvelope(kek, "rec-k2", { statement: "k" });
  const legacyKey = await generateUserKey();
  // Raw CryptoKey or null instead of a { id, key } KEK object.
  await assert.rejects(openRecordEnvelope(legacyKey, "rec-k2", env),
    /KEK object/);
  await assert.rejects(openRecordEnvelope(null, "rec-k2", env), /KEK object/);
  await assert.rejects(openRecordEnvelope({ id: "master-1" }, "rec-k2", env),
    /KEK object/);
  await assert.rejects(generateKek(""), /non-empty string/);
  await assert.rejects(generateKek(123), /non-empty string/);
  await assert.rejects(importKek({ id: "", raw: (await exportKek(kek)).raw }),
    /non-empty string/);
  // AES-128/192 material cannot be imported as an "A256GCM" KEK.
  const raw128 = Buffer.alloc(16).toString("base64");
  await assert.rejects(importKek({ id: "weak", raw: raw128 }), /32 bytes/);
  await assert.rejects(sealRecordEnvelope(kek, "rec-k3", {},
    { recoveryKeks: null }), /array/);
});

test("migration: non-extractable or wrong-size legacy keys are refused", async () => {
  const legacyKey = await generateUserKey();
  const legacy = await sealRecord(legacyKey, "rec-ne", { statement: "n" });
  const kek = await generateKek("master-1");
  const raw = Buffer.from(await exportKey(legacyKey), "base64");
  const nonExtractable = await crypto.subtle.importKey("raw", raw, "AES-GCM",
    false, ["encrypt", "decrypt"]);
  await assert.rejects(migrateLegacyEnvelope(nonExtractable, kek, "rec-ne",
    legacy), /extractable/);
  // An envelope with a non-array key_slots property is not overwritten.
  await assert.rejects(migrateLegacyEnvelope(legacyKey, kek, "rec-ne",
    { ...legacy, key_slots: "garbage" }), /nothing to migrate/);
});

test("validation: recordId, KEK key type, and import/export hardening", async () => {
  const kek = await generateKek("master-1");
  const env = await sealRecordEnvelope(kek, "rec-h", { statement: "h" });
  // recordId must be a non-empty string at every entry point.
  await assert.rejects(openRecordEnvelope(kek, null, env), /recordId/);
  await assert.rejects(openRecordEnvelope(kek, "", env), /recordId/);
  await assert.rejects(sealRecordEnvelope(kek, 123, {}), /recordId/);
  await assert.rejects(rotateKek(kek, await generateKek("m2"), undefined, env),
    /recordId/);
  await assert.rejects(addRecoverySlot(kek, await generateKek("r1"), null,
    env), /recordId/);
  // KEK key must actually be AES-256-GCM, not just shaped like a key.
  const cbcKey = await crypto.subtle.generateKey(
    { name: "AES-CBC", length: 256 }, true, ["encrypt", "decrypt"]);
  await assert.rejects(exportKek({ id: "cbc", key: cbcKey }), /AES-256-GCM/);
  await assert.rejects(openRecordEnvelope({ id: "fake", key: { algorithm: {} } },
    "rec-h", env), /AES-256-GCM/);
  await assert.rejects(sealRecordEnvelope({ id: "cbc", key: cbcKey }, "rec-h",
    {}), /AES-256-GCM/);
  // exportKek refuses non-extractable keys with a clear error.
  const raw = Buffer.from((await exportKek(kek)).raw, "base64");
  const nonExt = await crypto.subtle.importKey("raw", raw, "AES-GCM", false,
    ["encrypt", "decrypt"]);
  await assert.rejects(exportKek({ id: "master-1", key: nonExt }),
    /extractable/);
  // importKek refuses non-canonical base64 raw material.
  const canonical = (await exportKek(kek)).raw;
  await assert.rejects(importKek({ id: "m", raw: canonical.replace(/=+$/, "") }),
    /base64/);
  await assert.rejects(importKek({ id: "m",
    raw: canonical.slice(0, 4) + "!!!" + canonical.slice(4) }), /base64/);
});

test("migration: legacy input payload fields are validated up front", async () => {
  const legacyKey = await generateUserKey();
  const legacy = await sealRecord(legacyKey, "rec-mi", { statement: "m" });
  const kek = await generateKek("master-1");
  // A legacy envelope whose alg label lies must not migrate into an
  // envelope this module itself would refuse to open.
  await assert.rejects(migrateLegacyEnvelope(legacyKey, kek, "rec-mi",
    { ...legacy, alg: "none" }), /Unsupported envelope alg/);
  await assert.rejects(migrateLegacyEnvelope(legacyKey, kek, "rec-mi",
    { ...legacy, nonce: "!!!" }), /base64/);
  await assert.rejects(migrateLegacyEnvelope(legacyKey, kek, "rec-mi",
    { ...legacy, ciphertext: undefined }), /base64/);
  // Non-AES-256 legacy keys are refused before any wrapping happens.
  const cbcKey = await crypto.subtle.generateKey(
    { name: "AES-CBC", length: 256 }, true, ["encrypt", "decrypt"]);
  await assert.rejects(migrateLegacyEnvelope(cbcKey, kek, "rec-mi", legacy),
    /AES-256-GCM/);
});
