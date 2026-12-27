import { test } from "node:test";
import assert from "node:assert";
import { generateUserKey, sealRecord, openRecord, generateRecipientKeys,
  exportPublicKey, wrapKeyForRecipient, unwrapKeyAsRecipient } from "./crypto.mjs";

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
