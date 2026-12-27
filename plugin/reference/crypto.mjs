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
