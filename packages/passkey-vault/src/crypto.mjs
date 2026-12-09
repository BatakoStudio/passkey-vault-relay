const { subtle } = globalThis.crypto;
const random = (size) => crypto.getRandomValues(new Uint8Array(size));
const utf8 = (value) => new TextEncoder().encode(value);
const pack = (value) => Array.from(new Uint8Array(value));
const unpack = (value) => new Uint8Array(value);
const rsa = { name: "RSA-OAEP", hash: "SHA-256" };

export function newRecoveryKey() { return random(32); }

export async function newVault() {
  const pair = await subtle.generateKey(
    { ...rsa, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) },
    true, ["encrypt", "decrypt"]
  );
  return {
    publicKey: pack(await subtle.exportKey("spki", pair.publicKey)),
    privateKey: pack(await subtle.exportKey("pkcs8", pair.privateKey)),
  };
}

async function protectKey(secret, salt, purpose) {
  if (secret.byteLength !== 32) throw Error("Expected a 32-byte secret");
  const material = await subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8("zatubaku-poc/v1/" + purpose) },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
}

export async function grant(privateKey, secret, purpose) {
  const salt = random(32), iv = random(12);
  const key = await protectKey(secret, salt, purpose);
  const blob = await subtle.encrypt({ name: "AES-GCM", iv }, key, unpack(privateKey));
  return { salt: pack(salt), iv: pack(iv), blob: pack(blob) };
}

export async function unlock(entry, secret, purpose) {
  const key = await protectKey(secret, unpack(entry.salt), purpose);
  return pack(await subtle.decrypt(
    { name: "AES-GCM", iv: unpack(entry.iv) }, key, unpack(entry.blob)
  ));
}

// This is the only function a writing server would need.
export async function seal(publicKey, recordId, message) {
  const recipient = await subtle.importKey("spki", unpack(publicKey), rsa, false, ["encrypt"]);
  const raw = random(32), iv = random(12);
  const sessionKey = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
  const contents = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: utf8(recordId) }, sessionKey, utf8(message)
  );
  return { iv: pack(iv), key: pack(await subtle.encrypt(rsa, recipient, raw)), contents: pack(contents) };
}

export async function read(privateKey, recordId, row) {
  const recipient = await subtle.importKey("pkcs8", unpack(privateKey), rsa, false, ["decrypt"]);
  const raw = await subtle.decrypt(rsa, recipient, unpack(row.key));
  const sessionKey = await subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
  return new TextDecoder().decode(await subtle.decrypt(
    { name: "AES-GCM", iv: unpack(row.iv), additionalData: utf8(recordId) },
    sessionKey, unpack(row.contents)
  ));
}
