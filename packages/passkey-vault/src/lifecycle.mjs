// Versioned app storage format. The app owns the atomic active-key pointer.
import { grant, newVault, read, seal, unlock } from "./crypto.mjs";

const rsa = { name: "RSA-OAEP", hash: "SHA-256" };
const bytes = (value, min, max = min) => Array.isArray(value) && value.length >= min &&
  value.length <= max && value.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
const isId = id => typeof id === "string" && id.length > 0 && id.length <= 1024;
const tuple = (...fields) => JSON.stringify(["passkey-vault", 1, ...fields]);
const keyIdOf = async publicKey => Array.from(new Uint8Array(
  await crypto.subtle.digest("SHA-256", Uint8Array.from(publicKey)),
), byte => byte.toString(16).padStart(2, "0")).join("");
const sameBytes = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);

async function validatePublic(vault) {
  if (!/^[a-f0-9]{64}$/.test(vault?.keyId ?? "") || !bytes(vault?.publicKey, 422, 550) ||
      await keyIdOf(vault.publicKey) !== vault.keyId) throw new Error("Invalid vault public key");
  const publicKey = await crypto.subtle.importKey("spki", Uint8Array.from(vault.publicKey), rsa, false, ["encrypt"]);
  if (publicKey.algorithm.modulusLength !== 3072) throw new Error("Invalid vault public key");
  return publicKey;
}

async function validatePair(vault, publicKey) {
  if (!bytes(vault?.privateKey, 1000, 2400)) throw new Error("Invalid vault private key");
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const privateKey = await crypto.subtle.importKey("pkcs8", Uint8Array.from(vault.privateKey), rsa, false, ["decrypt"]);
  const encrypted = await crypto.subtle.encrypt(rsa, publicKey, challenge);
  const result = new Uint8Array(await crypto.subtle.decrypt(rsa, privateKey, encrypted));
  if (!sameBytes(result, challenge)) throw new Error("Vault keys do not match");
}

export async function createVaultVersion() {
  const keys = await newVault();
  return { keyId: await keyIdOf(keys.publicKey), ...keys };
}

export async function prepareVaultRotation(previous) {
  await validatePublic(previous);
  return { previousKeyId: previous.keyId, next: await createVaultVersion() };
}

export async function encryptVaultRecord(vault, recordId, plaintext) {
  if (!isId(recordId) || typeof plaintext !== "string") throw new TypeError("Invalid vault record");
  await validatePublic(vault);
  return { version: 1, keyId: vault.keyId,
    sealed: await seal(vault.publicKey, tuple("record", vault.keyId, recordId), plaintext) };
}

export async function decryptVaultRecord(vault, recordId, record) {
  if (!isId(recordId) || record?.version !== 1 || record.keyId !== vault?.keyId ||
      !bytes(record.sealed?.iv, 12) || !bytes(record.sealed?.key, 384) ||
      !bytes(record.sealed?.contents, 16, Number.MAX_SAFE_INTEGER)) throw new Error("Invalid vault record or key version");
  await validatePublic(vault);
  return read(vault.privateKey, tuple("record", vault.keyId, recordId), record.sealed);
}

export async function createRecoveryBackup(vault, recoveryKey) {
  await validatePair(vault, await validatePublic(vault));
  return { version: 1, keyId: vault.keyId, publicKey: [...vault.publicKey],
    protectedKey: await grant(vault.privateKey, recoveryKey, tuple("offline-recovery", vault.keyId)) };
}

export async function restoreRecoveryBackup(backup, recoveryKey) {
  if (backup?.version !== 1 || !bytes(backup.protectedKey?.iv, 12) ||
      !bytes(backup.protectedKey?.salt, 32) || !bytes(backup.protectedKey?.blob, 1016, 2416)) {
    throw new Error("Invalid recovery backup");
  }
  const publicKey = await validatePublic(backup);
  const privateKey = await unlock(backup.protectedKey, recoveryKey, tuple("offline-recovery", backup.keyId));
  const result = { keyId: backup.keyId, publicKey: [...backup.publicKey], privateKey };
  await validatePair(result, publicKey);
  return result;
}
