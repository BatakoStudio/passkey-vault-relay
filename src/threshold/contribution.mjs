// Isolated prototype. Not attached to a production route.
import { isSubject } from "../access.mjs";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";

const text = new TextEncoder();
const id = v => typeof v === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(v);
const hex = (v, length) => typeof v === "string" && v.length === length * 2 && /^[0-9a-f]+$/.test(v);

function publicPoint(v) {
  if (!hex(v, 65) || !v.startsWith("04")) throw Error("Invalid P-256 point");
  return p256.Point.fromBytes(hexToBytes(v)).toBytes(false);
}

export function thresholdProofMessage(subject, request) {
  const { vaultId, deviceId, recordId, enc, epoch, nonce, expiresAt } = request;
  return text.encode(JSON.stringify([
    "passkey-vault/threshold-contribution/v2", subject, vaultId, deviceId, recordId, enc, epoch, nonce, expiresAt,
  ]));
}

function valid(request, subject, now) {
  return typeof subject === "string" && subject.length > 0 && subject.length <= 256 &&
    id(request?.vaultId) && id(request.deviceId) && id(request.recordId) &&
    hex(request.enc, 65) && hex(request.nonce, 32) && hex(request.signature, 64) &&
    Number.isSafeInteger(request.epoch) && request.epoch >= 1 &&
    Number.isSafeInteger(request.expiresAt) && request.expiresAt > now && request.expiresAt <= now + 60;
}

// The caller supplies a verified identity and a Relay-only secret resolver.
// Only explicitly registered ciphertexts can reach the partial-decryption primitive.
export async function issueThresholdContribution({ db, subject, request, resolveShare, now }) {
  if (!valid(request, subject, now)) return null;
  const { vaultId, deviceId, recordId, enc, epoch, nonce, expiresAt, signature } = request;
  const row = await db.prepare(
    "SELECT proof_key FROM threshold_device WHERE vault_id=? AND device_id=? AND subject=? AND revoked_at IS NULL",
  ).bind(vaultId, deviceId, subject).first();
  if (!row) return null;

  let pk, ephemeral;
  try {
    pk = await crypto.subtle.importKey("raw", publicPoint(row.proof_key),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    ephemeral = publicPoint(enc);
  } catch {
    return null;
  }
  if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
    pk, hexToBytes(signature), thresholdProofMessage(subject, request))) return null;

  // Recheck the device and ciphertext while reserving the nonce in one statement.
  const accepted = await db.prepare(`
    INSERT INTO threshold_nonce(vault_id, device_id, nonce, expires_at)
    SELECT d.vault_id, d.device_id, ?, ? FROM threshold_device d
    JOIN threshold_record r ON r.vault_id=d.vault_id
    WHERE d.vault_id=? AND d.device_id=? AND d.subject=? AND d.proof_key=? AND d.revoked_at IS NULL
      AND r.record_id=? AND r.enc=?
      AND COALESCE((SELECT epoch FROM threshold_vault_epoch WHERE vault_id=d.vault_id), 1)=?
    ON CONFLICT(vault_id, device_id, nonce) DO NOTHING
    RETURNING nonce
  `).bind(nonce, expiresAt, vaultId, deviceId, subject, row.proof_key, recordId, enc, epoch).first();
  if (!accepted) return null;

  const active = await activeThresholdEpoch(db, vaultId);
  if (active.epoch !== epoch) return null;
  const shareHex = await resolveShare(vaultId, epoch);
  if (!hex(shareHex, 32)) return null;
  const secret = hexToBytes(shareHex);
  try {
    if (active.relay_public && bytesToHex(p256.getPublicKey(secret, false)) !== active.relay_public) return null;
    const contribution = bytesToHex(p256.getSharedSecret(secret, ephemeral, false));
    // Do not use stale config or allow an old generation after cutover.
    // A response already authorized before the switch cannot be recalled.
    const current = await activeThresholdEpoch(db, vaultId);
    return current.epoch === epoch ? { contribution } : null;
  } finally {
    secret.fill(0);
  }
}

export async function pruneThresholdNonces(db, now) {
  await db.prepare("DELETE FROM threshold_nonce WHERE expires_at<=?").bind(now).run();
}

// These mutations are available only to an authenticated approver. Existing
// device identifiers are immutable, including after their revocation.
export async function approveThresholdDevice(db, request, vaultId) {
  if (!id(vaultId) || request?.vaultId !== vaultId || !id(request.deviceId) ||
      !isSubject(request.subject)) return false;
  const deliveryKey = request.deliveryKey ?? null;
  try {
    publicPoint(request.proofKey);
    if (deliveryKey !== null) publicPoint(deliveryKey);
  } catch { return false; }
  return Boolean(await db.prepare(`
    INSERT INTO threshold_device(vault_id,device_id,subject,proof_key,delivery_key) VALUES (?,?,?,?,?)
    ON CONFLICT DO NOTHING RETURNING device_id
  `).bind(vaultId, request.deviceId, request.subject, request.proofKey, deliveryKey).first());
}

export async function revokeThresholdDevice(db, request, vaultId, now) {
  if (!id(vaultId) || request?.vaultId !== vaultId || !id(request.deviceId)) return false;
  return Boolean(await db.prepare(`
    UPDATE threshold_device SET revoked_at=? WHERE vault_id=? AND device_id=? AND revoked_at IS NULL
    RETURNING device_id
  `).bind(now, vaultId, request.deviceId).first());
}

// Only a trusted writer binding (not a public HTTP endpoint) may register an
// encapsulation generated by the application. Accepting arbitrary user-chosen
// points would turn the Relay into an unrestricted DH oracle.
export async function registerThresholdRecord(db, request, vaultId) {
  if (!id(vaultId) || request?.vaultId !== vaultId || !id(request.recordId)) return false;
  try { publicPoint(request.enc); } catch { return false; }
  return Boolean(await db.prepare(`
    INSERT INTO threshold_record(vault_id, record_id, enc) VALUES (?,?,?)
    ON CONFLICT DO NOTHING RETURNING record_id
  `).bind(vaultId, request.recordId, request.enc).first());
}

export async function activeThresholdEpoch(db, vaultId) {
  const row = await db.prepare("SELECT epoch, relay_public FROM threshold_vault_epoch WHERE vault_id=?")
    .bind(vaultId).first();
  return row ?? { epoch: 1, relay_public: null };
}

// Offline provisioning only. A caller must stage the matching Relay secret
// and all retained devices before this irreversible compare-and-swap.
// D1 stores public metadata, not the adjustment or secret shares.
export async function advanceThresholdEpoch(db, { vaultId, currentEpoch, devicePublic, relayPublic }, expectedVaultPublicKey, { requireDeliveries = false } = {}) {
  if (!id(vaultId) || !Number.isSafeInteger(currentEpoch) || currentEpoch < 1 ||
      !Number.isSafeInteger(currentEpoch + 1)) return false;
  try {
    const next = p256.Point.fromBytes(publicPoint(devicePublic)).add(p256.Point.fromBytes(publicPoint(relayPublic)));
    if (!next.equals(p256.Point.fromBytes(publicPoint(expectedVaultPublicKey)))) return false;
  } catch { return false; }
  return Boolean(await db.prepare(`
    INSERT INTO threshold_vault_epoch(vault_id, epoch, relay_public)
    SELECT ?, ?, ? WHERE (?=1 OR EXISTS (
      SELECT 1 FROM threshold_vault_epoch WHERE vault_id=? AND epoch=?
    )) AND (?=0 OR (
      EXISTS (SELECT 1 FROM threshold_device WHERE vault_id=? AND revoked_at IS NULL)
      AND NOT EXISTS (
        SELECT 1 FROM threshold_device d WHERE d.vault_id=? AND d.revoked_at IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM threshold_delivery p WHERE p.vault_id=d.vault_id AND p.device_id=d.device_id
              AND p.epoch=? AND p.recipient_key=d.delivery_key AND p.device_public=?
          )
      )
    ))
    ON CONFLICT(vault_id) DO UPDATE SET epoch=excluded.epoch, relay_public=excluded.relay_public
    WHERE threshold_vault_epoch.epoch=? AND threshold_vault_epoch.relay_public<>excluded.relay_public
    RETURNING epoch
  `).bind(vaultId, currentEpoch + 1, relayPublic, currentEpoch, vaultId, currentEpoch,
    requireDeliveries ? 1 : 0, vaultId, vaultId, currentEpoch + 1, devicePublic, currentEpoch).first());
}
