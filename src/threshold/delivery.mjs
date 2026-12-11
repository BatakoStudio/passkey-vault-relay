import { p256 } from "@noble/curves/nist.js";
import { hexToBytes } from "@noble/curves/utils.js";

const id = x => typeof x === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(x);
const hex = (x, n) => typeof x === "string" && x.length === n * 2 && /^[a-f0-9]+$/.test(x);
const text = new TextEncoder();
function point(x) {
  if (!hex(x, 65) || !x.startsWith("04")) throw Error("Invalid delivery point");
  return p256.Point.fromBytes(hexToBytes(x)).toBytes(false);
}

// Only the offline provisioning service may stage a packet. The share is
// encrypted to the exact delivery key approved for this device.
export async function stageThresholdDelivery(db, packet, vaultId, { initial = false, recovery = false, sharing = false } = {}) {
  if (Number(initial) + Number(recovery) + Number(sharing) > 1) return false;
  if (!id(vaultId) || packet?.vaultId !== vaultId || !id(packet.deviceId) ||
      !Number.isSafeInteger(packet.epoch) || (initial ? packet.epoch !== 1 : packet.epoch < (sharing ? 1 : 2)) || !hex(packet.ct, 48)) return false;
  const { deviceId, recipientPublic, newPublicShare, epoch, enc, ct } = packet;
  try { point(recipientPublic); point(newPublicShare); point(enc); } catch { return false; }
  return Boolean(await db.prepare(`
    INSERT INTO threshold_delivery(vault_id,device_id,epoch,recipient_key,device_public,enc,ct)
    SELECT d.vault_id,d.device_id,?,?,?,?,? FROM threshold_device d
    WHERE d.vault_id=? AND d.device_id=? AND d.revoked_at IS NULL AND d.delivery_key=?
      AND COALESCE((SELECT epoch FROM threshold_vault_epoch WHERE vault_id=d.vault_id),1)+?=?
      AND (?=0 OR NOT EXISTS (
        SELECT 1 FROM threshold_device other WHERE other.vault_id=d.vault_id
          AND other.device_id<>d.device_id AND other.revoked_at IS NULL
      ))
    ON CONFLICT(vault_id,device_id,epoch) DO UPDATE SET enc=excluded.enc
    WHERE threshold_delivery.recipient_key=excluded.recipient_key AND threshold_delivery.device_public=excluded.device_public
      AND threshold_delivery.enc=excluded.enc AND threshold_delivery.ct=excluded.ct
    RETURNING device_id
  `).bind(epoch, recipientPublic, newPublicShare, enc, ct, vaultId, deviceId, recipientPublic, initial || recovery || sharing ? 0 : 1, epoch, recovery ? 1 : 0).first());
}

export async function getThresholdDelivery(db, request, subject, vaultId, now) {
  if (!id(vaultId) || request?.vaultId !== vaultId || !id(request.deviceId) ||
      typeof subject !== "string" || !subject || subject.length > 256 ||
      !hex(request.nonce, 32) || !hex(request.signature, 64) ||
      !Number.isSafeInteger(request.expiresAt) || request.expiresAt <= now || request.expiresAt > now + 60) return null;
  const { deviceId, nonce, expiresAt, signature } = request;
  const find = db.prepare(`
    SELECT p.*, d.proof_key FROM threshold_delivery p
    JOIN threshold_device d USING (vault_id, device_id)
    LEFT JOIN threshold_vault_epoch v ON v.vault_id=p.vault_id
    WHERE p.vault_id=? AND p.device_id=? AND d.subject=? AND d.revoked_at IS NULL AND p.recipient_key=d.delivery_key AND p.epoch=COALESCE(v.epoch,1)
  `).bind(vaultId, deviceId, subject);
  const row = await find.first();
  if (!row) return null;
  const key = await crypto.subtle.importKey("raw", point(row.proof_key),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const msg = text.encode(JSON.stringify([
    "passkey-vault/threshold-delivery-request/v1", subject, vaultId, deviceId, nonce, expiresAt,
  ]));
  if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, hexToBytes(signature), msg)) return null;
  const use = await db.prepare(`
    INSERT INTO threshold_nonce(vault_id,device_id,nonce,expires_at)
    SELECT d.vault_id,d.device_id,?,? FROM threshold_device d
    LEFT JOIN threshold_vault_epoch v ON v.vault_id=d.vault_id
    WHERE d.vault_id=? AND d.device_id=? AND d.subject=? AND d.proof_key=? AND d.revoked_at IS NULL AND COALESCE(v.epoch,1)=?
    ON CONFLICT(vault_id,device_id,nonce) DO NOTHING RETURNING nonce
  `).bind(nonce, expiresAt, vaultId, deviceId, subject, row.proof_key, row.epoch).first();
  if (!use) return null;
  return { vaultId, deviceId, epoch: row.epoch, recipientPublic: row.recipient_key,
    newPublicShare: row.device_public, enc: row.enc, ct: row.ct };
}
