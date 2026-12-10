// Isolated experiment. A recovery credential is enrolled only by the trusted
// provisioning path. Recovering browser state must never undo a revocation.
import { generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";

const id = x => typeof x === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(x);
const hex = (x, n) => typeof x === "string" && x.length === n * 2 && /^[a-f0-9]+$/.test(x);
const token = x => typeof x === "string" && /^[a-zA-Z0-9_-]{1,1400}$/.test(x);
const nonce = () => bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
const first = (db, sql, ...args) => db.prepare(sql).bind(...args).first();

function isPoint(x) {
  if (!hex(x, 65) || !x.startsWith("04")) return false;
  try { p256.Point.fromBytes(hexToBytes(x)); return true; } catch { return false; }
}
function receiver(value) {
  if (!isPoint(value?.recipientPublic) || !hex(value.salt, 32) ||
      ![["salt", 32], ["iv", 12], ["blob", 48]].every(([field, size]) => {
        const a = value.wrapped?.[field];
        return Array.isArray(a) && a.length === size && a.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
      })) return null;
  return { recipientPublic: value.recipientPublic, salt: value.salt,
    wrapped: { salt: value.wrapped.salt, iv: value.wrapped.iv, blob: value.wrapped.blob } };
}
function relyingParty(origin) {
  const url = new URL(origin);
  if (url.origin !== origin || !(url.protocol === "https:" || url.hostname === "localhost")) {
    throw Error("Invalid restore origin");
  }
  return { expectedOrigin: url.origin, expectedRPID: url.hostname };
}
async function issue(db, kind, { vault, device, subject, snapshot, credential, next }, options, now) {
  const challengeId = nonce();
  await db.batch([
    db.prepare("DELETE FROM threshold_restore_challenge WHERE expires_at<=?").bind(now),
    db.prepare(`INSERT INTO threshold_restore_challenge
      (challenge_id, kind, vault_id, device_id, subject, previous_proof, credential_id, next_proof, challenge, expires_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)`).bind(challengeId, kind, vault, device, subject, snapshot, credential ?? null,
      next ?? null, options.challenge, now + 120),
  ]);
  return { challengeId, options };
}
async function consume(db, kind, vault, subject, challengeId, now) {
  if (!hex(challengeId, 32)) return null;
  return first(db, `DELETE FROM threshold_restore_challenge WHERE challenge_id=? AND kind=?
    AND vault_id=? AND subject=? AND expires_at>? RETURNING *`, challengeId, kind, vault, subject, now);
}

// Called only by an authorized, private setup path for a device already
// approved by an administrator. No automatic attachment of old local-only
// passkeys: their public key was never verified by the Relay.
export async function beginRestoreCredentialEnrollment(db, { origin, vault, device, subject, now, pendingProof }) {
  if (!id(vault) || !id(device) || !id(subject)) return null;
  const row = await first(db, `SELECT proof_key FROM threshold_device WHERE vault_id=?
    AND device_id=? AND subject=? AND revoked_at IS NULL AND delivery_key IS NOT NULL`, vault, device, subject);
  // Trusted first-enrollment flow may request the challenge before approval.
  // Completion still requires a non-revoked approval with this exact proof.
  const snapshot = row?.proof_key ?? pendingProof;
  if (!isPoint(snapshot) || (pendingProof !== undefined && snapshot !== pendingProof)) return null;
  const rp = relyingParty(origin);
  const options = await generateRegistrationOptions({ rpName: "Passkey Vault", rpID: rp.expectedRPID,
    userName: "vault-" + device, userID: crypto.getRandomValues(new Uint8Array(32)),
    attestationType: "none", authenticatorSelection: { residentKey: "required", userVerification: "required" },
    supportedAlgorithmIDs: [-7, -257] });
  return issue(db, "bind", { vault, device, subject, snapshot }, options, now);
}

// Verify the short-lived ceremony immediately. The trusted approval process
// can then hold this verified object privately without holding the challenge open.
export async function verifyRestoreCredentialEnrollment(db, { origin, vault, subject, now, body, expectedDevice, expectedProof }) {
  const box = receiver(body?.receiver);
  if (!box) return null;
  const state = await consume(db, "bind", vault, subject, body.challengeId, now);
  if (!state || (expectedDevice !== undefined && state.device_id !== expectedDevice) ||
      (expectedProof !== undefined && state.previous_proof !== expectedProof)) return null;
  const verified = await verifyRegistrationResponse({ response: body.registration, ...relyingParty(origin),
    expectedChallenge: state.challenge, requireUserVerification: true }).catch(() => null);
  if (!verified?.verified || !verified.registrationInfo) return null;
  const cred = verified.registrationInfo.credential;
  return { vault, subject, device: state.device_id, proof: state.previous_proof, box,
    credentialId: cred.id, credentialPublic: Array.from(cred.publicKey), counter: cred.counter };
}

export async function bindVerifiedRestoreCredential(db, verified) {
  if (!verified) return false;
  const { credentialId, credentialPublic, counter, box, vault, device, subject, proof } = verified;
  return Boolean(await first(db, `INSERT INTO threshold_restore_credential
    (vault_id, device_id, credential_id, credential_public, counter, receiver)
    SELECT vault_id,device_id,?,?,?,? FROM threshold_device
      WHERE vault_id=? AND device_id=? AND subject=? AND proof_key=? AND delivery_key=? AND revoked_at IS NULL
    ON CONFLICT DO NOTHING RETURNING device_id`,
    credentialId, JSON.stringify(credentialPublic), counter, JSON.stringify(box),
    vault, device, subject, proof, box.recipientPublic));
}

export async function finishRestoreCredentialEnrollment(db, args) {
  return bindVerifiedRestoreCredential(db, await verifyRestoreCredentialEnrollment(db, args));
}

export async function beginBrowserRestore(db, { origin, vault, subject, now, body }) {
  if (!id(vault) || !id(subject) || !token(body?.credentialId) || !isPoint(body?.nextProof)) return null;
  const row = await first(db, `SELECT d.device_id,d.proof_key,c.credential_id,c.receiver
    FROM threshold_restore_credential c JOIN threshold_device d USING(vault_id,device_id)
    WHERE c.vault_id=? AND c.credential_id=? AND d.subject=? AND d.revoked_at IS NULL`,
    vault, body.credentialId, subject);
  if (!row || row.proof_key === body.nextProof) return null;
  const options = await generateAuthenticationOptions({ rpID: relyingParty(origin).expectedRPID,
    userVerification: "required", allowCredentials: [{ id: row.credential_id }] });
  const prepared = await issue(db, "restore", { vault, device: row.device_id, subject,
    snapshot: row.proof_key, credential: row.credential_id, next: body.nextProof }, options, now);
  return { ...prepared, vaultId: vault, deviceId: row.device_id, salt: JSON.parse(row.receiver).salt };
}

export async function finishBrowserRestore(db, { origin, vault, subject, now, body }) {
  const state = await consume(db, "restore", vault, subject, body?.challengeId, now);
  if (!state || state.credential_id !== body?.assertion?.id) return null;
  const stored = await first(db, `SELECT c.* FROM threshold_restore_credential c
    JOIN threshold_device d USING(vault_id,device_id)
    WHERE d.vault_id=? AND d.device_id=? AND d.subject=? AND d.proof_key=? AND d.revoked_at IS NULL
      AND c.credential_id=?`, vault, state.device_id, subject, state.previous_proof, state.credential_id);
  if (!stored) return null;
  const checked = await verifyAuthenticationResponse({ response: body.assertion, ...relyingParty(origin),
    expectedChallenge: state.challenge, requireUserVerification: true, credential: {
      id: stored.credential_id, publicKey: Uint8Array.from(JSON.parse(stored.credential_public)), counter: stored.counter,
    } }).catch(() => null);
  if (!checked?.verified) return null;
  // Check the old proof and allowlist again when installing the new one. This
  // compare-and-swap prevents old challenges from overwriting another restore,
  // and it never clears revoked_at. Counter update is in the same D1 batch.
  const [updated] = await db.batch([
    db.prepare(`UPDATE threshold_device SET proof_key=?, browser_restore_at=?, browser_restore_id=?
      WHERE vault_id=? AND device_id=? AND subject=? AND proof_key=? AND revoked_at IS NULL
        AND EXISTS(SELECT 1 FROM threshold_restore_credential WHERE vault_id=? AND device_id=? AND credential_id=? AND counter=?)
      RETURNING device_id`).bind(state.next_proof, now, state.challenge_id, vault, state.device_id, subject, state.previous_proof,
        vault, state.device_id, stored.credential_id, stored.counter),
    db.prepare(`UPDATE threshold_restore_credential SET counter=? WHERE vault_id=? AND device_id=? AND credential_id=?
        AND EXISTS(SELECT 1 FROM threshold_device WHERE vault_id=? AND device_id=? AND proof_key=? AND browser_restore_id=? AND revoked_at IS NULL)`)
      .bind(checked.authenticationInfo.newCounter, vault, state.device_id, stored.credential_id,
        vault, state.device_id, state.next_proof, state.challenge_id),
  ]);
  if (!updated.results?.length) return null;
  return { vaultId: vault, deviceId: state.device_id, proofKey: state.next_proof, receiver: JSON.parse(stored.receiver) };
}

export async function listBrowserRestoreCredentials(db, { vault, subject }) {
  if (!id(vault) || !id(subject)) return [];
  const result = await db.prepare(`SELECT c.credential_id, d.device_id FROM threshold_restore_credential c
    JOIN threshold_device d USING(vault_id,device_id)
    WHERE c.vault_id=? AND d.subject=? AND d.revoked_at IS NULL ORDER BY d.device_id LIMIT 32`)
    .bind(vault, subject).all();
  return (result.results ?? []).map(row => ({ credentialId: row.credential_id, deviceId: row.device_id }));
}
