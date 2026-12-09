import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from "@simplewebauthn/server";

const nonce = () => Array.from(crypto.getRandomValues(new Uint8Array(32)),
  n => n.toString(16).padStart(2, "0")).join("");
const now = () => Math.floor(Date.now() / 1000);
const one = (db, q, ...args) => db.prepare(q).bind(...args).first();

export const bytes = (a, min, max = min) => Array.isArray(a) && a.length >= min &&
  a.length <= max && a.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
const isToken = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

export function rpFor(url, env) {
  // TLS preview uses a configured origin; otherwise accept only loopback development.
  const origin = env.PROBE_ORIGIN ? new URL(env.PROBE_ORIGIN) : url;
  if (env.PROBE_ORIGIN ? origin.protocol !== "https:" : origin.hostname !== "localhost") {
    throw Error("Expected an explicit HTTPS origin or localhost");
  }
  return { expectedOrigin: origin.origin, expectedRPID: origin.hostname };
}

async function remember(db, purpose, handoff, options) {
  const id = nonce(), t = now();
  await db.batch([
    db.prepare("DELETE FROM passkey_challenge WHERE expires <= ?").bind(t),
    db.prepare("INSERT INTO passkey_challenge VALUES (?,?,?,?,?)").bind(id, purpose, handoff, options.challenge, t + 180)
  ]);
  return { challengeId: id, options };
}

async function take(db, purpose, handoff, id) {
  if (!isToken(id)) return null;
  return one(db, "DELETE FROM passkey_challenge WHERE id=? AND purpose=? AND handoff_id IS ? AND expires>? RETURNING challenge",
    id, purpose, handoff, now());
}

export async function makeRegistration(db, rp, invitation) {
  const options = await generateRegistrationOptions({
    rpName: "Passkey Vault Relay", rpID: rp.expectedRPID,
    userName: "relay-" + invitation.slice(0, 10),
    userDisplayName: "Passkey Vault " + invitation.slice(0, 10),
    userID: crypto.getRandomValues(new Uint8Array(32)), attestationType: "none",
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    supportedAlgorithmIDs: [-7, -257],
  });
  return remember(db, "register", invitation, options);
}

export async function checkRegistration(db, rp, invitation, value) {
  const saved = await take(db, "register", invitation, value?.challengeId);
  if (!saved || !bytes(value?.prfSalt, 32) || !bytes(value?.transitBox?.salt, 32) ||
      !bytes(value?.transitBox?.iv, 12) || !bytes(value?.transitBox?.blob, 16, 4096)) return null;
  const result = await verifyRegistrationResponse({
    response: value.registration, ...rp, expectedChallenge: saved.challenge, requireUserVerification: true
  }).catch(() => null);
  if (!result?.verified || !result.registrationInfo) return null;
  const { credential } = result.registrationInfo;
  return {
    id: credential.id, publicKey: JSON.stringify(Array.from(credential.publicKey)), counter: credential.counter,
    salt: JSON.stringify(value.prfSalt),
    transit: JSON.stringify({ salt: value.transitBox.salt, iv: value.transitBox.iv, blob: value.transitBox.blob }),
  };
}

export async function makeRead(db, rp, subject = null) {
  const options = await generateAuthenticationOptions({
    rpID: rp.expectedRPID, userVerification: "required"
  });
  return remember(db, "read", subject, options);
}

export async function readAfterAuthentication(db, rp, value, subject = null) {
  const saved = await take(db, "read", subject, value?.challengeId);
  const id = value?.assertion?.id;
  if (!saved || typeof id !== "string" || !/^[A-Za-z0-9_-]{1,1400}$/.test(id)) return null;
  const row = await one(db, "SELECT s.*, h.record FROM server_key s JOIN handoff h ON h.id=s.handoff_id WHERE s.credential_id=? AND h.state='received' AND h.revoked_at IS NULL AND s.approved_box IS NOT NULL AND h.recipient_subject IS ?", id, subject);
  if (!row) return null;
  const checked = await verifyAuthenticationResponse({
    response: value.assertion, ...rp, expectedChallenge: saved.challenge, requireUserVerification: true,
    credential: { id, publicKey: new Uint8Array(JSON.parse(row.credential_public_key)), counter: row.counter },
  }).catch(() => null);
  if (!checked?.verified) return null;
  const updated = await one(db, "UPDATE server_key SET counter=? WHERE credential_id=? AND counter=? AND EXISTS(SELECT 1 FROM handoff h WHERE h.id=server_key.handoff_id AND h.revoked_at IS NULL AND h.state='received') RETURNING handoff_id",
    checked.authenticationInfo.newCounter, id, row.counter);
  if (!updated) return null;
  const record = row.record ? JSON.parse(row.record) : null;
  return {
    id: row.handoff_id, salt: JSON.parse(row.prf_salt), transitBox: JSON.parse(row.transit_box),
    approval: JSON.parse(row.approved_box), record: record ? { iv: record.iv, key: record.key, contents: record.contents } : null
  };
}
