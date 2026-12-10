import { WorkerEntrypoint } from "cloudflare:workers";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { activeThresholdEpoch, advanceThresholdEpoch } from "./contribution.mjs";
import { stageThresholdDelivery } from "./delivery.mjs";

// Privately bind only to the offline provisioning control plane, not the
// application writer, end-user Worker, or an Internet-accessible route.
export class ThresholdRotation extends WorkerEntrypoint {
  async stage(packet) {
    if (this.env.ENABLE_THRESHOLD_EXPERIMENT !== "1") return false;
    return stageThresholdDelivery(this.env.THRESHOLD_DB, packet, this.env.THRESHOLD_VAULT_ID);
  }
  async restore(packet) {
    const { THRESHOLD_DB: db, THRESHOLD_VAULT_ID: vault, THRESHOLD_RELAY_SHARE: share,
      THRESHOLD_RELAY_EPOCH: epoch, THRESHOLD_VAULT_PUBLIC_KEY: vaultPublic } = this.env;
    if (this.env.ENABLE_THRESHOLD_EXPERIMENT !== "1" || packet?.vaultId !== vault ||
        !Number.isSafeInteger(packet.epoch) || packet.epoch < 2 || Number(epoch) !== packet.epoch ||
        typeof share !== "string" || !/^[a-f0-9]{64}$/.test(share)) return false;
    const active = await activeThresholdEpoch(db, vault);
    if (active.epoch !== packet.epoch) return false;
    const secret = hexToBytes(share);
    try {
      const relay = p256.getPublicKey(secret, false);
      if (bytesToHex(relay) !== active.relay_public) return false;
      const device = p256.Point.fromBytes(hexToBytes(packet.newPublicShare));
      if (!device.add(p256.Point.fromBytes(relay)).equals(p256.Point.fromBytes(hexToBytes(vaultPublic)))) return false;
      return stageThresholdDelivery(db, packet, vault, { recovery: true });
    } catch { return false; }
    finally { secret.fill(0); }
  }

  async activate(change) {
    const { THRESHOLD_VAULT_ID: vault, THRESHOLD_RELAY_SHARE: share, THRESHOLD_RELAY_EPOCH: epoch,
      THRESHOLD_VAULT_PUBLIC_KEY: publicKey } = this.env;
    if (this.env.ENABLE_THRESHOLD_EXPERIMENT !== "1" || change?.vaultId !== vault ||
        !Number.isSafeInteger(change.currentEpoch) || Number(epoch) !== change.currentEpoch + 1 ||
        typeof share !== "string" || !/^[a-f0-9]{64}$/.test(share)) return false;
    const secret = hexToBytes(share);
    try {
      if (bytesToHex(p256.getPublicKey(secret, false)) !== change.relayPublic) return false;
      return advanceThresholdEpoch(this.env.THRESHOLD_DB, change, publicKey, { requireDeliveries: true });
    } finally { secret.fill(0); }
  }
}
