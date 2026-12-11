import { WorkerEntrypoint } from "cloudflare:workers";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { activeThresholdEpoch } from "./contribution.mjs";
import { stageThresholdDelivery } from "./delivery.mjs";

// Bind only to an independent sharing controller. It verifies the sender's
// authority and the recipient independently; this entry point does not
// release or create any terminal-side share or approve any device.
export class ThresholdSharing extends WorkerEntrypoint {
  async deliver(packet) {
    const { THRESHOLD_DB: db, THRESHOLD_VAULT_ID: vault, THRESHOLD_RELAY_SHARE: share,
      THRESHOLD_RELAY_EPOCH: epoch, THRESHOLD_VAULT_PUBLIC_KEY: vaultPublic } = this.env;
    if (this.env.ENABLE_THRESHOLD_EXPERIMENT !== "1" || packet?.vaultId !== vault ||
        !Number.isSafeInteger(packet.epoch) || packet.epoch < 1 || Number(epoch ?? 1) !== packet.epoch ||
        typeof share !== "string" || !/^[a-f0-9]{64}$/.test(share)) return false;
    const active = await activeThresholdEpoch(db, vault);
    if (active.epoch !== packet.epoch) return false;
    const secret = hexToBytes(share);
    try {
      const relay = p256.getPublicKey(secret, false);
      if (active.relay_public !== null && bytesToHex(relay) !== active.relay_public) return false;
      const device = p256.Point.fromBytes(hexToBytes(packet.newPublicShare));
      if (!device.add(p256.Point.fromBytes(relay)).equals(p256.Point.fromBytes(hexToBytes(vaultPublic)))) return false;
      return await stageThresholdDelivery(db, packet, vault, { sharing: true });
    } catch { return false; }
    finally { secret.fill(0); }
  }
}
