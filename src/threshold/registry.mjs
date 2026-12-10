import { WorkerEntrypoint } from "cloudflare:workers";
import { registerThresholdRecord } from "./contribution.mjs";

// Configure this entrypoint only on the writing backend's service binding.
export class ThresholdRegistry extends WorkerEntrypoint {
  async register(request) {
    if (this.env.ENABLE_THRESHOLD_EXPERIMENT !== "1") return false;
    return registerThresholdRecord(this.env.THRESHOLD_DB, request, this.env.THRESHOLD_VAULT_ID);
  }
}
