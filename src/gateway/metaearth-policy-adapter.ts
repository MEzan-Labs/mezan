import type { Mandate } from "../core/authorization.js";
import type { ApprovalDomain } from "../identity/approval.js";
import type { ApprovalNonceStore } from "../identity/nonce-store.js";
import type { MandateStore } from "../mandates/mandate-store.js";
import type { MandateStatus } from "./mandate-status.js";
import type { PolicyDependencies } from "./policy-service.js";

export interface MetaEarthPolicyAdapterOptions {
  mandateStore: MandateStore;
  nonceStore: ApprovalNonceStore;
  approvalDomain: ApprovalDomain;
  mandateStatusReader: (
    mandate: Mandate
  ) => Promise<MandateStatus>;
  now: () => number;
}

/**
 * Production policy dependencies.
 *
 * SQLite supplies the complete mandate document.
 * MetaEarth independently verifies its on-chain commitment and status.
 *
 * There is deliberately no SQLite status fallback.
 */
export function createMetaEarthPolicyDependencies(
  options: MetaEarthPolicyAdapterOptions
): PolicyDependencies {
  return {
    getMandate: async (mandateId: string) => {
      return options.mandateStore.get(mandateId);
    },

    getMandateStatus: async (mandate: Mandate) => {
      return options.mandateStatusReader(mandate);
    },

    approvalDomain: options.approvalDomain,
    nonceStore: options.nonceStore,
    now: options.now,
  };
}
