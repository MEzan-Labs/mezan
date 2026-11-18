import type { ApprovalDomain } from "../identity/approval.js";
import type { ApprovalNonceStore } from "../identity/nonce-store.js";
import type { MandateStore } from "../mandates/mandate-store.js";
import type { PolicyDependencies } from "./policy-service.js";

export interface MandateStoreAdapterOptions {
  mandateStore: MandateStore;
  approvalDomain: ApprovalDomain;
  nonceStore: ApprovalNonceStore;
  now: () => number;
}

/**
 * Connects the persistent SQLite mandate store to the gateway policy.
 *
 * Revocation is currently authoritative within the local SQLite store.
 * This is not an on-chain MetaEarth revocation adapter.
 */
export function createMandateStorePolicyDependencies(
  options: MandateStoreAdapterOptions
): PolicyDependencies {
  return {
    getMandate: async (mandateId) => {
      return options.mandateStore.get(mandateId);
    },

    getRevocationState: async (mandateId) => {
      return options.mandateStore.getRevocationState(mandateId);
    },

    approvalDomain: options.approvalDomain,
    nonceStore: options.nonceStore,
    now: options.now,
  };
}
