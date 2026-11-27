import type { ApprovalDomain } from "../identity/approval.js";
import type { ApprovalNonceStore } from "../identity/nonce-store.js";
import type { MandateStore } from "../mandates/mandate-store.js";
import type { Mandate } from "../core/authorization.js";
import type { PolicyDependencies } from "./policy-service.js";
import type { MandateStatus } from "./mandate-status.js";

/**
 * Options for the local SQLite mandate adapter.
 */
export interface MandateStoreAdapterOptions {
  mandateStore: MandateStore;
  approvalDomain: ApprovalDomain;
  nonceStore: ApprovalNonceStore;
  now: () => number;
}

/**
 * Connects the persistent SQLite mandate store to gateway policy.
 *
 * This adapter is for local development and tests only.
 * Its mandate status is authoritative only within SQLite.
 * It does not verify MetaEarth on-chain registration or revocation.
 */
export function createMandateStorePolicyDependencies(
  options: MandateStoreAdapterOptions
): PolicyDependencies {
  return {
    getMandate: async (mandateId) => {
      return options.mandateStore.get(mandateId);
    },

    getMandateStatus: async (mandateInput: Mandate): Promise<MandateStatus> => {
      try {
        const mandate = options.mandateStore.get(mandateInput.id);

        if (mandate === null) {
          return "NOT_FOUND";
        }

        if (mandate.revoked) {
          return "REVOKED";
        }

        const now = options.now();

        if (!Number.isSafeInteger(now) || now < 0) {
          return "UNAVAILABLE";
        }

        if (now >= mandate.expiresAt) {
          return "EXPIRED";
        }

        return "ACTIVE";
      } catch {
        return "UNAVAILABLE";
      }
    },

    approvalDomain: options.approvalDomain,
    nonceStore: options.nonceStore,
    now: options.now,
  };
}
