import type { ApprovalDomain } from "../identity/approval.js";
import type { ApprovalNonceStore } from "../identity/nonce-store.js";

import { MandateStore } from "./mandate-store.js";
import { MandateSchema } from "./mandate-schema.js";
import {
  computeMandateHash,
  verifyAndConsumeLifecycleAuthorization,
} from "./lifecycle-authorization.js";

export type LifecycleServiceResult<T> =
  | {
      success: true;
      reason: string;
      data: T;
    }
  | {
      success: false;
      reason: string;
    };

export interface MandateLifecycleDependencies {
  mandateStore: MandateStore;
  nonceStore: ApprovalNonceStore;
  domain: ApprovalDomain;
  now: () => number;
}

export class MandateLifecycleService {
  constructor(
    private readonly dependencies: MandateLifecycleDependencies
  ) {}

  private readClock(): number | null {
    try {
      const now = this.dependencies.now();

      if (!Number.isSafeInteger(now) || now < 0) {
        return null;
      }

      return now;
    } catch {
      return null;
    }
  }

  createMandate(
    input: unknown,
    authorization: unknown
  ): LifecycleServiceResult<{
    mandateId: string;
    ownerAddress: string;
  }> {
    const parsed = MandateSchema.safeParse(input);

    if (!parsed.success || parsed.data.revoked !== false) {
      return {
        success: false,
        reason: "INVALID_MANDATE",
      };
    }

    const mandate = parsed.data;
    const nowMs = this.readClock();

    if (nowMs === null) {
      return {
        success: false,
        reason: "CLOCK_UNAVAILABLE",
      };
    }

    let mandateHash: string;

    try {
      mandateHash = computeMandateHash(mandate);
    } catch {
      return {
        success: false,
        reason: "INVALID_MANDATE",
      };
    }

    const verification = verifyAndConsumeLifecycleAuthorization({
      authorization,
      expectedOperation: "CREATE",
      expectedMandateId: mandate.id,
      expectedMandateHash: mandateHash,
      expectedMandateExpiresAtMs: mandate.expiresAt,
      expectedOwnerAddress: mandate.ownerAddress,
      domain: this.dependencies.domain,
      nowMs,
      nonceStore: this.dependencies.nonceStore,
    });

    if (!verification.valid || !verification.signer) {
      return {
        success: false,
        reason: verification.reason,
      };
    }

    // The verifier has cryptographically recovered and checked the owner.
    // Persistence happens only after successful authorization.
    try {
      const created = this.dependencies.mandateStore.create(
        mandate,
        nowMs
      );

      return {
        success: true,
        reason: "MANDATE_CREATED",
        data: {
          mandateId: created.id,
          ownerAddress: created.ownerAddress,
        },
      };
    } catch {
      // The authorization nonce remains consumed if persistence fails.
      return {
        success: false,
        reason: "MANDATE_PERSISTENCE_FAILED",
      };
    }
  }

  revokeMandate(
    mandateId: string,
    authorization: unknown
  ): LifecycleServiceResult<{
    mandateId: string;
    revocation: "REVOKED" | "ALREADY_REVOKED";
  }> {
    if (
      typeof mandateId !== "string" ||
      !mandateId.trim()
    ) {
      return {
        success: false,
        reason: "INVALID_MANDATE_ID",
      };
    }

    let storedMandate;

    try {
      storedMandate = this.dependencies.mandateStore.get(mandateId);
    } catch {
      return {
        success: false,
        reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
      };
    }

    if (!storedMandate) {
      return {
        success: false,
        reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
      };
    }

    const nowMs = this.readClock();

    if (nowMs === null) {
      return {
        success: false,
        reason: "CLOCK_UNAVAILABLE",
      };
    }

    // Revocation state is not part of the immutable mandate definition.
    const immutableDefinition = {
      ...storedMandate,
      revoked: false,
    };

    let mandateHash: string;

    try {
      mandateHash = computeMandateHash(immutableDefinition);
    } catch {
      return {
        success: false,
        reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
      };
    }

    const verification = verifyAndConsumeLifecycleAuthorization({
      authorization,
      expectedOperation: "REVOKE",
      expectedMandateId: storedMandate.id,
      expectedMandateHash: mandateHash,
      expectedMandateExpiresAtMs: storedMandate.expiresAt,
      expectedOwnerAddress: storedMandate.ownerAddress,
      domain: this.dependencies.domain,
      nowMs,
      nonceStore: this.dependencies.nonceStore,
    });

    if (!verification.valid || !verification.signer) {
      // Do not reveal whether the mandate exists to an unauthorized caller.
      return {
        success: false,
        reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
      };
    }

    // Never accept an owner address from the caller.
    // Use only the address recovered by successful signature verification.
    try {
      const result = this.dependencies.mandateStore.revoke(
        storedMandate.id,
        verification.signer,
        nowMs
      );

      if (result === "NOT_FOUND_OR_NOT_OWNER") {
        return {
          success: false,
          reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
        };
      }

      return {
        success: true,
        reason: result === "REVOKED"
          ? "MANDATE_REVOKED"
          : "MANDATE_ALREADY_REVOKED",
        data: {
          mandateId: storedMandate.id,
          revocation: result,
        },
      };
    } catch {
      return {
        success: false,
        reason: "MANDATE_REVOCATION_FAILED",
      };
    }
  }
}
