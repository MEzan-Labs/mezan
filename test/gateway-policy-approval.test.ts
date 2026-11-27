import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import {
  mkdtempSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { Mandate } from "../src/core/authorization.js";
import { evaluateGatewayRequest } from "../src/gateway/policy-service.js";
import { hashParams } from "../src/core/params-hash.js";
import type { GatewayRequest } from "../src/gateway/request-schema.js";
import { ApprovalNonceStore } from "../src/identity/nonce-store.js";
import type { ApprovalDomain, OwnerApproval } from "../src/identity/approval.js";

const owner = Wallet.createRandom();
const attacker = Wallet.createRandom();

const domain: ApprovalDomain = {
  name: "HARBOR Agent Authorization",
  version: "1",
  chainId: 31337,
};

const NOW = 1_800_000_000_000;

const mandate: Mandate = {
  id: "mandate-001",
  ownerAddress: owner.address,
  agentAddress: "0x0000000000000000000000000000000000000003",
  agentId: "agent-001",
  allowedActions: ["github.issue.create"],
  deniedActions: [],
  allowedResources: ["repo:owner/project"],
  requiresApprovalActions: ["github.issue.create"],
  expiresAt: NOW + 120_000,
  revoked: false,
};

const request: GatewayRequest = {
  mandateId: mandate.id,
  action: "github.issue.create",
  resource: "repo:owner/project",
  params: { title: "test issue" },
};

const paramsHash = hashParams(request.params).hash;

const approvalBase: OwnerApproval = {
  mandateId: mandate.id,
  agentId: mandate.agentId,
  action: request.action,
  resource: request.resource,
  paramsHash,
  expiresAt: NOW + 60_000,
  nonce: 1n,
  signature: "",
};

async function signApproval(
  approval: OwnerApproval,
  signer = owner,
): Promise<OwnerApproval> {
  const signature = await signer.signTypedData(
    domain,
    {
      OwnerApproval: [
        { name: "mandateId", type: "string" },
        { name: "agentId", type: "string" },
        { name: "action", type: "string" },
        { name: "resource", type: "string" },
        { name: "paramsHash", type: "bytes32" },
        { name: "expiresAt", type: "uint256" },
        { name: "nonce", type: "uint256" },
      ],
    },
    {
      mandateId: approval.mandateId,
      agentId: approval.agentId,
      action: approval.action,
      resource: approval.resource,
      paramsHash: approval.paramsHash,
      expiresAt: BigInt(approval.expiresAt),
      nonce: approval.nonce,
    },
  );

  return { ...approval, signature };
}

async function withStore(
  run: (store: ApprovalNonceStore) => Promise<void>,
): Promise<void> {
  const directory = mkdtempSync(join(tmpdir(), "harbor-gateway-"));
  const store = new ApprovalNonceStore(join(directory, "test.db"));

  try {
    await run(store);
  } finally {
    store.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

function makeDependencies(store: ApprovalNonceStore) {
  return {
    getMandate: async () => mandate,
    getMandateStatus: async () => "ACTIVE" as const,
    approvalDomain: domain,
    nonceStore: store,
    now: () => NOW,
  };
}

describe("Gateway cryptographic approval", () => {
  it("allows an action with a valid owner signature", async () => {
    await withStore(async (store) => {
      const approval = await signApproval(approvalBase);

      const result = await evaluateGatewayRequest({
        request: { ...request, approval },
        authenticatedAgent: { agentId: mandate.agentId, agentAddress: mandate.agentAddress },
        dependencies: makeDependencies(store),
      });

      expect(result).toEqual({
        status: "ALLOW",
        reason: "OWNER_APPROVAL_VERIFIED",
        mandate,
        params: hashParams(request.params).params,
      });
    });
  });

  it("rejects an approval signed by an attacker", async () => {
    await withStore(async (store) => {
      const approval = await signApproval(approvalBase, attacker);

      const result = await evaluateGatewayRequest({
        request: { ...request, approval },
        authenticatedAgent: { agentId: mandate.agentId, agentAddress: mandate.agentAddress },
        dependencies: makeDependencies(store),
      });

      expect(result).toEqual({
        status: "DENY",
        reason: "SIGNER_MISMATCH",
      });
    });
  });

  it("rejects a changed parameter hash without consuming the nonce", async () => {
    await withStore(async (store) => {
      const signedApproval = await signApproval(approvalBase);
      const alteredApproval = {
        ...signedApproval,
        paramsHash: "0x" + "22".repeat(32),
      };

      const result = await evaluateGatewayRequest({
        request: { ...request, approval: alteredApproval },
        authenticatedAgent: { agentId: mandate.agentId, agentAddress: mandate.agentAddress },
        dependencies: makeDependencies(store),
      });

      expect(result).toEqual({
        status: "DENY",
        reason: "APPROVAL_CONTEXT_MISMATCH",
      });

      expect(store.consume({
        chainId: domain.chainId,
        ownerAddress: owner.address,
        nonce: signedApproval.nonce,
        consumedAt: NOW,
      })).toBe("CONSUMED");
    });
  });

  it("rejects reuse of an already consumed approval", async () => {
    await withStore(async (store) => {
      const approval = await signApproval(approvalBase);
      const params = {
        request: { ...request, approval },
        authenticatedAgent: { agentId: mandate.agentId, agentAddress: mandate.agentAddress },
        dependencies: makeDependencies(store),
      };

      const first = await evaluateGatewayRequest(params);
      const second = await evaluateGatewayRequest(params);

      expect(first.status).toBe("ALLOW");
      expect(second).toEqual({
        status: "DENY",
        reason: "APPROVAL_ALREADY_USED",
      });
    });
  });
});
