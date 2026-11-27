import { FetchRequest, JsonRpcProvider, getAddress, keccak256, type Provider } from "ethers";

import type { Mandate } from "../core/authorization.js";
import type { MandateStatus } from "../gateway/mandate-status.js";
import { createMetaEarthMandateStatusReader } from "../gateway/metaearth-mandate-adapter.js";
import { createMetaEarthPolicyDependencies } from "../gateway/metaearth-policy-adapter.js";
import {
  authorizeSignedRequest,
  type SignedAuthorizationDependencies,
} from "../gateway/signed-gateway.js";
import type { AuthorizationResult } from "../gateway/execution-service.js";
import { AgentNonceStore } from "../identity/agent-nonce-store.js";
import { ApprovalNonceStore } from "../identity/nonce-store.js";
import { MandateStore } from "../mandates/mandate-store.js";
import type { GatewayConfig } from "./config.js";

export interface GatewayRuntime {
  authorize(request: unknown): Promise<AuthorizationResult>;
  /** One read-only chain check at startup. Throws a coded Error. */
  preflight(): Promise<void>;
  close(): void;
}

/**
 * Composition root: builds every dependency from explicit configuration.
 *
 * - The MetaEarth reader receives chain id, registry address and runtime-code
 *   hash from config; none of the library defaults is relied on.
 * - The provider is NOT created with a static network, so the reader's
 *   getNetwork() really asks the node for its chain id.
 * - No SQLite status fallback; no executeAction; no signer or key material.
 */
export function createGatewayRuntime(
  config: GatewayConfig,
  // Test seams. main.ts passes none of them, so production always uses the
  // real provider, the real clock and the fail-closed MetaEarth reader.
  overrides: {
    provider?: Provider;
    now?: () => number;
    mandateStatusReader?: (mandate: Mandate) => Promise<MandateStatus>;
  } = {}
): GatewayRuntime {
  let provider: Provider;

  if (overrides.provider !== undefined) {
    provider = overrides.provider;
  } else {
    const fetchRequest = new FetchRequest(config.rpcUrl);
    fetchRequest.timeout = config.rpcTimeoutMs;
    provider = new JsonRpcProvider(fetchRequest);
  }

  const now = overrides.now ?? (() => Date.now());
  const registryAddress = getAddress(config.registryAddress);

  const mandateStore = new MandateStore(config.mandateDbPath);
  const approvalNonceStore = new ApprovalNonceStore(config.approvalNonceDbPath);
  const agentNonceStore = new AgentNonceStore(config.agentNonceDbPath);

  const policy = createMetaEarthPolicyDependencies({
    mandateStore,
    nonceStore: approvalNonceStore,
    approvalDomain: {
      name: config.approvalDomain.name,
      version: config.approvalDomain.version,
      chainId: config.chainId,
      ...(config.approvalDomain.verifyingContract !== undefined
        ? { verifyingContract: config.approvalDomain.verifyingContract }
        : {}),
    },
    mandateStatusReader:
      overrides.mandateStatusReader ??
      createMetaEarthMandateStatusReader({
        provider,
        contractAddress: registryAddress,
        expectedChainId: BigInt(config.chainId),
        expectedRuntimeCodeHash: config.registryRuntimeCodeHash,
      }),
    now,
  });

  const dependencies: SignedAuthorizationDependencies = {
    ...policy,
    agentRequestDomain: {
      name: config.agentDomain.name,
      version: config.agentDomain.version,
      chainId: config.chainId,
      verifyingContract: registryAddress,
    },
    agentNonceStore,
    gatewayAudience: config.audience,
  };

  return {
    authorize: (request) => authorizeSignedRequest({ request, dependencies }),

    async preflight() {
      let network;
      let code;

      try {
        network = await provider.getNetwork();
        code = await provider.getCode(registryAddress);
      } catch {
        throw new Error("PREFLIGHT_RPC_UNREACHABLE");
      }

      if (network.chainId !== BigInt(config.chainId)) {
        throw new Error("PREFLIGHT_CHAIN_ID_MISMATCH");
      }

      if (
        !code ||
        code === "0x" ||
        keccak256(code).toLowerCase() !== config.registryRuntimeCodeHash.toLowerCase()
      ) {
        throw new Error("PREFLIGHT_REGISTRY_CODE_MISMATCH");
      }
    },

    close() {
      for (const store of [agentNonceStore, approvalNonceStore, mandateStore]) {
        const closable = store as unknown as { close?: () => void };

        try {
          closable.close?.();
        } catch {
          // Closing is best-effort during shutdown.
        }
      }

      (provider as unknown as { destroy?: () => void }).destroy?.();
    },
  };
}
