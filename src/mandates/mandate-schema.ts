import { getAddress } from "ethers";
import { z } from "zod";

const NonEmptyString = z.string().trim().min(1);

const EthereumAddress = z.string().refine((value) => {
  try {
    getAddress(value);
    return true;
  } catch {
    return false;
  }
}, "Invalid Ethereum address");

export const MandateSchema = z.object({
  id: NonEmptyString.max(128),
  ownerAddress: EthereumAddress,
  agentAddress: EthereumAddress,
  agentId: NonEmptyString.max(128),
  allowedActions: z.array(NonEmptyString.max(128)).max(64),
  deniedActions: z.array(NonEmptyString.max(128)).max(64),
  allowedResources: z.array(NonEmptyString.max(512)).max(64),
  requiresApprovalActions: z.array(NonEmptyString.max(128)).max(64),
  expiresAt: z.number().int().safe(),
  revoked: z.boolean(),
}).strict().refine(
  (m) => m.ownerAddress.toLowerCase() !== m.agentAddress.toLowerCase(),
  {
    message: "agentAddress must differ from ownerAddress",
    path: ["agentAddress"],
  }
);

export type ValidatedMandate = z.infer<typeof MandateSchema>;
