import { z } from "zod";

export const GatewayRequestSchema = z.object({
  mandateId: z.string().trim().min(1).max(128),
  action: z.string().trim().min(1).max(128),
  resource: z.string().trim().min(1).max(512),
  params: z.record(z.string(), z.unknown()),
  approval: z.unknown().optional(),
}).strict();

export type GatewayRequest = z.infer<typeof GatewayRequestSchema>;
