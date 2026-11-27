export type MandateStatus =
  | "ACTIVE"
  | "REVOKED"
  | "EXPIRED"
  | "NOT_FOUND"
  | "MISMATCH"
  | "UNAVAILABLE";

export function mandateStatusDenialReason(
  status: unknown,
): string | null {
  switch (status) {
    case "ACTIVE":
      return null;

    case "REVOKED":
      return "MANDATE_REVOKED";

    case "EXPIRED":
      return "MANDATE_EXPIRED";

    case "NOT_FOUND":
      return "MANDATE_NOT_FOUND";

    case "MISMATCH":
      return "MANDATE_CHAIN_MISMATCH";

    case "UNAVAILABLE":
      return "MANDATE_STATUS_UNAVAILABLE";

    default:
      return "INVALID_MANDATE_STATUS";
  }
}
