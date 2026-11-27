# Agent request authentication

Every execution request must come through `executeSignedRequest`. The gateway
takes the caller's identity from an EIP-712 signature, never from a request
field, and checks it against the `agentAddress` the owner committed in the
mandate.

## Signed message (`AgentRequest`)

Field order is part of the signature. Tooling must use `getAgentRequestTypes()`
and `hashParams()` from the package, not its own copies.

| Field | Meaning |
| --- | --- |
| `mandateId` | the mandate being used |
| `audience` | the gateway deployment this request is for (`gatewayAudience`) |
| `agentId` | must equal the mandate's `agentId` |
| `action`, `resource` | the exact operation |
| `paramsHash` | `hashParams(params).hash` of the exact parameters |
| `issuedAt`, `expiresAt` | milliseconds; window at most 60 s, 5 s future skew allowed |
| `nonce` | uint256, unique per agent per chain (see below) |

Domain: its own name and version, the MetaEarth `chainId`, and the registry
address as `verifyingContract`. It must not reuse the owner approval or
lifecycle domain.

## Nonces

* Unique per **agent address per chain, across all mandates and requests**.
  Reusing a nonce for a different mandate is rejected as a replay.
* Agents should use a random 256-bit value for every request.
* Stored in `AgentNonceStore` (`consumed_agent_nonces`), separate from the
  owner approval/lifecycle nonce table.
* The uniqueness guarantee holds for gateways sharing one database file on
  one host. Gateways with separate nonce databases must use different
  `gatewayAudience` values.
* **A valid signature spends its nonce even if the request is later denied.**
  The nonce is consumed when the signature is verified, before policy, owner
  approval, the final status check and execution. If any of those deny, or the
  action fails, the agent must sign a new request with a new nonce. This is
  intentional and is never rolled back.

## Audience

`gatewayAudience` is required. It must be 1-128 printable ASCII characters
without spaces (`gatewayAudienceSchema`). The gateway validates its configured
value on every call and denies everything (`INVALID_GATEWAY_AUDIENCE`) if it is
invalid; the verifier validates again, and the validated value itself is what
the agent must have signed.

## Clock rollback protection

The nonce database also stores a clock high-water mark: the latest gateway time
at which a request was accepted. The nonce insert and the high-water update
happen in one SQLite transaction, and the mark moves only when a new nonce is
inserted (never for a replay). If the gateway's clock is more than
`AGENT_CLOCK_ROLLBACK_TOLERANCE_MS` (60 s) behind the mark, requests are denied
with `AGENT_CLOCK_ROLLBACK_DETECTED` and nothing is consumed.

Recovery: the denial lasts until the clock catches up. There is no reset API.
If the clock was wrongly moved far *forward* while requests were accepted, the
simplest safe recovery is a new nonce database together with a new
`gatewayAudience` (which invalidates every previously signed request).

## Pruning

`AgentNonceStore.prune(now)` removes a row only when its signature expired at
least `AGENT_NONCE_RETENTION_GRACE_MS` (5 minutes) before the earlier of `now`
and the high-water mark. Because the grace is larger than the rollback
tolerance, any time at which the gateway would still accept a request is
already past the expiry of every deleted row, so a clock rollback cannot revive
a pruned signature. A pruning clock that is wrong in either direction only
deletes less. Run it periodically only together with this high-water check.

Restoring an older copy of the nonce database undoes all of this; do not do it
without also changing `gatewayAudience`.

## Package boundary

`test/import-boundary.test.ts` is a **static source check, not a security
boundary**. It fails if repository source other than the authenticated path
references `evaluateGatewayRequest`, `executeGatewayAction` or
`verifyAndConsumeAgentRequest`. It cannot stop an external consumer from
importing any file by deep path. `src/index.ts` lists the intended public
surface (guarded by `test/public-api.test.ts`), but nothing in `package.json`
enforces it. How the package is distributed is a separate decision and this
patch does not touch `package.json`.

## Known limits

A chain read cannot be made atomic with an external API call, so revocation
between the final status check and execution remains possible. Mitigations
planned: short-lived scoped credentials, idempotent execution, receipts.
