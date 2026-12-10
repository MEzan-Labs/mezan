# MEzan agent client (example)

A small client an AI agent can use to ask a MEzan gateway for an authorization decision. It reads the gateway's public discovery document, builds the signed request the gateway expects, signs it with **the agent's own key**, and sends it to `POST /v1/authorize`.

It is an example, not a library: copy and adapt it.

## What it does not do

- It never sees the owner's key. The agent signs only an `AgentRequest`.
- It creates, changes and revokes no mandates. The owner does that.
- It does not support owner approvals (the optional `approval` field) in this version.
- It does not execute any action. The gateway returns a decision only.

## Use

```ts
import { Wallet } from "ethers";
import { createAgentClient } from "./client.js";

const client = createAgentClient({
  gatewayUrl: "https://gateway.example",
  signer: agentWallet,            // the agent's own key
  agentId: "my-agent",            // must equal the agentId in the owner's mandate
  expect: {                       // what YOU expect this gateway to be
    audience: "my-gateway-audience",
    chainId: 400,
    registryAddress: "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA",
  },
});

const result = await client.request({
  mandateId: "the-mandate-id",
  action: "demo.notes.read",
  resource: "demo:customer-notes",
  params: { limit: 3 },
});

if (result.authorized) {
  // HTTP 200 and status AUTHORIZED. Nothing else counts.
}
```

`result` is `{ authorized, stage, http, status, reason, body }`. `authorized` is `true` only for HTTP 200 with status `AUTHORIZED`. Every other outcome is `false`, including a malformed reply or a network error. `stage` says where it stopped: `local`, `discovery`, `network`, `response` or `gateway`.

## Pins: why the client needs your expectations

The discovery document comes from the gateway itself and is not authenticated. If the client trusted it blindly, a hostile gateway could publish another gateway's audience and collect signatures meant for that one. So you pin the `audience`, `chainId` and `registryAddress` you expect. If the published values differ, the client refuses to sign and returns `stage: "discovery"` with a `PIN_MISMATCH_*` reason. It also refuses a document whose signed field list differs from the one it knows, or that publishes an authorize endpoint other than `/v1/authorize`.

The pins, the agent ID and the signer are copied when the client is created. Changing the options object afterwards does not change what the client signs or expects.

`gatewayUrl` must be an origin only (for example `https://gateway.example`, no path, query or credentials): the client uses the fixed paths `/.well-known/mezan` and `/v1/authorize`.

## Rules the client enforces before it signs

Nothing is signed, sent or spent if a check fails.

- `mandateId`, `action` (1-128 characters) and `resource` (1-512) must be non-empty and already trimmed. The gateway trims these before it verifies the signature, so a value with leading or trailing spaces could never verify.
- `agentId` is 1-128 characters, trimmed, and must equal the agent ID in the mandate.
- `params` must be a plain object in the canonical form below. The client uses the repository's own `hashParams`, because the gateway hashes with the same function.

### Canonical form of `params`

- Root is a plain object. Values may be `null`, booleans, strings, safe integers, arrays and plain objects.
- Numbers must be safe integers. Decimals are rejected.
- Object keys are sorted. Arrays keep their order.
- Rejected: cycles, sparse arrays, symbol keys, accessors and hidden properties, `__proto__` keys, `undefined`.
- Limits: depth 8, 256 nodes, 8192 characters and 8192 UTF-8 bytes of canonical text.
- The hash is Keccak-256 of the canonical text as UTF-8.

## Timing and nonce

- `issuedAt` is now minus 1 second and `expiresAt` is 30 seconds later. The gateway accepts at most 60 seconds, and tolerates 5 seconds of clock skew for an `issuedAt` in the future.
- The nonce is a fresh random 128-bit number per request. A nonce can be used once: sending the same signed body again is refused.
- The gateway spends the nonce once the signature verifies, so a request that is later denied cannot be retried with the same body. Send a new request.

## Responses

| What happens | `authorized` | `stage` |
|---|---|---|
| HTTP 200 and status `AUTHORIZED` | true | `gateway` |
| `DENIED` or `UNAVAILABLE` (HTTP 400, 403, 503) | false | `gateway` |
| Rate limit, payload too large, unsupported content type, server error | false | `gateway` |
| Reply is not a JSON object | false | `response` |
| Reply larger than 262,144 bytes | false | `response` (`discovery` for the discovery document) |
| Reply contradicts what was asked (different mandate, action or resource) | false | `response` |
| Connection failure or timeout | false | `network` |
| Discovery unavailable, invalid or not matching your pins | false | `discovery` |
| Input fails a local rule above | false | `local` |

`AUTHORIZED` is a point-in-time decision. It does not stop a later revocation.

## Run the local demo

```bash
npx tsx examples/agent-client/main.ts
```

It starts the real gateway on 127.0.0.1 with a throwaway owner, agent and mandate, then runs three requests: one inside the mandate, one outside it, and one after the status flips to `REVOKED`. The chain is not used: the registry check and the mandate status are injected, so this is a demonstration of the client and the gateway's decisions, not on-chain evidence. The live testnet run is recorded in [docs/testnet-verification.md](../../docs/testnet-verification.md).

## Tests

```bash
npm run typecheck
npm test
```

`test/agent-client.test.ts` uses real signatures, real stores and real HTTP against a local gateway, with injected chain status.

## Limits

- Use `https` for any gateway that is not on your own machine. The client accepts `http` so it can talk to a local gateway.
- Replies are limited to 262,144 bytes. The limit is enforced while the body is read: a larger reply is cut off and refused, and a `Content-Length` above the limit is refused without reading. This example sets no cap on the request body beyond the canonical-params limits.
- Time comes from the local clock. A large clock error makes the gateway refuse the request.
