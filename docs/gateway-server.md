# Private authorization gateway (`src/server`)

Authorization only. Agents POST a signed request; the gateway answers
`AUTHORIZED`, `DENIED` (a decision) or `UNAVAILABLE` (a dependency failed; no decision). It never executes an action, signs, or sends a
transaction.

## Run

    # package.json (add yourself): "gateway": "tsx src/server/main.ts"
    MEZAN_... npm run gateway

## Endpoints

- `POST /v1/authorize` - body is the signed request (`agentAuth.nonce` as a decimal string).
- `GET /health` - liveness only. No RPC, database or mandate access.

Responses: 200 AUTHORIZED; 400 DENIED (malformed, missing auth, bad params);
403 DENIED; 503 UNAVAILABLE (chain read, clock, lookup, policy failure);
413 too large; 429 rate limited (global bucket, default 20/s burst 40);
500 opaque internal error. If UNAVAILABLE follows a verified signature (for
example the final chain read failed) that nonce is already spent: sign again.

## What AUTHORIZED means

A point-in-time decision. It reserves nothing and does not stop a later
revocation or expiry. Whoever acts on it must treat it as stale immediately.
The agent nonce is spent on every outcome after the signature verified
(including denials), so a retry needs a new signature and nonce.

## Configuration (all required unless a default is shown)

| Variable | Notes |
|---|---|
| MEZAN_GATEWAY_HOST | default 127.0.0.1; only 127.0.0.1 accepted |
| MEZAN_GATEWAY_PORT | default 8787 |
| MEZAN_GATEWAY_AUDIENCE | agents must sign exactly this |
| MEZAN_MANDATE_DB, MEZAN_APPROVAL_NONCE_DB, MEZAN_AGENT_NONCE_DB | three different paths |
| MEZAN_RPC_URL | https unless MEZAN_ALLOW_PLAINTEXT_RPC=true |
| MEZAN_ALLOW_PLAINTEXT_RPC | default off |
| MEZAN_RPC_TIMEOUT_MS | default 10000 |
| MEZAN_CHAIN_ID, MEZAN_REGISTRY_ADDRESS, MEZAN_REGISTRY_RUNTIME_HASH | required, and must equal the pinned MetaEarth 400 / MEzan registry / runtime hash from `metaearth-mandate-adapter.ts` |
| MEZAN_ALLOW_CUSTOM_DEPLOYMENT | default off; `true` allows any other chain/registry/hash |
| MEZAN_AGENT_DOMAIN_NAME / _VERSION | agent-request EIP-712 domain; chainId and verifyingContract (= registry) derived |
| MEZAN_APPROVAL_DOMAIN_NAME / _VERSION | owner-approval domain; chainId derived |
| MEZAN_APPROVAL_VERIFYING_CONTRACT | optional; set only if owner tooling signs with it |
| MEZAN_BODY_LIMIT_BYTES, MEZAN_RATE_PER_SECOND, MEZAN_RATE_BURST, MEZAN_SHUTDOWN_TIMEOUT_MS | defaults 65536, 20, 40, 10000 |

Startup does one read-only check (chain id, registry runtime-code hash) and
exits non-zero on mismatch. Every request still runs the full fail-closed
MetaEarth status check. SIGINT/SIGTERM drain in-flight requests, then close
the databases; a second signal forces exit.

## Limits

- Localhost binding is a network control, not authentication of callers.
- The import-boundary test is a static source check, not a security boundary.
- Nonce uniqueness holds only for processes sharing the same nonce database file.
