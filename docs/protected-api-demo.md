# Protected API demo

A small example application that protects **one fixed, fake resource** with a MEzan authorization decision. It shows how another application can consume the gateway's verified decision before it releases data.

This is a local demonstration. It does not call any real third-party API, holds no keys, and cannot sign or send anything. The data it returns is invented.

## What it protects

| | |
|---|---|
| Route | `POST /v1/customer-notes` (plus `GET /health`) |
| Action | `demo.notes.read` |
| Resource | `demo:customer-notes` |
| Data | three invented customer notes |

The request body is the same signed agent request the gateway takes at `/v1/authorize`.

## Order of checks

1. Global rate limit, before the body is read.
2. `authorize(body)` on the existing runtime: agent signature, mandate, nonce, policy and live on-chain mandate status.
3. The result must be `AUTHORIZED`.
4. The **verified** action and resource returned by `authorize` must be `demo.notes.read` and `demo:customer-notes`. The request body is never used for this check. An agent that holds a valid authorization for anything else gets `403 RESOURCE_NOT_PERMITTED`.
5. Only then is the data handler called.

Anything else returns no data: invalid or missing signature (400/403), replay (403), revoked mandate (403), chain status unavailable (503), unexpected error (500, no internal text), rate limit (429), oversized body (413).

## Run it

Use the same `MEZAN_*` environment as the gateway (see the README, Configuration). The demo listens on its own port, `MEZAN_PROTECTED_API_PORT` (default `8788`).

```bash
npm run demo:protected-api
```

It performs the same startup chain check as the gateway and exits if the chain id or registry code does not match.

## Tests

```bash
npm run typecheck
npm test
```

`test/protected-api.test.ts` has two groups:

- the HTTP boundary with a stubbed `authorize`;
- real EIP-712 signatures, real SQLite stores and real nonce consumption in temporary directories. Chain status (`ACTIVE`, `REVOKED`, unreadable) is injected through the runtime's test seams. These tests send no transaction and make no network call, and they do not claim an on-chain revocation. Real on-chain create and revoke evidence is in [testnet-verification.md](testnet-verification.md).

In every denial case the tests assert that the data handler was never called.

## Limits

- `AUTHORIZED` is point-in-time. Data already returned is not recalled by a later revocation.
- The gateway server itself is unchanged and stays authorization-only.
- This is application-level access control for a mock local resource, not an integration with any external production API.
