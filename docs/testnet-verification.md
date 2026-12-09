# MEzan: MetaEarth testnet verification record

Network: MetaEarth EVM Testnet, chain ID 400
Registry: `0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA`
Registry runtime-code hash (pinned): `0xd667664305bf1cd329ed2f18b4949470554a27a4eb741e9659a087ca9a6462e0`
Owner / deployer wallet: `0x7233e1D3Ed78C374E77fc9591fA74703323Db957`

Transaction hashes and receipt details below come from deployment records, script output,
or on-chain receipts and events. No block numbers or gas figures are estimates.

## 1. Registry deployment

- Transaction: `0xb61b7c1c79ada2b5fc038c932b8736a796aeb43884508f0a468a2fbd3b01852c`
- Block: 5435786 (from `deployments/metaearth-testnet-400.json`)
- Receipt: status 1; gas used: 785052

## 2. First live lifecycle test (`scripts/test-live-lifecycle.mjs`)

Recovered afterwards from registry events and receipts (the original console log
was not kept). One mandate, same owner, both transactions with receipt status 1.

| Step | Transaction | Block | Gas used |
|---|---|---|---|
| CREATE | `0x3a797376370fbaa1ac05e7d6d1f8b548158dbc83058709f2b75aa31e3df7431d` | 5435990 | 123614 |
| REVOKE | `0x59ff81116a4dc5574974e562fad35432b14745caedde57c5e65ce0b813c9bb4d` | 5435992 | 64469 |

Note: this test registered an ad hoc commitment, not a gateway mandate, so it
proves the registry lifecycle only.

## 3. Gateway runs (`scripts/live-authorized-demo.ts`)

The gateway reads the registry, checks the pinned runtime hash, compares the
canonical mandate hash and expiry, and rechecks status immediately before it
answers. A throwaway agent key signs each request; it exists only in memory.

### 3a. Full lifecycle run (2026-11-28, `--broadcast --with-revoke`)

| Step | Result | Block | Gas used |
|---|---|---:|---:|
| Mandate ID | `mezan-demo-c75e84ef-0ca8-4344-afaf-7490a933ee8f` | — | — |
| Mandate hash | `0x2e39ff97051dfbb32049c4e14ba6920c687e96f7884300a9f70232734a23e4d8` | — | — |
| Demo agent | `0xA0AbF01d844Ea8Ea85D9720e89727B4Bc911df0d` | — | — |
| On-chain CREATE | `0x96b572f907d8d22bdd17eb79d878ea882ce3d7af5570725d0fe334656ad06108` (receipt status 1, record verified, active) | 5560199 | 123346 |
| Signed agent request | AUTHORIZED | — | — |
| Same request replayed | DENIED, `AGENT_REQUEST_ALREADY_USED` | — | — |
| On-chain REVOKE | `0xa40ac9429095a4ef1cce307f1083da37dd30480e17860c3b5d173be6a056728a` (receipt status 1, revoked true, active false) | 5560209 | 64157 |
| Fresh signed request after revoke | DENIED, `MANDATE_REVOKED` | — | — |

The local SQLite record was deliberately left unchanged, so the last result shows
the chain overriding the local database.

### 3b. Two earlier CREATE-only runs (2026-11-28)

Both ended with AUTHORIZED and a denied replay. Neither was revoked; both expired
on their own one hour after creation.

| Mandate ID | CREATE transaction | Block | Gas used |
|---|---|---:|---:|
| `mezan-demo-b66176ca-b755-4b69-8217-fa4a469980f0` | `0x718206a842a5fbedb32e689e80fb37e042ead823b25d6e7ce7fedbebf4923507` | 5559236 | 123358 |
| `mezan-demo-75148e5c-eec8-4300-8425-2debce1ec048` | `0x761acd6601186397ca605108527503f8e7f9a09e290934660bf32838875db694` | 5559831 | 123338 |

### 3c. Protected API lifecycle run (2026-12-09, `scripts/live-protected-api-demo.ts --broadcast --with-revoke`)

The mock customer-notes API (`examples/protected-api`) was driven in-process through
the real gateway runtime, in front of a fixed local mock resource. It is not a public
API. Chain state was read from the registry over RPC; the two transactions below were
sent from the owner wallet.

| Step | Result |
|---|---|
| Mandate ID | `mezan-notes-88507851-3951-4111-99fc-63e9db32df27` |
| Mandate hash | `0xdb4ac03123bfba7eb7914fd6fa67c9861b530c982b2839d5c14997167af4b569` |
| Action / resource | `demo.notes.read` / `demo:customer-notes` |
| On-chain CREATE | `0xaab514ac7c0cdb412f60bdded478e52a36630979f66df1568edc5453cc6e23b4` (receipt status 1, block 5750346, record verified, active) |
| Signed agent request | HTTP 200 AUTHORIZED, mock notes returned |
| Same request replayed | HTTP 403 DENIED, `AGENT_REQUEST_ALREADY_USED`, no notes |
| On-chain REVOKE | `0xf487884899a7522f8904cba008ae90fe737fb45283a95b54ba347cb5fa7d0bb8` (receipt status 1, block 5750358, revoked true, active false) |
| Fresh signed request after revoke | HTTP 403 DENIED, `MANDATE_REVOKED`, no notes |

The data reader was called exactly once. The local SQLite record was deliberately left
unchanged, so the last result shows the chain overriding the local database.

| Transaction | Gas estimate (before send) | Gas used | Effective price | Actual fee |
|---|---|---|---|---|
| CREATE | 123368 | 123350 | 7 wei | 863450 wei |
| REVOKE | 64213 | 64213 | 7 wei | 449491 wei |

Both transactions were EIP-1559 with a 14 wei fee cap and a gas limit of the estimate
plus 25%. Total actual fees: 1,312,941 wei. Estimates are shown for comparison only;
the gas used and fees come from the receipts.

Independent check: a separate read-only script re-read both receipts and the registry
after the run. Chain ID 400; both receipts status 1 from the owner to the registry;
calldata decodes to `registerMandate` and `revokeMandate` for the mandate ID above;
effective price within the fee cap; registry state revoked true and active false; the
recorded API outcomes match.

Before sending, the script's preflight and a local rehearsal (temporary databases,
injected ACTIVE status) passed. The rehearsal is a code check, not on-chain evidence;
the evidence is the two transactions and the registry state above.

## 4. What this does and does not show

Shown:
- A canonical, owner-signed mandate can be registered on the real registry.
- The gateway returns AUTHORIZED only for a correctly signed agent request that
  matches the mandate and the on-chain record.
- A signed request cannot be used twice.
- After on-chain revocation the gateway denies, even while SQLite still says active.

Not shown, and stated plainly:
- The gateway returns an authorization decision only. It executes no external action.
- AUTHORIZED is true at the moment of the check, not a guarantee about later.
- The testnet RPC endpoint is plaintext HTTP, so chain reads are not protected in transit.
- Everything ran on a testnet with a throwaway demo agent.

Automated tests: 363 passing across 26 files at the time of the full run.
