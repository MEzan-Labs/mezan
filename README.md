# MEzan

AI Agent Authorization Protocol: an owner-signed, on-chain-anchored authorization
layer for AI agents, built on MetaEarth.

An agent acts only under a **mandate** that its owner signed: which agent, which
actions, which resources, until when. The mandate's hash is registered on the
MetaEarth chain. A private gateway checks every agent request against that
mandate **and against the live chain**, and denies if anything is missing,
expired, tampered with, replayed or revoked. If the chain cannot be read, it
denies (fail closed).

Built for the Meta Earth Hackathon 2026. Track: AI & Trust Infrastructure.

## How it works

1. **Owner signs a mandate** (EIP-712). The canonical mandate hash and expiry are
   registered in the MandateRegistry contract on MetaEarth.
2. **Agent signs every request** (EIP-712): mandate, audience, action, resource,
   parameter hash, a 60-second window and a unique nonce. The agent's identity
   comes from the signature, never from a request field.
3. **Gateway decides.** It checks the signature, the mandate (exact action and
   resource match), the parameter hash, the nonce (replay), owner approval where
   the mandate requires it, and finally the registry (registered, hash and expiry
   match, not revoked).
4. **Revocation is on-chain.** After the owner revokes, the gateway denies even if
   the local database still says the mandate is active.

The gateway returns `AUTHORIZED`, `DENIED` or `UNAVAILABLE`. It **never executes an
action**, signs, or sends a transaction.

## Verified on the MetaEarth testnet

A full lifecycle ran against the deployed registry: register, `AUTHORIZED`, replay
denied (`AGENT_REQUEST_ALREADY_USED`), on-chain revoke, then a fresh signed request
denied (`MANDATE_REVOKED`) while the local record was unchanged.

- Registry: `0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA` (MetaEarth EVM testnet, chain ID 400)
- Every transaction hash, block and gas figure: [docs/testnet-verification.md](docs/testnet-verification.md)

Anyone can check those transactions without the owner's wallet. Read any receipt
from the chain:

```bash
node --input-type=module -e '
import { JsonRpcProvider } from "ethers";
const p = new JsonRpcProvider("http://118.175.0.249:8545", 400);
const r = await p.getTransactionReceipt("0x96b572f907d8d22bdd17eb79d878ea882ce3d7af5570725d0fe334656ad06108");
console.log({ status: r.status, block: r.blockNumber, gasUsed: r.gasUsed.toString() });
await p.destroy();
'
```

A second full lifecycle ran on 2026-12-09 through the protected API demo
(`scripts/live-protected-api-demo.ts --broadcast --with-revoke`, owner only, like
the demo below): CREATE `0xaab514ac7c0cdb412f60bdded478e52a36630979f66df1568edc5453cc6e23b4`
(block 5750346), AUTHORIZED, replay denied (AGENT_REQUEST_ALREADY_USED), REVOKE
`0xf487884899a7522f8904cba008ae90fe737fb45283a95b54ba347cb5fa7d0bb8` (block 5750358),
then a fresh signed request denied (MANDATE_REVOKED). The receipt example above is
from the first run (2026-11-28). Both runs are in docs/testnet-verification.md
(sections 3a and 3c).

## Run it yourself

Requires Node.js. The install, typecheck, test and integration-check commands do not broadcast transactions. Only the owner-only live demo with `--broadcast` sends transactions.

```bash
npm install
npm run typecheck
npm test            # 468 tests across 33 files at the time of writing
```

**Read-only integration check** (throwaway in-memory wallet, temporary databases,
real MetaEarth RPC). It expects the unregistered mandate to be denied, and treats
`AUTHORIZED` as a failure:

```bash
(set -a; . ./mezan-gateway.env; set +a; npx tsx scripts/test-signed-denial.ts)
```

`mezan-gateway.env` is your own file; see Configuration.

**Live demo (owner only).** `scripts/live-authorized-demo.ts` registers a real
mandate and revokes it. It needs the owner's encrypted keystore and is pinned to
the owner address, so it cannot be re-run by anyone else. It defaults to preflight
(nothing is sent), and each transaction needs a typed confirmation phrase. The
published receipts above are its output.

```bash
npm run compile:contract        # builds the registry ABI the demo reads
npx tsx scripts/live-authorized-demo.ts                       # preflight only
npx tsx scripts/live-authorized-demo.ts --broadcast           # register and authorize
npx tsx scripts/live-authorized-demo.ts --broadcast --with-revoke
```

**Run the gateway:** `npm run gateway` (binds to 127.0.0.1 only).

## Configuration

The gateway reads `MEZAN_*` environment variables. Example for the testnet:

```bash
MEZAN_GATEWAY_AUDIENCE=mezan-gateway-local
MEZAN_RPC_URL=http://118.175.0.249:8545
MEZAN_ALLOW_PLAINTEXT_RPC=true          # testnet only; see Limitations
MEZAN_CHAIN_ID=400
MEZAN_REGISTRY_ADDRESS=0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA
MEZAN_REGISTRY_RUNTIME_HASH=0xd667664305bf1cd329ed2f18b4949470554a27a4eb741e9659a087ca9a6462e0
MEZAN_AGENT_DOMAIN_NAME='MEzan Agent Request'
MEZAN_AGENT_DOMAIN_VERSION=1
MEZAN_APPROVAL_DOMAIN_NAME='MEzan Agent Authorization'
MEZAN_APPROVAL_DOMAIN_VERSION=1
MEZAN_MANDATE_DB=./data/mandates.db
MEZAN_APPROVAL_NONCE_DB=./data/approval-nonces.db
MEZAN_AGENT_NONCE_DB=./data/agent-nonces.db
```

The three database paths must differ. The full variable list, endpoints and status
codes are in [docs/gateway-server.md](docs/gateway-server.md). Startup checks the
chain ID and the registry's runtime-code hash and exits if either is wrong.

## Protected API demo

`examples/protected-api/` is a small separate app that releases mock customer notes only after the gateway's verified decision is `AUTHORIZED` for the exact action `demo.notes.read` and resource `demo:customer-notes`. It protects a fake local resource, not a real third-party API, and the gateway server itself is unchanged. Run it with `npm run demo:protected-api`. Details: [docs/protected-api-demo.md](docs/protected-api-demo.md). A live testnet run of the full lifecycle is recorded in [docs/testnet-verification.md](docs/testnet-verification.md), section 3c. The demo calls the app in-process over a local mock resource; it does not expose a public API.

## Agent client

`examples/agent-client/` is a small example client an AI agent can use to ask the
gateway for a decision. It signs each request with **the agent's own key** (it never
sees the owner's key), builds the EIP-712 `AgentRequest`, and sends it to
`POST /v1/authorize`. The caller pins the audience, chain ID and registry address it
expects; if the gateway's discovery document differs, the client refuses to sign.
`authorized` is true only for HTTP 200 with status AUTHORIZED. The client and gateway
only decide; the protected application acts, and only after AUTHORIZED.

```bash
npx tsx examples/agent-client/main.ts    # local demo, ends with DEMO PASSED
```

The local demo runs the real gateway with a throwaway owner, agent and mandate, but
the chain check is injected. It shows the client and the gateway's decisions, not
on-chain evidence. Details: examples/agent-client/README.md.

## Owner view: list authorized agents

A read-only command for an owner to see which agents hold mandates in the local
store, and what the chain says about each one right now.

```bash
(set -a; . ./mezan-gateway.env; set +a; npx tsx scripts/list-agents.ts --owner 0xYourOwnerAddress)
```

Replace `0xYourOwnerAddress` with the owner's address (a placeholder, not a real one).
Optional flags: `--db PATH`, `--limit N` (1-200) and `--json`.

It reads `MEZAN_RPC_URL` (required), `MEZAN_MANDATE_DB` (or `--db`), and optionally
`MEZAN_ALLOW_PLAINTEXT_RPC` and `MEZAN_RPC_TIMEOUT_MS`. It needs no keys, sends no
transactions and writes nothing to the mandate database (SQLite may create empty
`-wal`/`-shm` files next to it). Chain ID, registry and runtime hash are the pinned
testnet values.

- Chain status is the headline: ACTIVE, REVOKED, EXPIRED, NOT_FOUND, MISMATCH or
  UNKNOWN (chain status unavailable). A failed read is never shown as ACTIVE.
- The local record is shown separately. A disagreement is flagged, for example a
  mandate revoked locally but still active on chain.
- Scope: it lists mandates recorded in the local store for that owner. It does not
  enumerate every on-chain mandate, and SQLite may silently omit records if the
  database or its WAL file is damaged.
- The agent ID is a label the owner chose; it is not verified.
- Exit codes: 0 every lookup completed (statuses can be ACTIVE, REVOKED, EXPIRED,
  NOT_FOUND or MISMATCH), 2 usage error, 3 some row is UNKNOWN or unreadable,
  4 setup failure (configuration or database).

What was checked: against the real testnet registry, a seeded throwaway mandate
returned NOT_FOUND, and an unreachable RPC returned UNKNOWN with exit 3. ACTIVE and
REVOKED in this command are covered by automated tests with injected chain status
and have not been run through it on a live mandate; the live lifecycle above shows
the gateway reading both states from the chain.

## Security properties

- Agent identity comes from an EIP-712 signature checked against the mandate's `agentAddress`.
- Actions and resources match exactly (no wildcards). The parameter hash binds the exact parameters.
- A nonce is unique per agent per chain and is spent on any outcome after the signature verifies.
- Clock-rollback protection; a replay is denied even after pruning.
- Final status recheck against the chain immediately before answering.
- Fail closed: any dependency failure returns `UNAVAILABLE` or `DENIED`, never `AUTHORIZED`.

Details: [docs/agent-request-auth.md](docs/agent-request-auth.md).

## Limitations

- **Authorization only.** The gateway decides; it does not sit in front of a
  resource or execute anything.
- **Point in time.** `AUTHORIZED` is true at the moment of the check. A chain read
  cannot be made atomic with a later external call, so a revocation can still land
  between the check and the action.
- **Plaintext testnet RPC.** The testnet endpoint is HTTP, so chain reads are not
  protected in transit. The gateway refuses plain HTTP unless explicitly allowed.
- **Localhost binding is a network control, not caller authentication.**
- **Nonce uniqueness** holds only for processes sharing one nonce database file.
- Everything has run on a testnet with a throwaway demo agent.

## Contract tests (local)

The registry's 23 contract checks run against a throwaway local Ganache chain,
not MetaEarth. The mnemonic below is the public development phrase hardcoded in
`scripts/test-contract.mjs`; it is for local testing only.

```bash
npx ganache --wallet.mnemonic "myth like bonus scare over problem client lizard pioneer submit female collect" --port 8545 --quiet &
GANACHE_PID=$!
sleep 12
npm run test:contract
kill "$GANACHE_PID"
```

## Repository layout

- `src/` gateway, identity, mandates, MetaEarth adapter, server, owner view
- `contracts/` MandateRegistry
- `scripts/` live demos, owner view (`list-agents`), integration check, contract tooling
- `examples/` protected API demo, agent client
- `test/` automated tests
- `docs/` agent request authentication, gateway server, protected API demo, testnet verification
