# MEzan

An owner-signed, on-chain-anchored authorization layer for AI agents, built on
MetaEarth.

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

## Run it yourself

Requires Node.js. The install, typecheck, test and integration-check commands do not broadcast transactions. Only the owner-only live demo with `--broadcast` sends transactions.

```bash
npm install
npm run typecheck
npm test            # 363 tests across 26 files at the time of writing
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

- `src/` gateway, identity, mandates, MetaEarth adapter, server
- `contracts/` MandateRegistry
- `scripts/` live demo, integration check, contract tooling
- `test/` automated tests
- `docs/` agent request authentication, gateway server, testnet verification
