import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  ContractFactory,
  HDNodeWallet,
  JsonRpcProvider,
  keccak256,
  toUtf8Bytes,
} from "ethers";

const RPC = "http://127.0.0.1:8545";
const artifact =
  "build/contracts/MandateRegistry.paris";

const abi = JSON.parse(readFileSync(`${artifact}.abi`, "utf8"));
const bytecode = `0x${readFileSync(`${artifact}.bin`, "utf8").trim()}`;

const provider = new JsonRpcProvider(RPC);

const DOMAIN_NAME = "MEzan Agent Authorization";
const DOMAIN_VERSION = "1";

const TYPES = {
  MandateLifecycleAuthorization: [
    { name: "operation", type: "string" },
    { name: "mandateId", type: "string" },
    { name: "mandateHash", type: "bytes32" },
    { name: "mandateExpiresAtMs", type: "uint256" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" },
  ],
};

let passed = 0;

function check(name, condition) {
  assert.ok(condition, name);
  passed++;
  console.log(`PASS: ${name}`);
}

async function expectCustomError(promise, contract, expectedError) {
  try {
    const result = await promise;

    if (result && typeof result.wait === "function") {
      await result.wait();
    }
  } catch (error) {
    const candidates = [];
    const seen = new Set();

    function collect(value) {
      if (typeof value === "string") {
        if (/^0x[0-9a-fA-F]{8,}$/.test(value)) {
          candidates.push(value);
        }
        return;
      }

      if (!value || typeof value !== "object" || seen.has(value)) {
        return;
      }

      seen.add(value);

      for (const item of Object.values(value)) {
        collect(item);
      }
    }

    collect(error);

    for (const data of candidates) {
      try {
        const parsed = contract.interface.parseError(data);

        if (parsed?.name) {
          assert.equal(
            parsed.name,
            expectedError,
            `Expected ${expectedError}, received ${parsed.name}`,
          );
          return;
        }
      } catch (decodeError) {
        if (decodeError.code === "ERR_ASSERTION") {
          throw decodeError;
        }
      }
    }

    console.error("No recognized custom error found.");
    console.dir(error, { depth: 8 });
    console.error("Hex candidates:", candidates);

    throw new Error(
      `Expected custom error ${expectedError}, but no matching revert data was decoded.`,
    );
  }

  assert.fail(`Expected ${expectedError}, but operation succeeded`);
}

async function signAuthorization(
  signer,
  domain,
  operation,
  mandateId,
  mandateHash,
  mandateExpiresAtMs,
  nonce,
) {
  const latestBlock = await provider.getBlock("latest");
  const baseTime = Math.max(Date.now(), latestBlock.timestamp * 1000);
  const expiresAt = BigInt(baseTime + 120_000);

  const message = {
    operation,
    mandateId,
    mandateHash,
    mandateExpiresAtMs: BigInt(mandateExpiresAtMs),
    expiresAt,
    nonce: BigInt(nonce),
  };

  const signature = await signer.signTypedData(domain, TYPES, message);

  return {
    expiresAt,
    signature,
  };
}

function makeMandateHash(description) {
  return keccak256(toUtf8Bytes(description));
}

try {
  // Public development mnemonic: local tests only.
  const mnemonic =
    "myth like bonus scare over problem client lizard pioneer submit female collect";

  const owner = HDNodeWallet.fromPhrase(
    mnemonic,
    undefined,
    "m/44'/60'/0'/0/0",
  ).connect(provider);

  const attacker = HDNodeWallet.fromPhrase(
    mnemonic,
    undefined,
    "m/44'/60'/0'/0/1",
  ).connect(provider);

  const ownerAddress = await owner.getAddress();
  const attackerAddress = await attacker.getAddress();

  const network = await provider.getNetwork();

  const factory = new ContractFactory(abi, bytecode, owner);
  const contract = await factory.deploy();

  await contract.waitForDeployment();

  const contractAddress = await contract.getAddress();

  const domain = {
    name: DOMAIN_NAME,
    version: DOMAIN_VERSION,
    chainId: Number(network.chainId),
    verifyingContract: contractAddress,
  };

  console.log("Contract deployed:", contractAddress);
  console.log("Owner:", ownerAddress);
  console.log("Attacker:", attackerAddress);
  console.log("Chain ID:", Number(network.chainId));

  // 1. Owner signs a registration.
  const mandateId = "harbor-test-mandate-001";
  const mandateHash = makeMandateHash("immutable mandate definition");
  const deploymentBlock = await provider.getBlock("latest");
  const mandateExpiry = BigInt(deploymentBlock.timestamp * 1000 + 3_600_000);

  const registration = await signAuthorization(
    owner,
    domain,
    "CREATE",
    mandateId,
    mandateHash,
    mandateExpiry,
    1,
  );

  // 2. Attacker tries to submit the owner's exact signature.
  const attackerContract = contract.connect(attacker);

  await expectCustomError(
    attackerContract.registerMandate(
      mandateId,
      mandateHash,
      mandateExpiry,
      registration.expiresAt,
      1,
      registration.signature,
    ),
    contract,
    "InvalidSignature",
  );

  check(
    "rejects attacker submitting copied owner registration signature",
    true,
  );

  // 3. The owner submits that same signature successfully.
  await (
    await contract.registerMandate(
      mandateId,
      mandateHash,
      mandateExpiry,
      registration.expiresAt,
      1,
      registration.signature,
    )
  ).wait();

  const registered = await contract.getMandate(mandateId);

  check(
    "registers mandate with correct owner and hash",
    registered.owner.toLowerCase() === ownerAddress.toLowerCase() &&
      registered.mandateHash === mandateHash,
  );

  check(
    "reports newly registered mandate as active",
    await contract.isActive(mandateId),
  );

  check(
    "reports newly registered mandate as not revoked",
    !(await contract.isRevoked(mandateId)),
  );

  // CREATE must bind the exact mandate expiry.
  const mismatchCreateId = "mismatched-create-expiry";
  const mismatchCreateHash = makeMandateHash("mismatched create expiry");
  const mismatchCreateAuth = await signAuthorization(
    owner,
    domain,
    "CREATE",
    mismatchCreateId,
    mismatchCreateHash,
    mandateExpiry + 1n,
    12,
  );

  await expectCustomError(
    contract.registerMandate(
      mismatchCreateId,
      mismatchCreateHash,
      mandateExpiry,
      mismatchCreateAuth.expiresAt,
      12,
      mismatchCreateAuth.signature,
    ),
    contract,
    "InvalidSignature",
  );
  check("rejects CREATE authorization with mismatched mandate expiry", true);

  // 4. Duplicate registration.
  const duplicate = await signAuthorization(
    owner,
    domain,
    "CREATE",
    mandateId,
    mandateHash,
    mandateExpiry,
    2,
  );

  await expectCustomError(
    contract.registerMandate(
      mandateId,
      mandateHash,
      mandateExpiry,
      duplicate.expiresAt,
      2,
      duplicate.signature,
    ),
    contract,
    "MandateAlreadyExists",
  );

  check("rejects duplicate mandate registration", true);

  // 5. Empty mandate ID.
  const emptyId = "";
  const emptyIdHash = makeMandateHash("empty id test");
  const emptyIdAuth = await signAuthorization(
    owner,
    domain,
    "CREATE",
    emptyId,
    emptyIdHash,
    mandateExpiry,
    3,
  );

  await expectCustomError(
    contract.registerMandate(
      emptyId,
      emptyIdHash,
      mandateExpiry,
      emptyIdAuth.expiresAt,
      3,
      emptyIdAuth.signature,
    ),
    contract,
    "InvalidMandateId",
  );

  check("rejects empty mandate ID", true);

  // 6. Zero mandate hash.
  const zeroHashId = "zero-hash-test";
  const zeroHash = `0x${"00".repeat(32)}`;
  const zeroHashAuth = await signAuthorization(
    owner,
    domain,
    "CREATE",
    zeroHashId,
    zeroHash,
    mandateExpiry,
    4,
  );

  await expectCustomError(
    contract.registerMandate(
      zeroHashId,
      zeroHash,
      mandateExpiry,
      zeroHashAuth.expiresAt,
      4,
      zeroHashAuth.signature,
    ),
    contract,
    "InvalidMandateHash",
  );

  check("rejects zero mandate hash", true);

  // 7. Expired mandate.
  const expiredId = "expired-mandate";
  const expiredHash = makeMandateHash("expired mandate");
  const expiredAuth = await signAuthorization(
    owner,
    domain,
    "CREATE",
    expiredId,
    expiredHash,
    1n,
    5,
  );

  await expectCustomError(
    contract.registerMandate(
      expiredId,
      expiredHash,
      1,
      expiredAuth.expiresAt,
      5,
      expiredAuth.signature,
    ),
    contract,
    "InvalidExpiry",
  );

  check("rejects already-expired mandate", true);

  // 8. Replay a nonce already used by the owner.
  const replayId = "replayed-nonce-mandate";
  const replayHash = makeMandateHash("replayed nonce");
  const replayAuth = await signAuthorization(
    owner,
    domain,
    "CREATE",
    replayId,
    replayHash,
    mandateExpiry,
    1,
  );

  await expectCustomError(
    contract.registerMandate(
      replayId,
      replayHash,
      mandateExpiry,
      replayAuth.expiresAt,
      1,
      replayAuth.signature,
    ),
    contract,
    "InvalidNonce",
  );

  check("rejects reuse of an already-consumed owner nonce", true);

  // 9. A different EIP-712 domain must not authorize registration.
  const wrongDomainId = "wrong-domain-mandate";
  const wrongDomainHash = makeMandateHash("wrong domain");
  const wrongDomain = {
    ...domain,
    chainId: domain.chainId + 1,
  };

  const wrongDomainAuth = await signAuthorization(
    owner,
    wrongDomain,
    "CREATE",
    wrongDomainId,
    wrongDomainHash,
    mandateExpiry,
    6,
  );

  await expectCustomError(
    contract.registerMandate(
      wrongDomainId,
      wrongDomainHash,
      mandateExpiry,
      wrongDomainAuth.expiresAt,
      6,
      wrongDomainAuth.signature,
    ),
    contract,
    "InvalidSignature",
  );

  check("rejects signature from a different EIP-712 chain domain", true);

  // 10. A signature for another registry must not authorize this registry.
  const secondContract = await factory.deploy();
  await secondContract.waitForDeployment();

  const wrongContractDomain = {
    ...domain,
    verifyingContract: await secondContract.getAddress(),
  };

  const wrongContractId = "wrong-contract-domain-mandate";
  const wrongContractHash = makeMandateHash("wrong contract domain");

  const wrongContractAuth = await signAuthorization(
    owner,
    wrongContractDomain,
    "CREATE",
    wrongContractId,
    wrongContractHash,
    mandateExpiry,
    10,
  );

  await expectCustomError(
    contract.registerMandate(
      wrongContractId,
      wrongContractHash,
      mandateExpiry,
      wrongContractAuth.expiresAt,
      10,
      wrongContractAuth.signature,
    ),
    contract,
    "InvalidSignature",
  );

  check("rejects signature from a different verifying contract", true);

  // 11. Expired authorization must fail even when mandate expiry is valid.
  const expiredAuthorizationId = "expired-authorization-mandate";
  const expiredAuthorizationHash = makeMandateHash("expired authorization");
  const expiryCheckBlock = await provider.getBlock("latest");
  const expiredAuthorizationTime = BigInt(
    expiryCheckBlock.timestamp * 1000 - 1_000,
  );

  const expiredAuthorizationMessage = {
    operation: "CREATE",
    mandateId: expiredAuthorizationId,
    mandateHash: expiredAuthorizationHash,
    mandateExpiresAtMs: mandateExpiry,
    expiresAt: expiredAuthorizationTime,
    nonce: 11n,
  };

  const expiredAuthorizationSignature = await owner.signTypedData(
    domain,
    TYPES,
    expiredAuthorizationMessage,
  );

  await expectCustomError(
    contract.registerMandate(
      expiredAuthorizationId,
      expiredAuthorizationHash,
      mandateExpiry,
      expiredAuthorizationTime,
      11,
      expiredAuthorizationSignature,
    ),
    contract,
    "AuthorizationExpired",
  );

  check("rejects expired lifecycle authorization", true);

  // REVOKE must bind the expiry stored on-chain.
  const mismatchRevokeAuth = await signAuthorization(
    owner,
    domain,
    "REVOKE",
    mandateId,
    mandateHash,
    mandateExpiry + 1n,
    13,
  );

  await expectCustomError(
    contract.revokeMandate(
      mandateId,
      mismatchRevokeAuth.expiresAt,
      13,
      mismatchRevokeAuth.signature,
    ),
    contract,
    "InvalidSignature",
  );
  check("rejects REVOKE authorization with mismatched mandate expiry", true);
  check(
    "mismatched REVOKE authorization does not revoke mandate",
    !(await contract.isRevoked(mandateId)),
  );

  // 10. Attacker tries to submit a copied owner revocation signature.
  const revocation = await signAuthorization(
    owner,
    domain,
    "REVOKE",
    mandateId,
    mandateHash,
    mandateExpiry,
    7,
  );

  await expectCustomError(
    attackerContract.revokeMandate(
      mandateId,
      revocation.expiresAt,
      7,
      revocation.signature,
    ),
    contract,
    "InvalidSignature",
  );

  check("rejects attacker submitting copied owner revocation signature", true);

  // 11. Owner successfully revokes.
  await (
    await contract.revokeMandate(
      mandateId,
      revocation.expiresAt,
      7,
      revocation.signature,
    )
  ).wait();

  check("allows owner to revoke mandate", await contract.isRevoked(mandateId));

  check(
    "reports revoked mandate as inactive",
    !(await contract.isActive(mandateId)),
  );

  // 12. Repeated revocation.
  const secondRevocation = await signAuthorization(
    owner,
    domain,
    "REVOKE",
    mandateId,
    mandateHash,
    mandateExpiry,
    8,
  );

  await expectCustomError(
    contract.revokeMandate(
      mandateId,
      secondRevocation.expiresAt,
      8,
      secondRevocation.signature,
    ),
    contract,
    "MandateAlreadyRevoked",
  );

  check("rejects repeated revocation", true);

  // 13. Unknown mandate.
  check(
    "reports unknown mandate as inactive",
    !(await contract.isActive("unknown-mandate")),
  );

  await expectCustomError(
    contract.isRevoked("unknown-mandate"),
    contract,
    "MandateNotFound",
  );

  check("rejects revocation lookup for unknown mandate", true);

  // 14. Expiry after registration.
  const shortId = "short-lived-mandate";
  const shortHash = makeMandateHash("short-lived");
  const shortBlock = await provider.getBlock("latest");
  const shortExpiry = BigInt(shortBlock.timestamp * 1000 + 60_000);

  const shortAuth = await signAuthorization(
    owner,
    domain,
    "CREATE",
    shortId,
    shortHash,
    shortExpiry,
    9,
  );

  await (
    await contract.registerMandate(
      shortId,
      shortHash,
      shortExpiry,
      shortAuth.expiresAt,
      9,
      shortAuth.signature,
    )
  ).wait();

  check("registers short-lived mandate", await contract.isActive(shortId));

  await provider.send("evm_increaseTime", [65]);
  await provider.send("evm_mine", []);

  check(
    "automatically marks expired mandate inactive",
    !(await contract.isActive(shortId)),
  );

  console.log(`\n${passed} contract checks passed.`);
  console.log("LOCAL CONTRACT TESTS: PASSED");
} catch (error) {
  console.error("\nLOCAL CONTRACT TESTS: FAILED");
  console.error(error);
  process.exitCode = 1;
} finally {
  await provider.destroy();
}
