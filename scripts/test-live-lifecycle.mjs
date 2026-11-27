import fs from "node:fs";
import path from "node:path";
import { randomBytes, randomUUID } from "node:crypto";
import {
  Contract,
  JsonRpcProvider,
  Wallet,
  keccak256,
  toUtf8Bytes,
} from "ethers";

const RPC = "http://118.175.0.249:8545";
const CHAIN_ID = 400n;
const EXPECTED_OWNER =
  "0x7233e1D3Ed78C374E77fc9591fA74703323Db957";
const CONTRACT_ADDRESS =
  "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";

const WALLET_FILE = path.join(
  process.env.HOME,
  ".me-deployment-wallet",
  "wallet.json"
);
const DEPLOYMENT_FILE =
  "deployments/metaearth-testnet-400.json";
const ABI_FILE =
  "build/contracts/MandateRegistry.paris.abi";

const BROADCAST = process.argv.includes("--broadcast");
const CONFIRMATION = "REGISTER AND REVOKE MEZAN TEST MANDATE";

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

function readHidden(prompt) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY ||
        typeof process.stdin.setRawMode !== "function") {
      reject(new Error("Interactive terminal required."));
      return;
    }

    let value = "";
    const stdin = process.stdin;
    process.stdout.write(prompt);
    stdin.setEncoding("utf8");
    stdin.setRawMode(true);
    stdin.resume();

    function finish(error) {
      stdin.setRawMode(false);
      stdin.removeListener("data", onData);
      process.stdout.write("\n");
      if (error) reject(error);
      else resolve(value);
    }

    function onData(chunk) {
      for (const char of chunk) {
        if (char === "\u0003") {
          finish(new Error("Cancelled."));
          return;
        }
        if (char === "\r" || char === "\n") {
          finish();
          return;
        }
        if (char === "\u007f" || char === "\b") {
          value = value.slice(0, -1);
          continue;
        }
        if (char >= " " && char !== "\u007f") value += char;
      }
    }

    stdin.on("data", onData);
  });
}

function freshNonce() {
  return BigInt("0x" + randomBytes(32).toString("hex"));
}

async function main() {
  if (!fs.existsSync(WALLET_FILE)) {
    throw new Error("Encrypted deployment wallet not found.");
  }
  if (!fs.existsSync(DEPLOYMENT_FILE) ||
      !fs.existsSync(ABI_FILE)) {
    throw new Error("Deployment record or contract ABI missing.");
  }

  const deployment = JSON.parse(
    fs.readFileSync(DEPLOYMENT_FILE, "utf8")
  );
  if (
    deployment.chainId !== "400" ||
    deployment.address?.toLowerCase() !==
      CONTRACT_ADDRESS.toLowerCase()
  ) {
    throw new Error("Deployment record does not match expected testnet contract.");
  }

  const abi = JSON.parse(fs.readFileSync(ABI_FILE, "utf8"));
  const provider = new JsonRpcProvider(RPC);
  const network = await provider.getNetwork();

  if (network.chainId !== CHAIN_ID) {
    throw new Error(`Wrong network: ${network.chainId}`);
  }

  const code = await provider.getCode(CONTRACT_ADDRESS);
  if (code === "0x") throw new Error("No contract code at deployment address.");

  let password = await readHidden("Wallet password: ");
  if (!password) throw new Error("Empty password.");

  let wallet;
  try {
    wallet = await Wallet.fromEncryptedJson(
      fs.readFileSync(WALLET_FILE, "utf8"),
      password
    );
  } finally {
    password = "";
  }

  wallet = wallet.connect(provider);
  if (wallet.address.toLowerCase() !== EXPECTED_OWNER.toLowerCase()) {
    throw new Error("Wallet address does not match expected owner.");
  }

  const contract = new Contract(CONTRACT_ADDRESS, abi, wallet);

  const now = BigInt(Date.now());
  const mandateId = `mezan-test-${randomUUID()}`;
  const mandateExpiresAtMs = now + 24n * 60n * 60n * 1000n;
  const authorizationExpiresAt = now + 10n * 60n * 1000n;

  const testCommitment = {
    purpose: "MEzan testnet lifecycle verification",
    mandateId,
    owner: wallet.address.toLowerCase(),
    createdAtMs: now.toString(),
  };

  const mandateHash = keccak256(
    toUtf8Bytes(JSON.stringify(testCommitment))
  );

  let createNonce = freshNonce();
  while (await contract.usedNonces(wallet.address, createNonce)) {
    createNonce = freshNonce();
  }

  let revokeNonce = freshNonce();
  while (
    revokeNonce === createNonce ||
    await contract.usedNonces(wallet.address, revokeNonce)
  ) {
    revokeNonce = freshNonce();
  }

  const domain = {
    name: "MEzan Agent Authorization",
    version: "1",
    chainId: CHAIN_ID,
    verifyingContract: CONTRACT_ADDRESS,
  };

  const createValue = {
    operation: "CREATE",
    mandateId,
    mandateHash,
    mandateExpiresAtMs,
    expiresAt: authorizationExpiresAt,
    nonce: createNonce,
  };

  const revokeValue = {
    operation: "REVOKE",
    mandateId,
    mandateHash,
    mandateExpiresAtMs,
    expiresAt: authorizationExpiresAt,
    nonce: revokeNonce,
  };

  const createSignature = await wallet.signTypedData(
    domain, TYPES, createValue
  );
  const revokeSignature = await wallet.signTypedData(
    domain, TYPES, revokeValue
  );

  console.log("\n===== LIVE LIFECYCLE PREFLIGHT =====");
  console.log("Network chain ID:", network.chainId.toString());
  console.log("Contract:", CONTRACT_ADDRESS);
  console.log("Owner:", wallet.address);
  console.log("Test mandate ID:", mandateId);
  console.log("Mandate hash:", mandateHash);
  console.log("Create nonce unused:", true);
  console.log("Revoke nonce unused:", true);

  await contract.registerMandate.staticCall(
    mandateId,
    mandateHash,
    mandateExpiresAtMs,
    authorizationExpiresAt,
    createNonce,
    createSignature
  );

  console.log("CREATE signature and contract simulation: PASSED");

  if (!BROADCAST) {
    console.log("\nPREFLIGHT ONLY — no transaction was broadcast.");
    console.log("Review this output before authorizing the two test transactions.");
    await provider.destroy();
    return;
  }

  const confirmation = await readHidden(
    `Type exactly "${CONFIRMATION}" to broadcast: `
  );
  if (confirmation !== CONFIRMATION) {
    throw new Error("Confirmation did not match. No transaction broadcast.");
  }

  console.log("\nSubmitting CREATE transaction...");
  const createTx = await contract.registerMandate(
    mandateId,
    mandateHash,
    mandateExpiresAtMs,
    authorizationExpiresAt,
    createNonce,
    createSignature
  );
  console.log("CREATE transaction:", createTx.hash);

  const createReceipt = await createTx.wait();
  if (!createReceipt || createReceipt.status !== 1) {
    throw new Error("CREATE transaction failed.");
  }

  const created = await contract.getMandate(mandateId);
  if (
    created.owner.toLowerCase() !== wallet.address.toLowerCase() ||
    created.mandateHash !== mandateHash ||
    created.revoked !== false ||
    !(await contract.usedNonces(wallet.address, createNonce))
  ) {
    throw new Error("On-chain CREATE verification failed.");
  }

  console.log("CREATE receipt confirmed:", createReceipt.hash);
  console.log("Registered mandate verified; active:", await contract.isActive(mandateId));

  console.log("\nSubmitting REVOKE transaction...");
  const revokeTx = await contract.revokeMandate(
    mandateId,
    authorizationExpiresAt,
    revokeNonce,
    revokeSignature
  );
  console.log("REVOKE transaction:", revokeTx.hash);

  const revokeReceipt = await revokeTx.wait();
  if (!revokeReceipt || revokeReceipt.status !== 1) {
    throw new Error("REVOKE transaction failed.");
  }

  const revoked = await contract.isRevoked(mandateId);
  const active = await contract.isActive(mandateId);
  const revokeNonceUsed = await contract.usedNonces(
    wallet.address, revokeNonce
  );

  if (!revoked || active || !revokeNonceUsed) {
    throw new Error("On-chain REVOKE verification failed.");
  }

  console.log("REVOKE receipt confirmed:", revokeReceipt.hash);
  console.log("Revoked:", revoked);
  console.log("Active after revocation:", active);
  console.log("\nLIVE LIFECYCLE TEST: PASSED");
  console.log("Both test transactions were confirmed on MetaEarth testnet.");

  await provider.destroy();
}

main().catch((error) => {
  console.error("\nLIFECYCLE TEST FAILED:", error.message);
  process.exitCode = 1;
});
