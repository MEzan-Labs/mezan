import fs from "node:fs";
import path from "node:path";
import {
  ContractFactory,
  JsonRpcProvider,
  Wallet,
  formatEther,
  keccak256,
} from "ethers";

const RPC = "http://118.175.0.249:8545";
const EXPECTED_CHAIN_ID = 400n;
const EXPECTED_DEPLOYER =
  "0x7233e1D3Ed78C374E77fc9591fA74703323Db957";

const WALLET_FILE =
  path.join(process.env.HOME, ".me-deployment-wallet", "wallet.json");

const ARTIFACT_BASE = "build/contracts/MandateRegistry.paris";
const BROADCAST = process.argv.includes("--broadcast");

function readTerminal(prompt, hidden = false) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
      reject(new Error("Interactive TTY required. Refusing to continue."));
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
          finish(new Error("Cancelled by user."));
          return;
        }

        if (char === "\r" || char === "\n") {
          finish();
          return;
        }

        if (char === "\u007f" || char === "\b") {
          value = value.slice(0, -1);
          if (!hidden) process.stdout.write("\b \b");
          continue;
        }

        if (char >= " " && char !== "\u007f") {
          value += char;
          if (!hidden) process.stdout.write(char);
        }
      }
    }

    stdin.on("data", onData);
  });
}

async function main() {
  if (!fs.existsSync(WALLET_FILE)) {
    throw new Error("Encrypted deployment wallet file not found.");
  }

  const walletJson = fs.readFileSync(WALLET_FILE, "utf8");
  let password = await readTerminal("Wallet password: ", true);

  if (!password) throw new Error("Empty password. Aborting.");

  let wallet;
  try {
    wallet = await Wallet.fromEncryptedJson(walletJson, password);
  } finally {
    // Best-effort reference cleanup; JavaScript cannot guarantee memory wiping.
    password = "";
  }

  const provider = new JsonRpcProvider(RPC);
  wallet = wallet.connect(provider);

  const network = await provider.getNetwork();
  if (network.chainId !== EXPECTED_CHAIN_ID) {
    throw new Error(
      `Wrong chain ID: ${network.chainId}. Expected ${EXPECTED_CHAIN_ID}.`
    );
  }

  if (wallet.address.toLowerCase() !== EXPECTED_DEPLOYER.toLowerCase()) {
    throw new Error("Decrypted wallet address does not match expected deployer.");
  }

  const abiPath = `${ARTIFACT_BASE}.abi`;
  const binPath = `${ARTIFACT_BASE}.bin`;

  if (!fs.existsSync(abiPath) || !fs.existsSync(binPath)) {
    throw new Error("Paris contract artifacts missing. Run npm run compile:contract.");
  }

  const abi = JSON.parse(fs.readFileSync(abiPath, "utf8"));
  const bytecodeHex = fs.readFileSync(binPath, "utf8").trim();

  if (!/^[0-9a-fA-F]+$/.test(bytecodeHex) || bytecodeHex.length % 2 !== 0) {
    throw new Error("Invalid contract bytecode artifact.");
  }

  const bytecode = `0x${bytecodeHex}`;
  const factory = new ContractFactory(abi, bytecode, wallet);
  const deployment = await factory.getDeployTransaction();

  const balance = await provider.getBalance(wallet.address);
  const block = await provider.getBlockNumber();
  const feeData = await provider.getFeeData();

  const gasEstimate = await provider.estimateGas({
    from: wallet.address,
    data: deployment.data,
  });

  const gasLimit = (gasEstimate * 120n + 99n) / 100n;

  let feePerGas;
  let feeOverrides;

  if (feeData.gasPrice !== null) {
    feePerGas = feeData.gasPrice;
    feeOverrides = { gasPrice: feeData.gasPrice };
  } else if (
    feeData.maxFeePerGas !== null &&
    feeData.maxPriorityFeePerGas !== null
  ) {
    feePerGas = feeData.maxFeePerGas;
    feeOverrides = {
      maxFeePerGas: feeData.maxFeePerGas,
      maxPriorityFeePerGas: feeData.maxPriorityFeePerGas,
    };
  } else {
    throw new Error("RPC did not provide complete usable fee data.");
  }

  console.log("\n===== MEZAN DEPLOYMENT REVIEW =====");
  console.log("Mode:", BROADCAST ? "BROADCAST ENABLED" : "READ-ONLY PREFLIGHT");
  console.log("Chain ID:", network.chainId.toString());
  console.log("Latest block:", block);
  console.log("Deployer:", wallet.address);
  console.log("Balance:", formatEther(balance), "MEC");
  console.log("Contract: MEzan Mandate Registry");
  console.log("Constructor arguments: none");
  console.log("Bytecode size:", bytecodeHex.length / 2, "bytes");
  console.log("Bytecode hash:", keccak256(bytecode));
  console.log("Estimated gas:", gasEstimate.toString());
  console.log("Gas limit with 20% buffer:", gasLimit.toString());

  if (feeData.gasPrice !== null) {
    console.log("Gas price:", feeData.gasPrice.toString(), "wei");
  } else {
    console.log("Max fee per gas:", feeData.maxFeePerGas.toString(), "wei");
    console.log(
      "Max priority fee per gas:",
      feeData.maxPriorityFeePerGas.toString(),
      "wei"
    );
  }

  const maximumCost = gasLimit * feePerGas;
  console.log("Buffered maximum cost:", formatEther(maximumCost), "MEC");

  if (balance < maximumCost) {
    throw new Error("Insufficient balance for buffered deployment estimate.");
  }

  const outputDir = "deployments";
  const outputFile = path.join(outputDir, "metaearth-testnet-400.json");
  const pendingFile = path.join(outputDir, "metaearth-testnet-400.pending.json");

  if (BROADCAST && fs.existsSync(outputFile)) {
    throw new Error(`Deployment record already exists: ${outputFile}`);
  }

  if (BROADCAST && fs.existsSync(pendingFile)) {
    throw new Error(`Pending deployment marker exists: ${pendingFile}. Inspect the previous attempt before retrying.`);
  }

  if (!BROADCAST) {
    console.log("\nPREFLIGHT PASSED. No transaction was signed or broadcast.");
    console.log("To request deployment, a separate explicit approval is required.");
    return;
  }

  console.log("\nWARNING: This will broadcast a deployment transaction.");
  const confirmation = await readTerminal(
    'Type "DEPLOY MEZAN TO META EARTH TESTNET" to authorize: '
  );

  if (confirmation !== "DEPLOY MEZAN TO META EARTH TESTNET") {
    throw new Error("Confirmation did not match. No transaction sent.");
  }

  // Refresh all deployment estimates after explicit confirmation.
  const freshNetwork = await provider.getNetwork();
  if (freshNetwork.chainId !== EXPECTED_CHAIN_ID) {
    throw new Error("Network changed before submission. Aborting.");
  }

  const freshBlock = await provider.getBlockNumber();
  const freshBalance = await provider.getBalance(wallet.address);
  const freshFeeData = await provider.getFeeData();

  const freshGasEstimate = await provider.estimateGas({
    from: wallet.address,
    data: deployment.data,
  });

  const freshGasLimit = (freshGasEstimate * 120n + 99n) / 100n;

  let freshFeePerGas;
  let freshFeeOverrides;

  if (freshFeeData.gasPrice !== null) {
    freshFeePerGas = freshFeeData.gasPrice;
    freshFeeOverrides = { gasPrice: freshFeeData.gasPrice };
  } else if (
    freshFeeData.maxFeePerGas !== null &&
    freshFeeData.maxPriorityFeePerGas !== null
  ) {
    freshFeePerGas = freshFeeData.maxFeePerGas;
    freshFeeOverrides = {
      maxFeePerGas: freshFeeData.maxFeePerGas,
      maxPriorityFeePerGas: freshFeeData.maxPriorityFeePerGas,
    };
  } else {
    throw new Error("Fresh RPC fee data is incomplete. Aborting.");
  }

  const freshMaximumCost = freshGasLimit * freshFeePerGas;

  console.log("\n===== FINAL PRE-SUBMISSION CHECK =====");
  console.log("Latest block:", freshBlock);
  console.log("Fresh estimated gas:", freshGasEstimate.toString());
  console.log("Fresh gas limit:", freshGasLimit.toString());
  console.log("Fresh maximum cost:", formatEther(freshMaximumCost), "MEC");
  console.log("Current balance:", formatEther(freshBalance), "MEC");

  if (freshBalance < freshMaximumCost) {
    throw new Error("Insufficient balance at final pre-submission check.");
  }

  const deploymentNonce = await provider.getTransactionCount(
    wallet.address,
    "pending"
  );

  const overrides = {
    nonce: deploymentNonce,
    gasLimit: freshGasLimit,
    ...freshFeeOverrides,
  };

  // Persist a recovery marker before attempting transaction submission.
  fs.mkdirSync(outputDir, { recursive: true, mode: 0o700 });

  const pendingRecord = {
    state: "submission_started",
    network: "MetaEarth EVM Testnet",
    chainId: network.chainId.toString(),
    contract: "MEzan Mandate Registry",
    deployer: wallet.address,
    deploymentNonce,
    startingBlock: freshBlock,
    bytecodeHash: keccak256(bytecode),
    startedAt: new Date().toISOString(),
    transactionHash: null,
  };
  fs.writeFileSync(pendingFile, JSON.stringify(pendingRecord, null, 2) + "\n", { flag: "wx", mode: 0o600 });

  const contract = await factory.deploy(overrides);
  const tx = contract.deploymentTransaction();

  if (!tx) {
    throw new Error("Deployment transaction response unavailable. Pending marker retained for manual recovery.");
  }

  pendingRecord.state = "transaction_submitted";
  pendingRecord.transactionHash = tx.hash;
  pendingRecord.submittedAt = new Date().toISOString();

  const pendingTempFile = `${pendingFile}.tmp`;
  fs.writeFileSync(
    pendingTempFile,
    JSON.stringify(pendingRecord, null, 2) + "\n",
    { flag: "wx", mode: 0o600 }
  );
  fs.renameSync(pendingTempFile, pendingFile);

  console.log("Transaction submitted:", tx.hash);

  const receipt = await tx.wait();
  if (!receipt || receipt.status !== 1) {
    throw new Error("Deployment transaction failed or has no successful receipt.");
  }

  const address = await contract.getAddress();
  const deployedCode = await provider.getCode(address);

  if (deployedCode === "0x") {
    throw new Error("Receipt succeeded, but no contract code was found at the address.");
  }

  const record = {
    network: "MetaEarth EVM Testnet",
    chainId: network.chainId.toString(),
    contract: "MEzan Mandate Registry",
    address,
    deployer: wallet.address,
    transactionHash: tx.hash,
    blockNumber: receipt.blockNumber,
    gasUsed: receipt.gasUsed.toString(),
    bytecodeHash: keccak256(bytecode),
    compiler: "solc 0.8.39",
    evmTarget: "Paris",
  };

  fs.writeFileSync(outputFile, JSON.stringify(record, null, 2) + "\n", {
    flag: "wx",
    mode: 0o600,
  });

  fs.unlinkSync(pendingFile);

  console.log("\n===== DEPLOYMENT SUCCESSFUL =====");
  console.log("Contract address:", address);
  console.log("Transaction hash:", tx.hash);
  console.log("Block:", receipt.blockNumber);
  console.log("Gas used:", receipt.gasUsed.toString());
  console.log("Local deployment record:", outputFile);
}

main().catch((error) => {
  console.error("\nDEPLOYMENT PROCESS STOPPED:");
  console.error(error.shortMessage ?? error.message);
  process.exitCode = 1;
});
