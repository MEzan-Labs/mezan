import fs from "node:fs";
import {
  JsonRpcProvider,
  getAddress,
  getCreateAddress,
  keccak256,
} from "ethers";

const RPC = "http://118.175.0.249:8545";
const EXPECTED_CHAIN_ID = 400n;

const pendingFile = "deployments/metaearth-testnet-400.pending.json";
const outputFile = "deployments/metaearth-testnet-400.json";

async function main() {
  if (!fs.existsSync(pendingFile)) {
    console.log("No pending deployment marker found.");
    return;
  }

  const pending = JSON.parse(fs.readFileSync(pendingFile, "utf8"));

  if (
    pending.network !== "MetaEarth EVM Testnet" ||
    pending.contract !== "MEzan Mandate Registry" ||
    pending.chainId !== EXPECTED_CHAIN_ID.toString() ||
    !Number.isSafeInteger(pending.deploymentNonce) ||
    pending.deploymentNonce < 0 ||
    typeof pending.bytecodeHash !== "string" ||
    !/^0x[0-9a-fA-F]{64}$/.test(pending.bytecodeHash)
  ) {
    throw new Error("Pending marker is invalid or does not match this deployment.");
  }

  const deployer = getAddress(pending.deployer);
  const expectedAddress = getCreateAddress({
    from: deployer,
    nonce: pending.deploymentNonce,
  });

  const provider = new JsonRpcProvider(RPC);
  const network = await provider.getNetwork();

  if (network.chainId !== EXPECTED_CHAIN_ID) {
    throw new Error(`Wrong chain ID: ${network.chainId}`);
  }

  const [latestNonce, pendingNonce, code] = await Promise.all([
    provider.getTransactionCount(deployer, "latest"),
    provider.getTransactionCount(deployer, "pending"),
    provider.getCode(expectedAddress),
  ]);

  console.log("\n===== MEZAN READ-ONLY DEPLOYMENT RECOVERY =====");
  console.log("Marker state:", pending.state);
  console.log("Deployer:", deployer);
  console.log("Deployment nonce:", pending.deploymentNonce);
  console.log("Starting block:", pending.startingBlock);
  console.log("Expected contract address:", expectedAddress);
  console.log("Latest account nonce:", latestNonce);
  console.log("Pending account nonce:", pendingNonce);
  console.log("Contract code present:", code !== "0x");

  if (fs.existsSync(outputFile)) {
    console.log("\nA final deployment record already exists.");
    console.log("Inspect that record before taking further action.");
  }

  if (pending.transactionHash) {
    const txHash = pending.transactionHash;

    if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
      throw new Error("Invalid transaction hash in pending marker.");
    }

    const [tx, receipt] = await Promise.all([
      provider.getTransaction(txHash),
      provider.getTransactionReceipt(txHash),
    ]);

    console.log("\nRecorded transaction:", txHash);

    if (!tx) {
      console.log("Transaction lookup: not currently found.");
      console.log("RESULT: INCONCLUSIVE — do not retry automatically.");
      return;
    }

    const matches =
      tx.from.toLowerCase() === deployer.toLowerCase() &&
      BigInt(tx.chainId) === EXPECTED_CHAIN_ID &&
      tx.nonce === pending.deploymentNonce &&
      tx.to === null &&
      keccak256(tx.data) === pending.bytecodeHash;

    console.log("Transaction matches deployment marker:", matches);

    if (!matches) {
      console.log("RESULT: INCONCLUSIVE — transaction details do not match.");
      return;
    }

    if (!receipt) {
      console.log("Transaction is known but has no receipt yet.");
      console.log("RESULT: PENDING — wait and inspect again.");
      return;
    }

    console.log("Receipt block:", receipt.blockNumber);
    console.log("Receipt status:", receipt.status);

    if (receipt.status !== 1) {
      console.log("RESULT: FAILED — deployment transaction reverted.");
      return;
    }

    if (
      !receipt.contractAddress ||
      getAddress(receipt.contractAddress) !== expectedAddress
    ) {
      console.log("RESULT: INCONCLUSIVE — receipt contract address does not match the predicted address.");
      return;
    }

    const deployedCode = await provider.getCode(expectedAddress);

    if (deployedCode === "0x") {
      console.log("RESULT: INCONCLUSIVE — receipt succeeded but code is absent.");
      return;
    }

    console.log("RESULT: RECEIPT-CONFIRMED; contract code exists at the predicted address.");
    console.log("This does not independently establish network finality.");
    console.log("Verify the deployment independently before updating local records.");
    return;
  }

  if (code !== "0x") {
    console.log("RESULT: INCONCLUSIVE — code exists at the predicted address, but no transaction hash was saved.");
    console.log("Do not remove the marker or redeploy until independently investigated.");
    return;
  }

  if (latestNonce > pending.deploymentNonce) {
    console.log("RESULT: INCONCLUSIVE — deployment nonce was consumed, but no matching transaction hash is available.");
    return;
  }

  if (pendingNonce > pending.deploymentNonce) {
    console.log("RESULT: POSSIBLY PENDING — account has pending transactions.");
    return;
  }

  console.log("RESULT: INCONCLUSIVE — no matching transaction evidence found.");
  console.log("Do not automatically retry or delete the marker.");
}

main().catch((error) => {
  console.error("\nRECOVERY INSPECTION STOPPED:");
  console.error(error.shortMessage ?? error.message);
  process.exitCode = 1;
});
