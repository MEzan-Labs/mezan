import fs from "node:fs";
import solc from "solc";

const source = fs.readFileSync("contracts/MandateRegistry.sol", "utf8");

const input = {
  language: "Solidity",
  sources: {
    "MandateRegistry.sol": { content: source },
  },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    evmVersion: "paris",
    outputSelection: {
      "*": {
        "*": ["abi", "evm.bytecode.object", "evm.bytecode.opcodes"],
      },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));

for (const error of output.errors ?? []) {
  if (error.severity === "error") {
    console.error(error.formattedMessage);
  }
}

if ((output.errors ?? []).some((e) => e.severity === "error")) {
  process.exit(1);
}

const contract = output.contracts?.["MandateRegistry.sol"]?.MandateRegistry;
if (!contract?.evm?.bytecode?.object) {
  throw new Error("Contract compilation produced no bytecode.");
}

const opcodes = contract.evm.bytecode.opcodes.split(/\s+/);
if (opcodes.includes("PUSH0")) {
  throw new Error("Incompatible bytecode: PUSH0 detected. Expected Paris-compatible output.");
}

const dir = "build/contracts";
fs.mkdirSync(dir, { recursive: true });

const base = `${dir}/MandateRegistry.paris`;
fs.writeFileSync(`${base}.abi`, JSON.stringify(contract.abi, null, 2));
fs.writeFileSync(`${base}.bin`, contract.evm.bytecode.object);

console.log(`Compiler: ${solc.version()}`);
console.log("EVM target: Paris");
console.log(`Bytecode size: ${contract.evm.bytecode.object.length / 2} bytes`);
console.log("Artifacts written successfully.");
