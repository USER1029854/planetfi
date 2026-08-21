module.exports = {
  solidity: "0.8.17",
  networks: { hardhat: {
    chainId: 56,
    forking: { url: "https://bsc-mainnet.public.blastapi.io", blockNumber: 117150150 },
    blockGasLimit: 400000000, initialBaseFeePerGas: 0, loggingEnabled: false
  }}
};
