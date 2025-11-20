module.exports = {
  networks: {
    // Connect to Ganache local blockchain
    development: {
      host: "127.0.0.1",  // Localhost
      port: 7545,         // Ganache GUI RPC Port
      network_id: "5777",    // Match Ganache network id
    },
  },

  mocha: {
    // timeout: 100000
  },

  compilers: {
    solc: {
      version: "0.8.0",  // Solidity version
    }
  },
};
