const path = require('node:path');

// The app's side of the link: the CLI autolinks the package from
// package.json's `file:..` dependency by itself (it follows the symlink and
// finds PartyNightProver.podspec / react-native.config.cjs); naming the root
// here makes that explicit and survives a hoisted install.
module.exports = {
  project: {
    ios: {},
    android: {},
  },
  dependencies: {
    '@cardananium/prover-react-native': {
      root: path.resolve(__dirname, '..'),
    },
  },
};
