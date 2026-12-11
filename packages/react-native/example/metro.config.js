const path = require('node:path');
const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');

// The example depends on the package by `file:..` — a symlink
// node_modules/@cardananium/prover-react-native → ../.. — so Metro has to (1) watch
// the package's real directory and (2) resolve `react-native` and `react`
// from THIS app's node_modules whatever directory the importing file is
// really in: the package sits inside the packages/ npm workspace, whose
// hoisted packages/node_modules/react-native (the same version, a second
// copy) would otherwise be found first from dist/index.js's real path and
// give the app two React instances. Metro follows symlinks itself since
// 0.79 (resolver.unstable_enableSymlinks is the default).
const example = __dirname;
const pkg = path.resolve(example, '..');
const workspaceModules = path.resolve(pkg, '..', 'node_modules');
const peers = ['react', 'react-native'];
// The package's one dependency, @cardananium/prover-core (manifests, the key
// manager), is the workspace's own directory: the workspace's node_modules,
// where npm links it, is blocked below.
const core = path.resolve(pkg, '..', 'core');

/** @type {import('@react-native/metro-config').MetroConfig} */
const config = {
  watchFolders: [pkg, core],
  resolver: {
    nodeModulesPaths: [path.join(example, 'node_modules')],
    extraNodeModules: {
      ...Object.fromEntries(peers.map((name) => [name, path.join(example, 'node_modules', name)])),
      '@cardananium/prover-core': core,
    },
    // Nothing of the workspace's hoisted tree, and nothing of the package's
    // own scratch (the example's node_modules are found above).
    blockList: [
      new RegExp(`^${workspaceModules.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/.*$`),
      new RegExp(`^${path.join(pkg, 'ios', 'Pnp.xcframework').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/.*$`),
      new RegExp(`^${path.join(pkg, 'android').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/.*$`),
    ],
  },
};

module.exports = mergeConfig(getDefaultConfig(example), config);
