import type { SidebarsConfig } from "@docusaurus/plugin-content-docs";

// One sidebar: how to start on each host, then the pages that explain the system,
// then the reference. The pages are read from ../docs (see docusaurus.config.ts).
const sidebars: SidebarsConfig = {
  guide: [
    {
      type: "category",
      label: "Getting started",
      link: { type: "doc", id: "getting-started/README" },
      items: [
        { type: "doc", id: "getting-started/rust", label: "Rust" },
        { type: "doc", id: "getting-started/react-native", label: "React Native" },
        { type: "doc", id: "getting-started/swift", label: "Swift" },
        { type: "doc", id: "getting-started/kotlin", label: "Kotlin" },
        { type: "doc", id: "getting-started/browser", label: "Browser" },
        { type: "doc", id: "getting-started/chrome-extension", label: "Chrome extension" },
      ],
    },
    {
      type: "category",
      label: "Concepts",
      collapsed: false,
      items: [
        {
          type: "category",
          label: "Architecture",
          link: { type: "doc", id: "architecture" },
          items: [
            { type: "doc", id: "architecture/paged-prover", label: "The paged prover" },
            { type: "doc", id: "architecture/planning", label: "Planning" },
            { type: "doc", id: "architecture/transactions", label: "Proving a transaction" },
            { type: "doc", id: "architecture/gpu", label: "GPU acceleration" },
            { type: "doc", id: "architecture/browser", label: "In the browser" },
            { type: "doc", id: "architecture/native-hosts", label: "Native and mobile hosts" },
            { type: "doc", id: "architecture/artefacts-and-keys", label: "Artefacts and keys" },
            { type: "doc", id: "architecture/glossary", label: "Glossary" },
          ],
        },
        {
          type: "category",
          label: "Performance",
          link: { type: "doc", id: "performance" },
          items: [
            { type: "doc", id: "performance/memory-budget", label: "Within a memory budget" },
            { type: "doc", id: "performance/adapting", label: "Adapting to the device" },
            { type: "doc", id: "performance/speed", label: "Speed within the budget" },
            { type: "doc", id: "performance/tried-and-not-kept", label: "Tried and not kept" },
          ],
        },
        { type: "doc", id: "benchmarks", label: "Benchmarks" },
        { type: "doc", id: "networks", label: "Networks and artefacts" },
        { type: "doc", id: "storage-formats", label: "Storage formats" },
        { type: "doc", id: "conformance", label: "Conformance" },
        { type: "doc", id: "security", label: "Security" },
      ],
    },
    {
      type: "category",
      label: "Guides",
      collapsed: false,
      items: [
        { type: "doc", id: "configuration", label: "Configuration" },
        { type: "doc", id: "building", label: "Building from source" },
      ],
    },
    {
      type: "category",
      label: "API reference",
      collapsed: false,
      link: { type: "doc", id: "api/README" },
      items: [{ type: "doc", id: "api/c-abi", label: "C ABI (pnp.h)" }],
    },
  ],
};

export default sidebars;
