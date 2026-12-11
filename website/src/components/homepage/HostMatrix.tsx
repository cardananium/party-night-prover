// "Where it runs" on the home page: each host's package, threads, GPU, storage, memory
// budget and ledger choice, as the getting-started guides and configuration.md give them.
// On a narrow screen each host becomes a card of its own.
import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import { pageHref, sourceHref, usePageLinks } from "./Sources";
import styles from "./home.module.css";

const COLUMNS = ["Package", "Threads", "GPU", "Storage", "Memory budget", "Ledger"] as const;
type Column = (typeof COLUMNS)[number];

interface Host {
  name: string;
  guide: string;
  cells: Record<Column, ReactNode>;
}

// Code that may wrap only after "/", "::" or "-", never inside a word.
const c = (text: string) => (
  <code>
    {text.replace(/(\/|::|-)/g, "$1\n").split("\n").map((part, i) => (
      <span key={i}>
        {i > 0 && <wbr />}
        {part}
      </span>
    ))}
  </code>
);

const HOSTS: Host[] = [
  {
    name: "Rust",
    guide: "getting-started/rust.md",
    cells: {
      Package: <>{c("pnp-tx-v9")}, {c("pnp-tx")}, built from source</>,
      Threads: <>{c("Config::threads")}</>,
      GPU: <>CPU, or Metal or Vulkan once installed</>,
      Storage: <>files: the artefact cache and {c("scratch_dir")}</>,
      "Memory budget": <>{c("Options::total_bytes")}</>,
      Ledger: <>by crate</>,
    },
  },
  {
    name: "React Native",
    guide: "getting-started/react-native.md",
    cells: {
      Package: <>{c("@cardananium/prover-react-native")}</>,
      Threads: <>{c("threads")}</>,
      GPU: <>Metal on iOS; Vulkan on Android (experimental), as the device's probe decides</>,
      Storage: <>the app's files and cache directories</>,
      "Memory budget": <>{c("totalBytes")}</>,
      Ledger: <>{c("network")}</>,
    },
  },
  {
    name: "Swift",
    guide: "getting-started/swift.md",
    cells: {
      Package: <>{c("PartyNightProver")}, a Swift package</>,
      Threads: <>{c("threads")}</>,
      GPU: <>Metal, kept after a probe</>,
      Storage: <>{c("artefactDir")} and {c("scratchDir")}</>,
      "Memory budget": <>{c("memoryBytes")}</>,
      Ledger: <>{c("network")}</>,
    },
  },
  {
    name: "Kotlin",
    guide: "getting-started/kotlin.md",
    cells: {
      Package: <>{c("prover-android")}, an AAR</>,
      Threads: <>{c("threads")}</>,
      GPU: <>Vulkan (experimental), as the device's probe decides</>,
      Storage: <>{c("artefactDir")} and {c("scratchDir")}</>,
      "Memory budget": <>{c("memoryBytes")}</>,
      Ledger: <>{c("network")}</>,
    },
  },
  {
    name: "Browser",
    guide: "getting-started/browser.md",
    cells: {
      Package: <>{c("@cardananium/prover-web")}</>,
      Threads: <>with cross-origin isolation; one thread without</>,
      GPU: <>WebGPU in Chromium-based browsers, best-effort</>,
      Storage: <>OPFS, from a dedicated worker</>,
      "Memory budget": <>{c("totalBytes")}</>,
      Ledger: <>{c("network")}</>,
    },
  },
  {
    name: "Chrome extension",
    guide: "getting-started/chrome-extension.md",
    cells: {
      Package: <>{c("@cardananium/prover-chrome")}</>,
      Threads: <>through the manifest's isolation keys</>,
      GPU: <>WebGPU, as in a page</>,
      Storage: <>OPFS, in an offscreen document's worker</>,
      "Memory budget": <>{c("totalBytes")}</>,
      Ledger: <>{c("network")}</>,
    },
  },
];

export default function HostMatrix(): ReactNode {
  const pages = usePageLinks();
  return (
    <>
      <table className={styles.matrix}>
        <thead>
          <tr>
            <th scope="col">Host</th>
            {COLUMNS.map((col) => (
              <th key={col} scope="col">
                {col}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {HOSTS.map((host) => (
            <tr key={host.name}>
              <th scope="row">
                <Link to={pageHref(pages, host.guide)}>{host.name}</Link>
              </th>
              {COLUMNS.map((col) => (
                <td key={col} data-label={col}>
                  <span>{host.cells[col]}</span>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      <p className={styles.sources}>
        <span className={styles.sourcesLabel}>Sources:</span> each host's guide (linked by its name) and{" "}
        <Link to={sourceHref(pages, { page: "configuration.md", anchor: "1-supported-settings" })}>Configuration › Supported settings</Link>. Every host
        proves ledger 9 by default; ledger 8 is legacy, for local networks.
      </p>
    </>
  );
}
