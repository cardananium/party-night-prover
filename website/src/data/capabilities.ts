// What the prover gives an application, grouped by topic, for the home page: one card per group
// with a line on what the group gives and a link for each item. Every item says what a published
// page says and links to the section that explains it; an item that no published page supports
// does not belong here. A link to a page the docs do not publish fails the render, and a wrong
// anchor fails the build's anchor check.
import type { IconName } from "@site/src/components/homepage/icons";
import type { Source } from "./home-figures";

export interface Capability {
  icon: IconName;
  title: string;
  /** One sentence, shown when the link is hovered. "2^k" is a power. */
  text: string;
  /** The section that explains it. */
  read: Source;
}

export interface CapabilityGroup {
  id: string;
  title: string;
  icon: IconName;
  intro: string;
  items: Capability[];
}

const src = (page: string, anchor: string, section: string): Source => ({ page, anchor, section });

export const CAPABILITY_GROUPS: CapabilityGroup[] = [
  {
    id: "memory",
    title: "Memory",
    icon: "budget",
    intro: "What a proof may use and what it will cost, known before it starts.",
    items: [
      {
        icon: "budget",
        title: "A memory budget you set",
        text: "The memory a transaction's proofs may use. The paged prover keeps nothing of size 2^k in memory and pages the rest to disk or OPFS, at a cost in disk and time.",
        read: src("architecture/paged-prover.md", "", "The paged prover"),
      },
      {
        icon: "check",
        title: "Planning before proving",
        text: "Check the witnesses, then get the time with a band, the peak memory and the scratch. A proof that cannot fit is refused before it starts, naming what is missing.",
        read: src("architecture/planning.md", "", "Planning a proof"),
      },
      {
        icon: "disk",
        title: "A scratch ceiling on disk use",
        text: "The most scratch a transaction may hold on the device at once. One that does not fit is refused before its first proof, with nothing written.",
        read: src("configuration.md", "15-the-scratch-ceiling-of-a-transaction", "The scratch ceiling"),
      },
    ],
  },
  {
    id: "keys",
    title: "Keys",
    icon: "key",
    intro: "Proving keys from megabytes to many gigabytes, kept on the device and never held whole in memory.",
    items: [
      {
        icon: "key",
        title: "A key store",
        text: "Register a dApp's key once and prove by its ID in the browser, the extension and React Native. Keys can be pinned, and a quota evicts the least recently used unpinned keys.",
        read: src("getting-started/browser.md", "the-circuits-of-your-own-dapp", "The circuits of your own dApp"),
      },
      {
        icon: "index",
        title: "The key index, installed once",
        text: "A proving key is installed once as the key index the paged prover reads. Later processes reopen it, and prepareKeys can install it before the user acts.",
        read: src("architecture/artefacts-and-keys.md", "the-key-index", "The key index"),
      },
      {
        icon: "files",
        title: "Large keys, never held whole",
        text: "A key is streamed from files in React Native, Swift, Kotlin and C. In a browser or a Chrome extension it is uploaded in pieces and hashed as it is written.",
        read: src("getting-started/react-native.md", "keys-as-files", "Keys as files"),
      },
      {
        icon: "hash",
        title: "Artefacts fetched and verified",
        text: "The SRS and the built-in circuits' keys are fetched with resume and kept only when the file's SHA-256 matches the manifest's pin.",
        read: src("architecture/artefacts-and-keys.md", "manifests-and-fetching", "Manifests and fetching"),
      },
    ],
  },
  {
    id: "control",
    title: "Control of a call",
    icon: "pause",
    intro: "What an application can do while a proof runs.",
    items: [
      {
        icon: "progress",
        title: "Progress",
        text: "A snapshot carries the phase, the proofs done, and the bytes done and planned. The ratio of the bytes only rises, so it can drive a progress bar.",
        read: src("architecture/transactions.md", "controlling-a-call", "Controlling a call"),
      },
      {
        icon: "stop",
        title: "Cancel and deadline",
        text: "An AbortSignal or a cancel token stops every proof at its next block. A deadline stops it after a set time, with an error code of its own.",
        read: src("getting-started/browser.md", "cancel-deadline-and-errors", "Cancel, deadline and errors"),
      },
      {
        icon: "pause",
        title: "Pause and resume",
        text: "On native hosts pause() parks every proof and resume() releases it; a paused proof keeps its memory. An opt-in resumable context can continue after a kill, with the same bytes.",
        read: src("architecture/transactions.md", "resume-after-the-process-dies", "Resume after the process dies"),
      },
    ],
  },
  {
    id: "devices",
    title: "Devices",
    icon: "device",
    intro: "The device is read or probed where it runs, not assumed.",
    items: [
      {
        icon: "gpu",
        title: "GPU backends, kept by a probe",
        text: "Metal, Vulkan or WebGPU, kept only where a probe on the device finds it exact and faster than the CPU. Otherwise the CPU does the work.",
        read: src("architecture/gpu.md", "choosing-between-the-gpu-and-the-cpu", "Choosing between the GPU and the CPU"),
      },
      {
        icon: "ring",
        title: "The GPU ring in a browser",
        text: "The GPU ring grows only as far as a canary shows the device holds it, stepping down a ladder of plans on refusal. What was refused is remembered for 7 days per origin.",
        read: src("architecture/browser.md", "growing-the-gpu-ring-the-canary-and-the-ladder", "Growing the GPU ring"),
      },
      {
        icon: "server",
        title: "A stand-in for the proof server",
        text: "An HTTP server with the routes and bodies of Midnight's proof server 9.0.2 (8.1.x for ledger 8), for a wallet that talks to one. It listens on 127.0.0.1 unless told otherwise.",
        read: src("networks.md", "the-proof-server", "The proof server"),
      },
    ],
  },
  {
    id: "trust",
    title: "Trust",
    icon: "verify",
    intro: "What a proof can be relied on for, and where its inputs stay.",
    items: [
      {
        icon: "device",
        title: "Proving on the user's device",
        text: "An unproven transaction carries each proof's private inputs. The prover runs where they are, so they do not have to travel to a proof server.",
        read: src("security.md", "what-to-know-before-you-integrate", "What to know before you integrate"),
      },
      {
        icon: "verify",
        title: "Accepted by Midnight's verifiers",
        text: "Proofs verify under Midnight's unmodified verifiers on ledger 9, the ledger of every public Midnight network, and on ledger 8, kept as legacy for local networks. Each is also checked against its verifier key before it is returned.",
        read: src("conformance.md", "compatibility-with-midnights-verifiers", "Compatibility with Midnight's verifiers"),
      },
      {
        icon: "equal",
        title: "The same bytes on every host",
        text: "The same circuit, witness and seed give the same bytes on every host, thread count and GPU backend, held to committed digests. A production proof uses fresh randomness.",
        read: src("conformance.md", "reproducible-bytes", "Reproducible bytes"),
      },
      {
        icon: "lock",
        title: "Sealed scratch",
        text: "Scratch is encrypted and authenticated under a key held only in memory: AES-256-GCM where the CPU has AES, XChaCha20-Poly1305 elsewhere and in every browser.",
        read: src("architecture/paged-prover.md", "sealing", "Sealing"),
      },
    ],
  },
];
