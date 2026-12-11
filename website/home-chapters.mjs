// The "Where to look" section of the home page: every page of PUBLIC_PAGES (public-pages.mjs)
// in one group, with one line on what it is for. The titles and the links come from the docs
// themselves (plugins/home-index.mjs); this file holds only the grouping and the lines. The
// plugin fails the build when a public page is missing here or a page here is not public,
// so the list cannot drift from the site.
export const HOME_GROUPS = [
  {
    // The hosts: the home page's first figures count and list this group's chapters.
    id: "start",
    title: "Start",
    intro: "Pick the host you build for; each guide ends with a proven transaction.",
    overview: { page: "getting-started/README.md", text: "What every guide shares" },
    chapters: [
      {
        page: "getting-started/rust.md",
        text: "A native program or service, and a stand-in for Midnight's proof server.",
        tags: ["macOS", "Linux"],
      },
      {
        page: "getting-started/react-native.md",
        text: "A wallet on iOS or Android, over the C library.",
        tags: ["iOS", "Android"],
      },
      {
        page: "getting-started/swift.md",
        text: "An iOS app in Swift, through the Swift package.",
        tags: ["iOS"],
      },
      {
        page: "getting-started/kotlin.md",
        text: "An Android app in Kotlin, through the AAR: suspending calls, coroutine cancellation and the pause in the background.",
        tags: ["Android"],
      },
      {
        page: "getting-started/browser.md",
        text: "A web page: the module in a dedicated worker, files in OPFS, threads and WebGPU where the page has them.",
        tags: ["WebAssembly", "WebGPU"],
      },
      {
        page: "getting-started/chrome-extension.md",
        text: "A Manifest V3 extension: the page prover in an offscreen document, a client for every context.",
        tags: ["MV3"],
      },
    ],
  },
  {
    title: "How it works",
    intro: "The architecture, one page per part.",
    overview: { page: "architecture.md", text: "Overview: how a call becomes a proof" },
    chapters: [
      { page: "architecture/paged-prover.md", text: "What stays in memory and what goes to disk, and why memory does not grow with the circuit." },
      { page: "architecture/planning.md", text: "How the prover works out, before a proof starts, whether it fits the device and what it costs." },
      { page: "architecture/transactions.md", text: "From an unproven transaction to a proven one; cancel, pause and resume." },
      { page: "architecture/gpu.md", text: "Metal, Vulkan and WebGPU, and the probe that keeps a GPU only when it is exact and faster." },
      { page: "architecture/browser.md", text: "The workers, OPFS, the GPU ring, and how it grows within the browser's memory." },
      { page: "architecture/native-hosts.md", text: "The C ABI, React Native and Swift, and where the files live." },
      { page: "architecture/artefacts-and-keys.md", text: "Manifests, the verifying fetch, the key index and the SRS." },
      { page: "architecture/glossary.md", text: "The terms the architecture pages use." },
    ],
  },
  {
    title: "Performance",
    intro: "The techniques that keep a proof inside the memory budget and make it fast there.",
    overview: { page: "performance.md", text: "Overview: the goal, and a transaction and a large circuit end to end" },
    chapters: [
      { page: "performance/memory-budget.md", text: "The paged prover, the RAM tier, the key index's forms, and what the budget costs in disk and time." },
      { page: "performance/adapting.md", text: "The GPU probe, the time budgets of a GPU submission, the browser's GPU ring, phone GPUs and threads." },
      { page: "performance/speed.md", text: "Field arithmetic in WebAssembly, the scratch cipher, and MSMs, transforms and numerator windows on the GPU." },
      { page: "performance/tried-and-not-kept.md", text: "Ideas that measured neutral or worse, each with the reason." },
    ],
  },
  {
    title: "Understand",
    intro: "What it costs, what it fetches and keeps, and what it promises.",
    chapters: [
      { page: "benchmarks.md", text: "Measured against Midnight's own provers in a browser and on a phone: memory first, then time, with the caveats." },
      { page: "networks.md", text: "Ledger 9 and ledger 8, the keys and the SRS each needs, and the proof server stand-in." },
      { page: "storage-formats.md", text: "What the prover keeps on a device, for how long, what removes it, and what survives an upgrade." },
      { page: "security.md", text: "The project's status and disclaimer, how to report a problem, and what an integrator should know." },
      { page: "conformance.md", text: "What compatibility with Midnight's verifiers means, and how it is checked." },
    ],
  },
  {
    title: "Configure and build",
    intro: "The settings you can rely on, and every host built from a checkout.",
    chapters: [
      { page: "configuration.md", text: "The supported settings of each host and the environment variables." },
      { page: "building.md", text: "The Rust workspace, the C library for iOS and Android, the WebAssembly modules and the packages." },
    ],
  },
  {
    title: "Reference",
    intro: "The three public APIs, each generated from its source.",
    overview: { page: "api/README.md", text: "Which reference to read" },
    chapters: [
      { page: "api/c-abi.md", text: "pnp.h, declaration by declaration: what the Swift package, React Native and C callers use." },
      { href: "pathname:///api/rust/index.html", title: "Rust (rustdoc)", text: "The public crates, as cargo doc renders them." },
      { href: "pathname:///api/js/index.html", title: "JavaScript (TypeDoc)", text: "The npm packages: the web, extension, React Native and core APIs." },
    ],
  },
];
