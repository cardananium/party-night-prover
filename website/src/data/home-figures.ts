// The numbers the home page draws. Every one is stated on a published page; `text` is the
// page's own wording of it and `bytes` its value, and `source` names the page (a path of
// PUBLIC_PAGES) and the section it is in. A figure that is not on a published page does not
// belong here.

export interface Source {
  /** A page of PUBLIC_PAGES, by its path under docs/. */
  page: string;
  /** The heading's anchor on that page. */
  anchor: string;
  /** How the source reads under the chart: page › section. */
  section: string;
}


const LARGE_CONTRACTS: Source = {
  page: "getting-started/browser.md",
  anchor: "large-contracts",
  section: "Browser › Large contracts (What to expect at k = 20)",
};

export const MEASURED_MEMORY: Source = {
  page: "architecture/paged-prover.md",
  anchor: "measured-memory",
  section: "Architecture › The paged prover › Measured memory",
};

/** A measured peak of one proof, in MiB, at circuit size k. */
export interface MemoryPoint {
  k: number;
  mib: number;
}

/**
 * The memory chart of "Memory by circuit size": the peak memory of one proof by circuit size,
 * natively on the MacBook, from the Measured memory table of the paged prover's page
 * (2026-09-12): the resident prover (the same algorithm and the same proof bytes, every
 * polynomial in memory) against the paged prover at a 1 GiB memory budget. Points only
 * where the table has them.
 */
export const MEMORY_BY_K = {
  title: "Memory of one proof: the paged prover stays under its budget",
  setting:
    "Peak memory by circuit size k, natively on an M-series MacBook Pro with 16 threads, 2026-09-12. k = 13 to 15 are the built-in circuits, k = 18 and up a production-shaped circuit. Both provers give the same proof bytes.",
  budget: { mib: 1024, text: "1 GiB" },
  resident: [
    { k: 13, mib: 45.3 },
    { k: 14, mib: 120.7 },
    { k: 15, mib: 222.0 },
    { k: 18, mib: 1473.4 },
    { k: 20, mib: 5870.6 },
  ] satisfies MemoryPoint[],
  paged: [
    { k: 13, mib: 26.5 },
    { k: 14, mib: 58.5 },
    { k: 15, mib: 98.8 },
    { k: 18, mib: 301.6 },
    { k: 20, mib: 532.4 },
    { k: 22, mib: 940.4 },
    { k: 25, mib: 941.7 },
  ] satisfies MemoryPoint[],
  circuit: (k: number) =>
    k === 13 ? "midnight/dust/spend" : k === 14 ? "midnight/zswap/output" : k === 15 ? "midnight/zswap/spend" : "production-shaped",
  killNote:
    "Under a hard 1 GiB limit (Linux in a container) the resident prover was killed at k = 18 and k = 20; the paged prover finished at k = 25.",
  browserNote:
    "In a browser the proof's live memory stays under the budget too: 866.4 to 868.4 MiB at 1 GiB from k = 22 to 25. Chrome's own processes, the GPU ring and a key passed as bytes come on top.",
  sources: [
    MEASURED_MEMORY,
    { page: "performance/memory-budget.md", anchor: "the-paged-prover", section: "Performance › Within a memory budget › The paged prover" },
  ] satisfies Source[],
  browserSources: [
    LARGE_CONTRACTS,
    { page: "configuration.md", anchor: "13-browser-package-cardananiumprover-web", section: "Configuration › Browser package (gpuRing)" },
  ] satisfies Source[],
};
