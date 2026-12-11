// The comparison with Midnight's own provers that the home page draws, copied from the
// benchmark's data file in the repository (the benchmarks of 2026-12-10, a shielded transfer
// and a contract call, published as benchmarks.md), which the public tree leaves out, so the
// site does not read it at build time. The scenarios, times and peaks are the file's; what is
// added here comes from the same page: each failed arm's short outcome, the arms of this
// library with the GPU off (in the browser) and under a 512 MiB budget (on the phone) from
// the file's details, a label for each scenario's memory limit and a phrase for where it ran. Every number must be one
// the page states, and every scenario names the section it comes from. The transfer's browser
// row is drawn by the renderer's peak, as its Midnight arm proves in four workers at once.

/** Wall time over the runs of one arm. */
export interface TimeStats {
  meanMs: number;
  medianMs: number;
  minMs: number;
  maxMs: number;
  /** The number of runs. */
  n: number;
}

/** One arm of a scenario: it finished, or it ran out of memory or did not finish. */
export type Arm =
  | { outcome: "ok"; time: TimeStats; peakBytes?: number }
  | { outcome: "out-of-memory" | "did-not-finish"; note?: string; short?: string; peakBytes?: number };

export interface BenchmarkScenario {
  id: string;
  /** "Browser, k = 19", "Android phone, k = 22". */
  title: string;
  /** Where it ran, as a phrase for a heading ("in the browser", "on an Android phone"), used when a page section covers both hosts. */
  host?: string;
  /** The host and the setting in one line: machine, threads, budget. */
  setting: string;
  /** The memory the scenario allows (a cap of the platform, a device's memory), drawn as a limit. */
  limitBytes?: number;
  /** What that limit is. */
  limitLabel?: string;
  ours: Arm;
  upstream: Arm;
  /** More arms of this library in the same scenario (the GPU off, a smaller budget). */
  extra?: { label: string; arm: Arm }[];
  source: { page: string; anchor: string; section: string };
}

export interface Benchmarks {
  /** How the other arm is named on the page. */
  upstreamName: string;
  /** One line above the chart, from the page: what was measured and how. */
  intro?: string;
  /** The published page the comparison comes from, by its path under docs/ ("benchmarks.md"). */
  page?: string;
  scenarios: BenchmarkScenario[];
}

export const BENCHMARKS: Benchmarks = {
  "upstreamName": "Midnight's prover",
  "intro": "A shielded transfer and one contract call at k = 16, 19 and 22, 2026-12-10: in Chrome on Apple M3 Max, 16 cores, 64 GiB, macOS 27.2 (26B123), and on a Samsung Galaxy S23. Memory first, then time.",
  "page": "benchmarks.md",
  "scenarios": [
    {
      "id": "browser-fx-shielded-transfer",
      "title": "Shielded transfer, browser",
      "host": "in the browser",
      "setting": "Google Chrome 158.0.8127.108, Apple M3 Max, 16 cores, 64 GiB, macOS 27.2 (26B123); this library at its defaults (WebGPU), Midnight's wasm prover one thread per proof, its four proofs in four workers at once; memory: the renderer's peak resident size (the page, its workers and their memories)",
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 2595,
          "medianMs": 2593,
          "minMs": 2563,
          "maxMs": 2620,
          "n": 10
        },
        "peakBytes": 549453824
      },
      "upstream": {
        "outcome": "ok",
        "time": {
          "meanMs": 47229,
          "medianMs": 47078,
          "minMs": 46992,
          "maxMs": 47766,
          "n": 4
        },
        "peakBytes": 1320157184
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "a-shielded-transfer",
        "section": "A shielded transfer"
      },
      "extra": [
        {
          "label": "this library, GPU off",
          "arm": {
            "outcome": "ok",
            "time": {
              "meanMs": 6092,
              "medianMs": 6089,
              "minMs": 5896,
              "maxMs": 6382,
              "n": 5
            },
            "peakBytes": 470810624
          }
        }
      ]
    },
    {
      "id": "android-fx-shielded-transfer",
      "title": "Shielded transfer, Android phone",
      "host": "on an Android phone",
      "setting": "SM-S911U1 (Android 15); this library in an app (React Native, package defaults), Midnight's prover a CLI under adb; memory: each process's peak resident size",
      "limitBytes": 7417790464,
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 5589,
          "medianMs": 5579,
          "minMs": 5491,
          "maxMs": 5709,
          "n": 5
        },
        "peakBytes": 430964736
      },
      "upstream": {
        "outcome": "ok",
        "time": {
          "meanMs": 19516,
          "medianMs": 19824,
          "minMs": 17546,
          "maxMs": 21023,
          "n": 5
        },
        "peakBytes": 616042594
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "a-shielded-transfer",
        "section": "A shielded transfer"
      },
      "limitLabel": "the 6.9 GiB the phone's Linux sees"
    },
    {
      "id": "browser-heavy-k16",
      "title": "Browser, k = 16",
      "host": "in the browser",
      "setting": "Google Chrome 158.0.8127.108, Apple M3 Max, 16 cores, 64 GiB, macOS 27.2 (26B123); this library at its defaults (WebGPU), Midnight's wasm prover one thread per proof; memory: each prover's WebAssembly memory",
      "limitBytes": 4294967296,
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 2416,
          "medianMs": 2401,
          "minMs": 2367,
          "maxMs": 2494,
          "n": 10
        },
        "peakBytes": 356515840
      },
      "upstream": {
        "outcome": "ok",
        "time": {
          "meanMs": 77190,
          "medianMs": 77379,
          "minMs": 76306,
          "maxMs": 77698,
          "n": 4
        },
        "peakBytes": 679477248
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "in-the-browser",
        "section": "In the browser"
      },
      "limitLabel": "wasm32's 4 GiB cap",
      "extra": [
        {
          "label": "this library, GPU off",
          "arm": {
            "outcome": "ok",
            "time": {
              "meanMs": 6014,
              "medianMs": 5958,
              "minMs": 5923,
              "maxMs": 6204,
              "n": 5
            },
            "peakBytes": 348127232
          }
        }
      ]
    },
    {
      "id": "browser-heavy-k19",
      "title": "Browser, k = 19",
      "host": "in the browser",
      "setting": "Google Chrome 158.0.8127.108, Apple M3 Max, 16 cores, 64 GiB, macOS 27.2 (26B123); this library at its defaults (WebGPU), Midnight's wasm prover one thread per proof; memory: each prover's WebAssembly memory",
      "limitBytes": 4294967296,
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 19199,
          "medianMs": 19207,
          "minMs": 19057,
          "maxMs": 19325,
          "n": 5
        },
        "peakBytes": 870318080
      },
      "upstream": {
        "outcome": "out-of-memory",
        "note": "trapped after 84 s with 4090 MiB of WebAssembly memory, within 6 MiB of wasm32's 4096 MiB (RuntimeError: unreachable, consistent with an allocation failure)",
        "peakBytes": 4288675840,
        "short": "out of memory at 4090 MiB, within 6 MiB of wasm32's 4096 MiB"
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "in-the-browser",
        "section": "In the browser"
      },
      "limitLabel": "wasm32's 4 GiB cap",
      "extra": [
        {
          "label": "this library, GPU off",
          "arm": {
            "outcome": "ok",
            "time": {
              "meanMs": 47682,
              "medianMs": 47584,
              "minMs": 47546,
              "maxMs": 47942,
              "n": 5
            },
            "peakBytes": 907018240
          }
        }
      ]
    },
    {
      "id": "browser-heavy-k22",
      "title": "Browser, k = 22",
      "host": "in the browser",
      "setting": "Google Chrome 158.0.8127.108, Apple M3 Max, 16 cores, 64 GiB, macOS 27.2 (26B123); this library at its defaults (WebGPU), Midnight's wasm prover one thread per proof; memory: each prover's WebAssembly memory",
      "limitBytes": 4294967296,
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 135618,
          "medianMs": 123778,
          "minMs": 123414,
          "maxMs": 159662,
          "n": 3
        },
        "peakBytes": 996147200
      },
      "upstream": {
        "outcome": "did-not-finish",
        "note": "the page's fetch of the 3.6 GB key failed (Failed to fetch)",
        "short": "did not finish: the page could not fetch its 3.6 GB key"
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "in-the-browser",
        "section": "In the browser"
      },
      "limitLabel": "wasm32's 4 GiB cap",
      "extra": [
        {
          "label": "this library, GPU off",
          "arm": {
            "outcome": "ok",
            "time": {
              "meanMs": 351819,
              "medianMs": 351819,
              "minMs": 350785,
              "maxMs": 352853,
              "n": 2
            },
            "peakBytes": 972029952
          }
        }
      ]
    },
    {
      "id": "android-heavy-k16",
      "title": "Android phone, k = 16",
      "host": "on an Android phone",
      "setting": "SM-S911U1 (Android 15); this library in an app (React Native, package defaults), Midnight's prover a CLI under adb; memory: each process's peak resident size",
      "limitBytes": 7417786368,
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 5936,
          "medianMs": 5933,
          "minMs": 5880,
          "maxMs": 5991,
          "n": 5
        },
        "peakBytes": 803209216
      },
      "upstream": {
        "outcome": "ok",
        "time": {
          "meanMs": 12343,
          "medianMs": 12303,
          "minMs": 11949,
          "maxMs": 12785,
          "n": 5
        },
        "peakBytes": 788967457
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "on-an-android-phone",
        "section": "On an Android phone"
      },
      "limitLabel": "the 6.9 GiB the phone's Linux sees",
      "extra": [
        {
          "label": "this library, 512 MiB budget",
          "arm": {
            "outcome": "ok",
            "time": {
              "meanMs": 6550,
              "medianMs": 6481,
              "minMs": 6473,
              "maxMs": 6695,
              "n": 3
            },
            "peakBytes": 492830720
          }
        }
      ]
    },
    {
      "id": "android-heavy-k19",
      "title": "Android phone, k = 19",
      "host": "on an Android phone",
      "setting": "SM-S911U1 (Android 15); this library in an app (React Native, package defaults), Midnight's prover a CLI under adb; memory: each process's peak resident size",
      "limitBytes": 7417786368,
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 51239,
          "medianMs": 52666,
          "minMs": 47365,
          "maxMs": 53686,
          "n": 3
        },
        "peakBytes": 2082471936
      },
      "upstream": {
        "outcome": "ok",
        "time": {
          "meanMs": 81412,
          "medianMs": 81326,
          "minMs": 80142,
          "maxMs": 82768,
          "n": 3
        },
        "peakBytes": 4628373570
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "on-an-android-phone",
        "section": "On an Android phone"
      },
      "limitLabel": "the 6.9 GiB the phone's Linux sees"
    },
    {
      "id": "android-heavy-k22",
      "title": "Android phone, k = 22",
      "host": "on an Android phone",
      "setting": "SM-S911U1 (Android 15); this library in an app (React Native, package defaults), Midnight's prover a CLI under adb; memory: each process's peak resident size",
      "limitBytes": 7417786368,
      "ours": {
        "outcome": "ok",
        "time": {
          "meanMs": 520400,
          "medianMs": 520400,
          "minMs": 519265,
          "maxMs": 521535,
          "n": 2
        },
        "peakBytes": 3788505088
      },
      "upstream": {
        "outcome": "did-not-finish",
        "note": "the phone went offline (4 of 4 attempts)",
        "peakBytes": 5124390912,
        "short": "did not finish: the phone went offline (4 of 4 attempts)"
      },
      "source": {
        "page": "benchmarks.md",
        "anchor": "on-an-android-phone",
        "section": "On an Android phone"
      },
      "limitLabel": "the 6.9 GiB the phone's Linux sees"
    }
  ]
};
