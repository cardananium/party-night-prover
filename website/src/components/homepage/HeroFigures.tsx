// Three figures under the home page's buttons: how much faster, in what conditions, and where
// it runs. The first two are computed from the benchmark's data (src/data/benchmarks.ts), never
// typed: the speed-up is the largest ratio of Midnight's median to this library's over the
// scenarios where both finished, and the memory figure is the largest k that this library
// proved in a browser beside the k where Midnight's wasm prover ran out of memory. The third
// counts and lists the hosts from the "Start" group of home-chapters.mjs, the data of the
// chapter cards below. Each card links to the section it comes from, and a line that comes
// from another section links to that one. A figure whose scenarios the data does not have, or
// has with another outcome, is left out.
import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import { usePluginData } from "@docusaurus/useGlobalData";
import { BENCHMARKS, type Arm, type BenchmarkScenario } from "@site/src/data/benchmarks";
import { MEASURED_MEMORY, MEMORY_BY_K } from "@site/src/data/home-figures";
import { pageHref, sourceHref, usePageLinks, type PageLinks } from "./Sources";
import styles from "./hero.module.css";

type Finished = Extract<Arm, { outcome: "ok" }>;
type Stopped = Exclude<Arm, { outcome: "ok" }>;
type Pair = BenchmarkScenario & { ours: Finished; upstream: Finished };
type Proved = BenchmarkScenario & { ours: Finished; upstream: Stopped };

const MIB = 2 ** 20;
const mib = (bytes: number) => `${Math.round(bytes / MIB)} MiB`;

const finished = (arm: Arm): arm is Finished => arm.outcome === "ok";
const stopped = (arm: Arm): arm is Stopped => arm.outcome !== "ok";
const bothFinished = (s: BenchmarkScenario): s is Pair => finished(s.ours) && finished(s.upstream);
const provedAlone = (s: BenchmarkScenario): s is Proved => finished(s.ours) && stopped(s.upstream);

/** The page's own words for why a prover stopped, without its "did not finish: ". */
const reason = (arm: Stopped) => (arm.short ?? arm.note ?? "").replace(/^did not finish: /, "");

/** Integers from 10, one decimal below, with the multiplication sign. */
const times = (ratio: number) => `${ratio >= 10 ? Math.round(ratio) : ratio.toFixed(1)}×`;

/** Midnight's median over this library's, in a scenario where both finished. */
const speedup = (s: Pair) => s.upstream.time.medianMs / s.ours.time.medianMs;

/** The circuit size of a contract-call scenario: "browser-heavy-k22" is 22. */
const kOf = (s: BenchmarkScenario) => {
  const m = /-heavy-k(\d+)$/.exec(s.id);
  return m ? Number(m[1]) : undefined;
};

const kText = (n: number) => `k = ${n}`;

/**
 * Where a scenario ran, how, and what the other prover was, in words. A place is named only
 * while the scenario's own setting says so; otherwise the scenario's title stands in.
 */
const PLACES = [
  {
    prefix: "browser-",
    where: "Chrome with WebGPU on an Apple M3 Max",
    how: "",
    requires: ["WebGPU", "Apple M3 Max"],
    against: "Midnight's wasm prover on one thread per proof",
  },
  {
    prefix: "android-",
    where: "a Galaxy S23",
    how: ", both on the CPU",
    requires: ["SM-S911U1"],
    against: "Midnight's prover as a command-line program",
  },
];

const placeOf = (s: BenchmarkScenario) =>
  PLACES.find((p) => s.id.startsWith(p.prefix) && p.requires.every((r) => s.setting.includes(r))) ?? {
    where: s.title,
    how: "",
    against: "Midnight's prover",
  };

/** What was proved: "a shielded transfer", "a k = 16 contract call". */
const workOf = (s: BenchmarkScenario) => {
  if (s.id.endsWith("-shielded-transfer")) return "a shielded transfer";
  const n = kOf(s);
  return n === undefined ? s.title : `a ${kText(n)} contract call`;
};

/** One card: a figure that is a link, a line under it and, in the end, a line of its own. */
interface Card {
  id: string;
  value: string;
  unit: string;
  detail: string;
  href: string;
  /** A second figure of the card, from another section. */
  side?: { text: string; href: string };
  hosts?: { name: string; to: string; tags: string[] }[];
}

function speedCard(scenarios: BenchmarkScenario[], pages: PageLinks): Card | undefined {
  const pairs = scenarios.filter(bothFinished);
  const best = pairs.reduce<Pair | undefined>((a, s) => (a === undefined || speedup(s) > speedup(a) ? s : a), undefined);
  // The phone's figure is the shielded transfer, which every wallet proves.
  const phone = pairs.find((s) => s.id === "android-fx-shielded-transfer");
  if (!best || !phone) return undefined;
  const at = placeOf(best);
  const onPhone = placeOf(phone);
  return {
    id: "speed",
    value: `up to ${times(speedup(best))}`,
    unit: "faster",
    detail: `(${at.where}, ${workOf(best)}, against ${at.against})`,
    href: sourceHref(pages, best.source),
    side: {
      text: `${times(speedup(phone))} on ${onPhone.where} for ${workOf(phone)}${onPhone.how}`,
      href: sourceHref(pages, phone.source),
    },
  };
}

function memoryCard(scenarios: BenchmarkScenario[], pages: PageLinks, upstreamName: string): Card | undefined {
  // The largest circuit measured under the memory budget (Architecture › Measured memory). k = 25 is the
  // largest size of Midnight's SRS (Networks › What a manifest lists), so it is the limit, not k = 22.
  const largest = MEMORY_BY_K.paged.reduce((a, b) => (b.k > a.k ? b : a));
  const budget = MEMORY_BY_K.budget;
  if (largest.mib > budget.mib) return undefined;
  const srs = largest.k === 25 ? ` ${kText(25)} is the largest size Midnight's SRS covers.` : "";
  const own = `${largest.mib.toFixed(1)} MiB at a ${budget.text} memory budget, natively.${srs}`;

  // The smallest k where Midnight's wasm prover ran out of memory, and how near the cap it was.
  const oom = scenarios
    .filter((s) => s.id.startsWith("browser-heavy-") && s.upstream.outcome === "out-of-memory" && s.upstream.peakBytes !== undefined && s.limitBytes !== undefined)
    .sort((a, b) => kOf(a)! - kOf(b)!)[0];
  const theirs = oom
    ? ` In a browser, Midnight's wasm prover runs out of memory at ${kText(kOf(oom)!)}, at ${mib(oom.upstream.peakBytes!)} of wasm32's ${mib(oom.limitBytes!)}.`
    : "";

  // The largest size compared on the phone where the other prover's run did not finish.
  const phone = scenarios
    .filter((s) => s.id.startsWith("android-heavy-") && kOf(s) !== undefined && provedAlone(s) && reason(s.upstream) !== "")
    .sort((a, b) => kOf(b)! - kOf(a)!)[0] as Proved | undefined;
  return {
    id: "memory",
    value: kText(largest.k),
    unit: `inside ${budget.text}`,
    detail: `${own}${theirs}`,
    href: sourceHref(pages, MEASURED_MEMORY),
    side: phone && {
      text: `On ${placeOf(phone).where} at ${kText(kOf(phone)!)}, ${upstreamName} did not finish: ${reason(phone.upstream)}.`,
      href: sourceHref(pages, phone.source),
    },
  };
}

/** The "Start" group of the home page's data, as plugins/home-index.mjs hands it over: one chapter per host. */
interface HomeData {
  groups: { id?: string; overview?: { to: string }; chapters: { title: string; to: string; tags: string[] }[] }[];
}

function hostCard(data: HomeData): Card {
  const start = data.groups.find((g) => g.id === "start");
  if (!start?.overview) throw new Error('home: the home page\'s data has no group "start" with an overview page');
  return {
    id: "hosts",
    value: `${start.chapters.length} hosts`,
    unit: "one code base",
    detail: "Each has a guide that ends with a proven transaction.",
    href: start.overview.to,
    hosts: start.chapters.map((c) => ({ name: c.title, to: c.to, tags: c.tags })),
  };
}

/** Whether there is a figure to show. */
export const hasHeroFigures = BENCHMARKS.scenarios.length > 0;

export default function HeroFigures(): ReactNode {
  const pages = usePageLinks();
  const data = usePluginData("home-index") as HomeData;
  if (!hasHeroFigures) return null;
  const cards = [speedCard(BENCHMARKS.scenarios, pages), memoryCard(BENCHMARKS.scenarios, pages, BENCHMARKS.upstreamName), hostCard(data)].filter(
    (c): c is Card => c !== undefined,
  );
  return (
    <div role="group" aria-label="Speed, memory and hosts">
      <ul className={styles.figures}>
        {cards.map((c) => (
          <li key={c.id}>
            <div className={styles.figure}>
              <Link className={styles.head} to={c.href}>
                <span className={styles.value}>{c.value}</span>{" "}
                <span className={styles.unit}>{c.unit}</span>
              </Link>
              <p className={styles.detail}>{c.detail}</p>
              {c.side && (
                <p className={styles.side}>
                  <Link to={c.side.href}>{c.side.text}</Link>
                </p>
              )}
              {c.hosts && (
                <ul className={styles.hosts}>
                  {c.hosts.map((h) => (
                    <li key={h.to}>
                      <Link className={styles.host} to={h.to}>
                        {h.name}
                      </Link>
                      <span className={styles.tags}>
                        {h.tags.map((t) => (
                          <span key={t} className={styles.tag}>
                            {t}
                          </span>
                        ))}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </li>
        ))}
      </ul>
      {BENCHMARKS.page && (
        <p className={styles.figuresNote}>
          Times are medians of the warm runs, and a speed-up is Midnight's median over this library's in the same scenario.{" "}
          <Link to={pageHref(pages, BENCHMARKS.page)}>Every scenario, the method and the caveats</Link>
        </p>
      )}
    </div>
  );
}
