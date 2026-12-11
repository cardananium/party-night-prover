// The comparison with Midnight's own provers, from src/data/benchmarks.ts (copied from the
// benchmark page's data). Nothing is drawn while the data has no scenario. The scenarios are
// grouped by host, each group with its setting and its section on the page. Memory leads: each
// row shows the peak memory of every arm, then the time (the median as a bar, the range of the
// runs as a whisker). Within a row every arm is on one scale: the bar's length is the value,
// from 0 to the largest value of the row (for memory, the largest of the peaks and the
// platform's limit), and the number sits at the bar's end. The platform's limit is one tick, at
// the same place in every arm of the row. An arm that ran out of memory or did not finish is
// drawn hatched, to its last measured peak, and says so, plainly, with the page's reason.
import type { ReactNode } from "react";
import clsx from "clsx";
import Link from "@docusaurus/Link";
import { BENCHMARKS, type Arm, type BenchmarkScenario, type Benchmarks as BenchmarkData } from "@site/src/data/benchmarks";
import { pageHref, sourceHref, usePageLinks } from "./Sources";
import styles from "./home.module.css";

const OURS = "this library";

function seconds(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  return `${s < 100 ? s.toFixed(1) : Math.round(s)} s`;
}

function mib(n: number): string {
  const v = n / 2 ** 20;
  return v >= 1024 ? `${(v / 1024).toFixed(1)} GiB` : `${Math.round(v)} MiB`;
}

const OUTCOME: Record<Exclude<Arm["outcome"], "ok">, string> = {
  "out-of-memory": "out of memory",
  "did-not-finish": "did not finish",
};

type Who = "ours" | "alt" | "upstream";

interface Row {
  who: Who;
  /** The short label beside the bar. */
  label: string;
  /** The full name, for tooltips, the table and assistive technology. */
  name: string;
  arm: Arm;
}

function rowsOf(s: BenchmarkScenario, upstreamName: string): Row[] {
  return [
    { who: "ours", label: OURS, name: OURS, arm: s.ours },
    ...(s.extra ?? []).map((x) => ({ who: "alt" as const, label: x.label.replace(/^this library, /, ""), name: x.label, arm: x.arm })),
    { who: "upstream", label: "Midnight", name: upstreamName, arm: s.upstream },
  ];
}

/** The row's label, "k = 22", when the scenario has a k; the transfer has none and its group says it all. */
function kOf(title: string): string | undefined {
  const m = /k = (\d+)/.exec(title);
  return m ? `k = ${m[1]}` : undefined;
}

/** Where `value` falls on a scale from 0 to `max`, as a CSS length. */
function at(value: number, max: number): string {
  return `${(value / max) * 100}%`;
}

function Stopped({ arm, detail }: { arm: Exclude<Arm, { outcome: "ok" }>; detail?: string }): ReactNode {
  return (
    <span className={styles.stopped}>
      <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false">
        <circle cx="8" cy="8" r="6.2" />
        <path d="M3.8 12.2l8.4-8.4" />
      </svg>
      <span>
        {OUTCOME[arm.outcome]}
        {detail ? `, ${detail}` : ""}
      </span>
    </span>
  );
}

/** One arm of the memory metric: the label, then the bar to the arm's peak with its number at the end. */
function MemoryArm({ row, max }: { row: Row; max: number }): ReactNode {
  const { arm } = row;
  const peak = arm.peakBytes;
  return (
    <span
      className={styles.benchArm}
      title={`${row.name}: ${peak !== undefined ? `peak ${mib(peak)}` : "no peak recorded"}${arm.outcome !== "ok" ? `, ${OUTCOME[arm.outcome]}` : ""}`}>
      <span className={styles.benchLabel}>{row.label}</span>
      <span className={styles.benchPlot}>
        <span className={styles.benchScale}>
          {peak !== undefined ? (
            <>
              <span
                className={clsx(styles.bar, styles[`fill_${row.who}`], arm.outcome !== "ok" && styles.barStopped)}
                style={{ width: at(peak, max) }}
              />
              <span className={styles.endValue} style={{ left: at(peak, max) }}>
                {mib(peak)}
              </span>
            </>
          ) : (
            <span className={clsx(styles.endValue, styles.endValueNone)} style={{ left: 0 }}>
              no peak recorded
            </span>
          )}
        </span>
        {arm.outcome !== "ok" && <Stopped arm={arm} detail={peak !== undefined ? "peak so far" : undefined} />}
      </span>
    </span>
  );
}

/** One arm of the time metric: the label, then the median as a bar with the range of the runs as a whisker. */
function TimeArm({ row, max }: { row: Row; max: number }): ReactNode {
  const { arm } = row;
  if (arm.outcome !== "ok") {
    return (
      <span className={styles.benchArm} title={`${row.name}: ${OUTCOME[arm.outcome]}`}>
        <span className={styles.benchLabel}>{row.label}</span>
        <span className={styles.benchPlot}>
          <Stopped arm={arm} />
        </span>
      </span>
    );
  }
  const { medianMs, minMs, maxMs, n } = arm.time;
  return (
    <span className={styles.benchArm} title={`${row.name}: median ${seconds(medianMs)}, ${seconds(minMs)} to ${seconds(maxMs)} over ${n} runs`}>
      <span className={styles.benchLabel}>{row.label}</span>
      <span className={styles.benchPlot}>
        <span className={styles.benchScale}>
          <span className={clsx(styles.bar, styles[`fill_${row.who}`])} style={{ width: at(medianMs, max) }} />
          <span className={styles.whisker} style={{ left: at(minMs, max), width: `calc(${at(maxMs, max)} - ${at(minMs, max)})` }} />
          <span className={styles.endValue} style={{ left: at(Math.max(maxMs, medianMs), max) }}>
            {seconds(medianMs)}
          </span>
        </span>
        <span className={styles.benchRange}>
          range {seconds(minMs)}–{seconds(maxMs)}, n = {n}
        </span>
      </span>
    </span>
  );
}

function Scenario({ s, upstreamName, href }: { s: BenchmarkScenario; upstreamName: string; href: string }): ReactNode {
  const rows = rowsOf(s, upstreamName);
  // One scale for every arm of the row: memory from 0 to the largest of the peaks and the limit,
  // time from 0 to the longest run.
  const maxPeak = Math.max(...rows.map((r) => r.arm.peakBytes ?? 0), s.limitBytes ?? 0, 1);
  const maxTime = Math.max(...rows.map((r) => (r.arm.outcome === "ok" ? r.arm.time.maxMs : 0)), 1);
  const stopped = rows.filter((r) => r.arm.outcome !== "ok");
  const k = kOf(s.title);
  return (
    <div className={styles.benchRow}>
      {k && (
        <Link className={styles.benchK} to={href}>
          {k}
        </Link>
      )}
      <div className={styles.benchMetric}>
        <span className={styles.benchMetricName}>Peak memory</span>
        {s.limitBytes !== undefined && (
          <span className={styles.limitLayer} aria-hidden="true">
            <span className={styles.limitText} style={{ left: at(s.limitBytes, maxPeak) }}>
              limit {mib(s.limitBytes)}
            </span>
            <span className={styles.limitMark} style={{ left: at(s.limitBytes, maxPeak) }} />
          </span>
        )}
        {rows.map((r) => (
          <MemoryArm key={r.label} row={r} max={maxPeak} />
        ))}
      </div>
      <div className={styles.benchMetric}>
        <span className={styles.benchMetricName}>Time, median (range, runs)</span>
        {rows.map((r) => (
          <TimeArm key={r.label} row={r} max={maxTime} />
        ))}
      </div>
      {stopped.map((r) => {
        const arm = r.arm as Exclude<Arm, { outcome: "ok" }>;
        return (
          <p key={r.label} className={styles.benchOutcome}>
            <strong>{r.name}</strong>: {arm.short ?? `${OUTCOME[arm.outcome]}${arm.note ? `, ${arm.note}` : ""}`}
          </p>
        );
      })}
    </div>
  );
}

function armCells(arm: Arm): ReactNode {
  const outcome = arm.outcome === "ok" ? "proved" : `${OUTCOME[arm.outcome]}${arm.note ? `: ${arm.note}` : ""}`;
  const peak = <td>{arm.peakBytes !== undefined ? mib(arm.peakBytes) : "–"}</td>;
  if (arm.outcome !== "ok") {
    return (
      <>
        <td>{outcome}</td>
        {peak}
        <td colSpan={3}>–</td>
      </>
    );
  }
  const t = arm.time;
  return (
    <>
      <td>{outcome}</td>
      {peak}
      <td>{seconds(t.medianMs)}</td>
      <td>
        {seconds(t.minMs)}–{seconds(t.maxMs)}
      </td>
      <td>{t.n}</td>
    </>
  );
}

/** The figure for the given data, or nothing while it has no scenario. */
export function BenchmarkFigure({ data }: { data: BenchmarkData }): ReactNode {
  const pages = usePageLinks();
  const { scenarios, intro, upstreamName } = data;
  if (scenarios.length === 0) return null;
  // Consecutive scenarios of one section and one setting form a group: one host.
  const groups: { key: string; scenarios: BenchmarkScenario[] }[] = [];
  for (const s of scenarios) {
    const key = `${s.source.anchor}|${s.setting}`;
    const last = groups[groups.length - 1];
    if (last && last.key === key) last.scenarios.push(s);
    else groups.push({ key, scenarios: [s] });
  }
  const hasAlt = scenarios.some((s) => (s.extra?.length ?? 0) > 0);
  const hasStoppedPeak = scenarios.some((s) => [s.ours, s.upstream, ...(s.extra ?? []).map((x) => x.arm)].some((a) => a.outcome !== "ok" && a.peakBytes !== undefined));
  const hasLimit = scenarios.some((s) => s.limitBytes !== undefined);
  // The page has one section for both hosts of a scenario (the transfer): the heading adds the host.
  const sectionCount = new Map<string, number>();
  for (const g of groups) sectionCount.set(g.scenarios[0].source.anchor, (sectionCount.get(g.scenarios[0].source.anchor) ?? 0) + 1);
  return (
    <figure className={styles.bench}>
      {intro && <p className={styles.chartSetting}>{intro}</p>}
      <div className={styles.legend} aria-hidden="true">
        <span className={styles.legendItem}>
          <span className={clsx(styles.swatch, styles.fill_ours)} />
          {OURS}, at its defaults
        </span>
        {hasAlt && (
          <span className={styles.legendItem}>
            <span className={clsx(styles.swatch, styles.fill_alt)} />
            {OURS}, another setting
          </span>
        )}
        <span className={styles.legendItem}>
          <span className={clsx(styles.swatch, styles.fill_upstream)} />
          {upstreamName}
        </span>
        {hasStoppedPeak && (
          <span className={styles.legendItem}>
            <span className={clsx(styles.swatch, styles.swatchStopped)} />
            hatched: stopped before the end, bar = its peak so far
          </span>
        )}
        {hasLimit && (
          <span className={styles.legendItem}>
            <span className={styles.limitKey} />
            the platform's memory limit (one line per row)
          </span>
        )}
        <span className={styles.legendItem}>
          <span className={styles.whiskerKey} />
          range of the runs
        </span>
      </div>
      <div
        className={styles.benchRows}
        role="img"
        aria-label={`Peak memory, outcome and time of ${OURS} and ${upstreamName} in ${scenarios.length} scenarios; every number is in the table below.`}>
        {groups.map((g) => {
          const first = g.scenarios[0];
          const shared = (sectionCount.get(first.source.anchor) ?? 0) > 1;
          return (
            <section key={g.key} className={styles.benchGroup}>
              <header className={styles.benchGroupHead}>
                <Link className={styles.benchGroupTitle} to={sourceHref(pages, first.source)}>
                  {first.source.section}
                  {shared && first.host ? `, ${first.host}` : ""}
                </Link>
                <span className={styles.benchSetting}>{first.setting}</span>
                {first.limitLabel && <span className={styles.benchSetting}>Memory limit: {first.limitLabel}.</span>}
              </header>
              {g.scenarios.map((s) => (
                <Scenario key={s.id} s={s} upstreamName={upstreamName} href={sourceHref(pages, s.source)} />
              ))}
            </section>
          );
        })}
      </div>
      <p className={styles.chartNote}>
        Within a row every arm is on one scale, from 0: a bar is the arm's peak memory or its median time, and its number sits at the bar's end. Memory runs to the
        platform's limit or the largest peak, time to the longest run; the scale differs from row to row.
      </p>
      {data.page && (
        <p className={styles.sources}>
          <Link to={pageHref(pages, data.page)}>
            Every scenario, the method and the caveats<span aria-hidden="true"> →</span>
          </Link>
        </p>
      )}
      <details className={styles.numbers}>
        <summary>The numbers</summary>
        <table>
          <thead>
            <tr>
              <th scope="col">Scenario</th>
              <th scope="col">Prover</th>
              <th scope="col">Outcome</th>
              <th scope="col">Peak memory</th>
              <th scope="col">Median</th>
              <th scope="col">Range</th>
              <th scope="col">Runs</th>
            </tr>
          </thead>
          <tbody>
            {scenarios.flatMap((s) => {
              const rows = rowsOf(s, upstreamName);
              return rows.map((r, i) => (
                <tr key={`${s.id}-${r.label}`}>
                  {i === 0 && (
                    <td rowSpan={rows.length}>
                      <Link to={sourceHref(pages, s.source)}>{s.title}</Link>
                    </td>
                  )}
                  <td>{r.name}</td>
                  {armCells(r.arm)}
                </tr>
              ));
            })}
          </tbody>
        </table>
      </details>
    </figure>
  );
}

/** The figure of src/data/benchmarks.ts. */
export default function Benchmarks(): ReactNode {
  return <BenchmarkFigure data={BENCHMARKS} />;
}

/** Whether the comparison has anything to show, so the page can leave out its heading too. */
export const hasBenchmarks = BENCHMARKS.scenarios.length > 0;
