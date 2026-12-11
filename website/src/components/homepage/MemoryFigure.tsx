// The memory figure of the home page: the peak memory of one proof by circuit size, the
// resident prover against the paged prover at a fixed memory budget. Every number comes from
// src/data/home-figures.ts with its published source, and the figure has a table of its
// numbers behind it.
import React, { type ReactNode } from "react";
import Link from "@docusaurus/Link";
import clsx from "clsx";
import { MEMORY_BY_K } from "@site/src/data/home-figures";
import Sources, { sourceHref, usePageLinks } from "./Sources";
import styles from "./home.module.css";

const LOG_MIN = Math.log2(16);
const LOG_MAX = Math.log2(16384);
const Y_TICKS = [32, 128, 512, 2048, 8192];
const mibText = (mib: number) => (mib >= 1024 ? `${mib / 1024} GiB` : `${mib} MiB`);

interface ChartGeometry {
  width: number;
  height: number;
  left: number;
  right: number;
  top: number;
  bottom: number;
  xTicks: number[];
  small: boolean;
}

const WIDE: ChartGeometry = { width: 720, height: 330, left: 58, right: 132, top: 18, bottom: 46, xTicks: [13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25], small: false };
const NARROW: ChartGeometry = { width: 360, height: 300, left: 46, right: 66, top: 16, bottom: 44, xTicks: [13, 15, 17, 19, 21, 23, 25], small: true };

/** The line chart in one geometry: k on a linear axis, memory on a base-2 log axis. */
function MemoryChartSvg({ g, className, ids }: { g: ChartGeometry; className: string; ids: { title: string; desc: string } }): ReactNode {
  const { resident, paged, budget } = MEMORY_BY_K;
  const plotW = g.width - g.left - g.right;
  const plotH = g.height - g.top - g.bottom;
  const x = (k: number) => g.left + ((k - 13) / 12) * plotW;
  const y = (mib: number) => g.top + (1 - (Math.log2(mib) - LOG_MIN) / (LOG_MAX - LOG_MIN)) * plotH;
  const line = (pts: { k: number; mib: number }[]) => pts.map((p, i) => `${i === 0 ? "M" : "L"}${x(p.k).toFixed(1)},${y(p.mib).toFixed(1)}`).join(" ");
  const lastR = resident[resident.length - 1];
  const lastP = paged[paged.length - 1];
  // The trend after the last measured resident point: the same doubling per k, drawn as a
  // dotted arrow and labelled a trend, never as data.
  const trendK = lastR.k + 1.25;
  const trendMib = lastR.mib * 2 ** (trendK - lastR.k);
  const arrow = `${ids.title}-arrow`;
  return (
    <svg className={className} viewBox={`0 0 ${g.width} ${g.height}`} role="img" aria-labelledby={`${ids.title} ${ids.desc}`}>
      <defs>
        <marker id={arrow} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
          <path d="M0,1 L10,5 L0,9 z" className={styles.trendHead} />
        </marker>
      </defs>
      {Y_TICKS.map((t) => (
        <g key={t}>
          <line className={styles.grid} x1={g.left} x2={g.left + plotW} y1={y(t)} y2={y(t)} />
          <text className={styles.tick} x={g.left - 8} y={y(t)} dy="0.35em" textAnchor="end">
            {mibText(t)}
          </text>
        </g>
      ))}
      <line className={styles.axis} x1={g.left} x2={g.left + plotW} y1={g.top + plotH} y2={g.top + plotH} />
      {g.xTicks.map((k) => (
        <text key={k} className={styles.tick} x={x(k)} y={g.top + plotH + 16} textAnchor="middle">
          {k}
        </text>
      ))}
      <text className={styles.axisTitle2} x={g.left + plotW / 2} y={g.height - 6} textAnchor="middle">
        circuit size k
      </text>
      <line className={styles.budgetLine} x1={g.left} x2={g.left + plotW} y1={y(budget.mib)} y2={y(budget.mib)} />
      <text className={styles.budgetLabel} x={g.left + plotW - 4} y={y(budget.mib) - 6} textAnchor="end">
        memory budget, {budget.text}
      </text>
      <path className={styles.trend} d={`M${x(lastR.k)},${y(lastR.mib)} L${x(trendK)},${y(trendMib)}`} markerEnd={`url(#${arrow})`} />
      <text className={styles.trendLabel} x={x(trendK) + 6} y={y(trendMib) + 4}>
        <tspan x={x(trendK) + 6}>{g.small ? "keeps doubling" : "keeps doubling with k"}</tspan>
        <tspan x={x(trendK) + 6} dy="13">
          (a trend, not measured)
        </tspan>
      </text>
      <path className={clsx(styles.series, styles.series_resident)} d={line(resident)} />
      <path className={clsx(styles.series, styles.series_paged)} d={line(paged)} />
      {(["resident", "paged"] as const).map((name) =>
        (name === "resident" ? resident : paged).map((p) => (
          <g key={`${name}-${p.k}`} className={styles.point}>
            <title>{`k = ${p.k}, ${name === "resident" ? "resident prover" : `paged prover at ${budget.text}`}: ${p.mib} MiB`}</title>
            <circle className={styles.hitPoint} cx={x(p.k)} cy={y(p.mib)} r={11} />
            <circle className={clsx(styles.marker, styles[`marker_${name}`])} cx={x(p.k)} cy={y(p.mib)} r={4} />
          </g>
        )),
      )}
      <text className={styles.endLabel} x={x(lastR.k) + 9} y={y(lastR.mib) + 16}>
        <tspan x={x(lastR.k) + 9}>resident</tspan>
        <tspan x={x(lastR.k) + 9} dy="13" className={styles.endValue}>
          {lastR.mib} MiB
        </tspan>
      </text>
      <text className={styles.endLabel} x={x(lastP.k) + 8} y={y(lastP.mib) + 14}>
        <tspan x={x(lastP.k) + 8}>paged</tspan>
        <tspan x={x(lastP.k) + 8} dy="13" className={styles.endValue}>
          {lastP.mib} MiB
        </tspan>
      </text>
    </svg>
  );
}

/**
 * "Memory of one proof": a line chart of the peak memory of one proof by circuit size, the
 * resident prover against the paged prover at a 1 GiB budget, on a log scale so that 2^k
 * growth reads as a straight line; the Linux kill result and the browser in notes below.
 */
export function MemoryFigure(): ReactNode {
  const { resident, paged, budget } = MEMORY_BY_K;
  const pages = usePageLinks();
  const base = `mem-${React.useId().replace(/[^A-Za-z0-9_-]/g, "")}`;
  const ids = { title: `${base}-t`, desc: `${base}-d` };
  const ks = Array.from(new Set(paged.map((p) => p.k)));
  return (
    <figure className={styles.chartCard}>
      <figcaption className={styles.chartHead}>
        <h3 className={styles.chartTitle}>{MEMORY_BY_K.title}</h3>
        <p className={styles.chartSetting}>{MEMORY_BY_K.setting}</p>
      </figcaption>
      <span id={ids.title} hidden>
        {MEMORY_BY_K.title}
      </span>
      <span id={ids.desc} hidden>
        {`Resident prover: ${resident.map((p) => `k = ${p.k}, ${p.mib} MiB`).join("; ")}; not run above k = 20. Paged prover at a ${budget.text} budget: ${paged
          .map((p) => `k = ${p.k}, ${p.mib} MiB`)
          .join("; ")}. ${MEMORY_BY_K.killNote}`}
      </span>
      <div className={styles.legend} aria-hidden="true">
        <span className={styles.legendItem}>
          <span className={styles.seriesKey_resident} />
          resident prover: the whole circuit in memory
        </span>
        <span className={styles.legendItem}>
          <span className={styles.seriesKey_paged} />
          paged prover at a {budget.text} budget
        </span>
      </div>
      <div className={styles.memChart}>
        <MemoryChartSvg g={WIDE} className={styles.memWide} ids={ids} />
        <MemoryChartSvg g={NARROW} className={styles.memNarrow} ids={ids} />
      </div>
      <p className={styles.killNote}>{MEMORY_BY_K.killNote}</p>
      <p className={styles.chartNote}>
        {MEMORY_BY_K.browserNote} <Link to={sourceHref(pages, MEMORY_BY_K.browserSources[0])}>The browser guide</Link> shows a whole k = 20
        call.
      </p>
      <Sources sources={[...MEMORY_BY_K.sources, MEMORY_BY_K.browserSources[1]]} />
      <details className={styles.numbers}>
        <summary>The numbers</summary>
        <table>
          <thead>
            <tr>
              <th scope="col">k</th>
              <th scope="col">Circuit</th>
              <th scope="col">Resident prover</th>
              <th scope="col">Paged prover at {budget.text}</th>
            </tr>
          </thead>
          <tbody>
            {ks.map((k) => {
              const r = resident.find((p) => p.k === k);
              const p = paged.find((q) => q.k === k)!;
              return (
                <tr key={k}>
                  <td>{k}</td>
                  <td>{MEMORY_BY_K.circuit(k)}</td>
                  <td>{r ? `${r.mib} MiB` : "not run"}</td>
                  <td>{p.mib} MiB</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </details>
    </figure>
  );
}
