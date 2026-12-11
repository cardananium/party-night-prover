// A lanes drawing: rows of bars along one axis, read from a Mermaid Gantt chart. Each lane is
// a row with a name, and its bars are what happens there, one after another; bars of
// different lanes that share a stretch of the axis happen together. The axis is time for a
// timeline, or any other run of positions (the rows of a column). The bars are plain, accented
// (the part the drawing is about) or idle (hatched: a wait). Notes and badges as in the other
// drawings. The chart's units are only proportions: the drawing never prints them.
import { useMemo, useState, type ReactNode } from "react";
import clsx from "clsx";
import { DiagramFigure, useDiagramIds } from "./Figure";
import type { Mode } from "./layout";
import type { Gantt, GanttTone } from "./sources";
import { STYLE, charsFor, widthOf, wrap } from "./text";
import type { LanesSpec } from "./types";
import styles from "./kit.module.css";

const GEOMETRY = {
  wide: { width: 760, pad: 14, labelW: 176, labelGap: 10 },
  narrow: { width: 360, pad: 8, labelW: 0, labelGap: 0 },
} as const;
const BAR_ONE = 26;
const BAR_TWO = 38;
const LANE_GAP = 12;
const GROUP_HEAD = 24;
const GROUP_GAP = 14;
const GROUP_INSET = 10;
const AXIS = 30;

interface PlacedBar {
  key: string;
  id?: string;
  x: number;
  y: number;
  w: number;
  label: string;
  /** The label's lines, when it fits inside the bar. */
  text?: string[];
  tone: GanttTone;
  badge?: number;
}

/** The label in one line, or two, when that fits a bar of this width; otherwise nothing. */
function fitLabel(label: string, w: number): string[] | undefined {
  const inner = w - 10;
  if (widthOf(label, "label") <= inner) return [label];
  const lines = wrap(label, Math.floor(inner / STYLE.label.width));
  return lines.length === 2 && lines.every((l) => widthOf(l, "label") <= inner) ? lines : undefined;
}

interface PlacedLane {
  name: string[];
  nameX: number;
  nameY: number;
  track: { x: number; y: number; w: number; h: number };
  bars: PlacedBar[];
}

interface PlacedGroup {
  title: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

interface Layout {
  width: number;
  height: number;
  /** The bars' height: a second line of label needs a taller bar. */
  bar: number;
  lanes: PlacedLane[];
  groups: PlacedGroup[];
  axis: { x1: number; x2: number; y: number };
}

function layoutLanes(chart: Gantt, spec: LanesSpec, mode: Mode): Layout {
  const g = GEOMETRY[mode];
  const wide = mode === "wide";
  const grouped = chart.lanes.some((l) => l.group !== undefined);
  const inset = grouped ? GROUP_INSET : 0;
  const maxEnd = Math.max(...chart.lanes.flatMap((l) => l.tasks.map((t) => t.end)));
  const areaX = g.pad + inset + (wide ? g.labelW + g.labelGap : 0);
  const areaW = g.width - g.pad - inset - areaX;
  const unit = areaW / maxEnd;
  const nameLines = (name: string) => wrap(name, charsFor(wide ? g.labelW : areaW, "subtitle"));
  const fits = chart.lanes.map((l) => l.tasks.map((t) => fitLabel(t.label, (t.end - t.start) * unit - 2)));
  const barH = fits.some((lane) => lane.some((f) => f?.length === 2)) ? BAR_TWO : BAR_ONE;

  const lanes: PlacedLane[] = [];
  const groups: PlacedGroup[] = [];
  let y = g.pad;
  let open: { title: string; top: number } | undefined;
  const closeGroup = () => {
    if (!open) return;
    groups.push({ title: open.title, x: g.pad, y: open.top, w: g.width - 2 * g.pad, h: y - open.top + 2 });
    y += GROUP_GAP - LANE_GAP;
    open = undefined;
  };
  for (const lane of chart.lanes) {
    if (open && open.title !== lane.group) closeGroup();
    if (!open && lane.group !== undefined) {
      open = { title: lane.group, top: y };
      y += GROUP_HEAD;
    }
    const lines = nameLines(lane.name);
    const nameH = lines.length * STYLE.subtitle.line;
    // On a phone the lane's name stands above its bars; on a wide drawing, beside them.
    const rowH = wide ? Math.max(barH + 4, nameH) : nameH + 4 + barH + 4;
    const trackY = wide ? y + (rowH - (barH + 4)) / 2 : y + nameH + 4;
    const bars = lane.tasks.map((t, i): PlacedBar => {
      const text = fits[chart.lanes.indexOf(lane)][i];
      const x = areaX + t.start * unit + 1;
      const w = (t.end - t.start) * unit - 2;
      return {
        key: `${t.id ?? "task"}-${i}`,
        id: t.id,
        x,
        y: trackY + 2,
        w,
        label: t.label,
        text,
        tone: t.tone,
        badge: t.id !== undefined ? spec.badges?.[t.id] : undefined,
      };
    });
    lanes.push({
      name: lines,
      nameX: wide ? g.pad + inset : areaX,
      nameY: wide ? y + (rowH - nameH) / 2 : y,
      track: { x: areaX, y: trackY, w: areaW, h: barH + 4 },
      bars,
    });
    y += rowH + LANE_GAP;
  }
  closeGroup();
  y -= LANE_GAP;
  const axisY = y + 14;
  return { width: g.width, height: axisY + AXIS - 8 + g.pad, bar: barH, lanes, groups, axis: { x1: areaX, x2: areaX + areaW, y: axisY } };
}

function LanesSvg({
  layout,
  className,
  ids,
  spec,
  arrow,
  active,
}: {
  layout: Layout;
  className: string;
  ids: { title: string; desc: string };
  spec: LanesSpec;
  arrow: string;
  active: number | null;
}): ReactNode {
  const lit = active !== null;
  const hatch = `${arrow}-hatch`;
  return (
    <svg
      className={className}
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      role="img"
      aria-labelledby={`${ids.title} ${ids.desc}`}
      style={{ aspectRatio: `${layout.width} / ${layout.height}`, maxWidth: `${layout.width}px` }}>
      <defs>
        <pattern id={hatch} width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line className={styles.hatch} x1="0" y1="0" x2="0" y2="7" />
        </pattern>
        <marker id={arrow} className={styles.arrow} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto">
          <path d="M0,1 L10,5 L0,9 z" />
        </marker>
      </defs>
      {layout.groups.map((grp) => (
        <g key={grp.title + grp.y} className={styles.group}>
          <rect x={grp.x} y={grp.y} width={grp.w} height={grp.h} rx={12} />
          <text x={grp.x + 12} y={grp.y + 16}>
            {grp.title}
          </text>
        </g>
      ))}
      {layout.lanes.map((lane, i) => (
        <g key={i}>
          <text className={clsx(styles.laneName, lit && styles.faded)} x={lane.nameX} y={lane.nameY + 11}>
            {lane.name.map((line, j) => (
              <tspan key={j} x={lane.nameX} dy={j === 0 ? 0 : STYLE.subtitle.line}>
                {line}
              </tspan>
            ))}
          </text>
          <rect className={styles.track} x={lane.track.x} y={lane.track.y} width={lane.track.w} height={lane.track.h} rx={7} />
          {lane.bars.map((bar) => {
            const on = lit && bar.badge === active;
            return (
              <g key={bar.key} className={clsx(styles.bar, styles[`bar_${bar.tone}`], lit && !on && styles.faded, on && styles.on)}>
                <title>{bar.label}</title>
                <rect className={styles.barBox} x={bar.x} y={bar.y} width={bar.w} height={layout.bar} rx={6} />
                {bar.tone === "idle" && <rect className={styles.barHatch} x={bar.x} y={bar.y} width={bar.w} height={layout.bar} rx={6} fill={`url(#${hatch})`} />}
                {bar.text && (
                  <text className={styles.barText} x={bar.x + bar.w / 2} y={bar.y + layout.bar / 2 - ((bar.text.length - 1) * STYLE.label.line) / 2} textAnchor="middle">
                    {bar.text.map((line, i) => (
                      <tspan key={i} x={bar.x + bar.w / 2} dy={i === 0 ? "0.35em" : STYLE.label.line}>
                        {line}
                      </tspan>
                    ))}
                  </text>
                )}
                {bar.badge !== undefined && (
                  <>
                    <circle className={styles.badge} cx={bar.x + 2} cy={bar.y + 2} r={9} />
                    <text className={styles.badgeText} x={bar.x + 2} y={bar.y + 2} dy="0.35em" textAnchor="middle">
                      {bar.badge}
                    </text>
                  </>
                )}
              </g>
            );
          })}
        </g>
      ))}
      <g className={clsx(lit && styles.faded, styles.axis)}>
        <line className={styles.line} x1={layout.axis.x1} y1={layout.axis.y} x2={layout.axis.x2} y2={layout.axis.y} markerEnd={`url(#${arrow})`} />
        <text className={styles.axisText} x={layout.axis.x1} y={layout.axis.y + 17}>
          {spec.axis}
        </text>
      </g>
    </svg>
  );
}

function describe(chart: Gantt, spec: LanesSpec): string {
  const lanes = chart.lanes
    .map((l) => {
      const tasks = [...l.tasks]
        .sort((a, b) => a.start - b.start)
        .map((t) => `${t.label}${t.tone === "idle" ? " (a wait)" : ""}`)
        .join(", then ");
      return `${l.group ? `${l.group}, ` : ""}${l.name}: ${tasks}.`;
    })
    .join(" ");
  return `Along the axis, ${spec.axis}. ${lanes}`;
}

export default function LanesDiagram({ chart, spec }: { chart: Gantt; spec: LanesSpec }): ReactNode {
  const [active, setActive] = useState<number | null>(null);
  const ids = useDiagramIds(spec.id);
  const layouts = useMemo(() => ({ wide: layoutLanes(chart, spec, "wide"), narrow: layoutLanes(chart, spec, "narrow") }) as Record<Mode, Layout>, [chart, spec]);
  return (
    <DiagramFigure
      id={spec.id}
      ids={ids}
      title={spec.title}
      description={describe(chart, spec)}
      active={active}
      setActive={setActive}
      notes={spec.notes}
      wide={<LanesSvg layout={layouts.wide} className={styles.wide} ids={ids} spec={spec} arrow={`${ids.base}-aw`} active={active} />}
      narrow={<LanesSvg layout={layouts.narrow} className={styles.narrow} ids={ids} spec={spec} arrow={`${ids.base}-an`} active={active} />}
    />
  );
}

/** Whether the spec's badges name tasks of the chart; otherwise the page shows Mermaid. */
export function lanesMatches(chart: Gantt, spec: LanesSpec): boolean {
  const ids = new Set(chart.lanes.flatMap((l) => l.tasks.map((t) => t.id)));
  return Object.keys(spec.badges ?? {}).every((id) => ids.has(id));
}
