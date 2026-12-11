// A sequence drawing: the participants as cards on top with their lifelines, each message a
// numbered arrow down the page (replies dashed), notes over a lane, a loop as a frame, and
// every message listed below with the page's explanation. On a phone the arrows carry only
// their numbers and the list carries the words.
import { useMemo, useState, type ReactNode } from "react";
import clsx from "clsx";
import { DiagramFigure, useDiagramIds } from "./Figure";
import type { Mode } from "./layout";
import type { Sequence, SequenceMessage } from "./sources";
import { STYLE, charsFor, splitTitle, widthOf, wrap } from "./text";
import type { SequenceSpec } from "./types";
import styles from "./kit.module.css";

const GEOMETRY = {
  wide: { width: 760, pad: 14, labels: true },
  narrow: { width: 360, pad: 6, labels: false },
} as const;

interface Layout {
  width: number;
  height: number;
  lanes: { id: string; x: number; cardX: number; cardW: number; kicker?: string; title: string[]; accent: boolean }[];
  cardH: number;
  lifeTop: number;
  lifeBottom: number;
  /** Narrow lanes: smaller titles. */
  small: boolean;
  items: (
    | { kind: "message"; n: number; y: number; x1: number; x2: number; reply: boolean; lines: string[]; labelY: number }
    | { kind: "note"; x: number; y: number; w: number; h: number; lines: string[] }
    | { kind: "loop"; label: string[]; y: number; h: number; x: number; w: number }
  )[];
}

function layoutSequence(seq: Sequence, spec: SequenceSpec, mode: Mode): Layout {
  const g = GEOMETRY[mode];
  const n = seq.lanes.length;
  const laneW = (g.width - 2 * g.pad) / n;
  const laneX = (i: number) => g.pad + laneW * (i + 0.5);
  const index = new Map(seq.lanes.map((l, i) => [l.id, i]));
  const cardW = laneW - (mode === "wide" ? 16 : 6);
  const lanes = seq.lanes.map((l, i) => {
    const ls = spec.lanes.find((s) => s.id === l.id);
    const { title } = splitTitle(l.label);
    return {
      id: l.id,
      x: laneX(i),
      cardX: laneX(i) - cardW / 2,
      cardW,
      kicker: ls?.kicker,
      // Narrow lanes set their titles smaller (11.5 px), as subtitles are measured.
      title: wrap(title, mode === "wide" ? charsFor(cardW - 14, "title") : charsFor(cardW - 8, "subtitle")),
      accent: ls?.accent ?? false,
    };
  });
  const hasKicker = lanes.some((l) => l.kicker);
  const titleLine = mode === "wide" ? STYLE.title.line : STYLE.subtitle.line;
  const cardH = 12 + (hasKicker ? STYLE.kicker.line + 4 : 0) + Math.max(...lanes.map((l) => l.title.length)) * titleLine + 10;
  const lifeTop = g.pad + cardH;
  let y = lifeTop + 18;
  const items: Layout["items"] = [];
  let count = 0;
  let loopStart: number | undefined;
  let loopIndex: number | undefined;
  const closeLoop = () => {
    if (loopStart === undefined || loopIndex === undefined) return;
    const label = wrap(`loop: ${seq.loops[loopIndex]}`, charsFor(g.width - 2 * g.pad - 30, "label"));
    items.push({ kind: "loop", label, x: g.pad + 2, w: g.width - 2 * g.pad - 4, y: loopStart, h: y - loopStart + 2 });
    y += 14;
    loopStart = undefined;
    loopIndex = undefined;
  };
  for (const ev of seq.events) {
    if (ev.loop !== loopIndex) {
      closeLoop();
      if (ev.loop !== undefined) {
        loopStart = y;
        loopIndex = ev.loop;
        y += 24;
      }
    }
    if (ev.kind === "message") {
      const a = index.get(ev.from)!;
      const b = index.get(ev.to)!;
      const span = Math.abs(a - b) * laneW;
      const lines = g.labels ? wrap(ev.text, charsFor(span - 34, "label")) : [];
      const labelY = y + 10;
      const arrowY = y + lines.length * STYLE.label.line + (g.labels ? 10 : 12);
      items.push({ kind: "message", n: ++count, x1: laneX(a), x2: laneX(b), y: arrowY, reply: ev.reply, lines, labelY });
      y = arrowY + (g.labels ? 16 : 14);
    } else {
      const x = laneX(index.get(ev.over)!);
      const maxW = Math.min(g.width - 2 * g.pad - 8, Math.max(laneW * 1.7, 150));
      const lines = wrap(ev.text, charsFor(maxW - 18, "label"));
      const w = Math.min(maxW, Math.max(...lines.map((l) => widthOf(l, "label"))) + 22);
      const h = lines.length * STYLE.label.line + 12;
      const left = Math.min(Math.max(x - w / 2, g.pad + 4), g.width - g.pad - 4 - w);
      items.push({ kind: "note", x: left, y: y + 2, w, h, lines });
      y += h + 14;
    }
  }
  closeLoop();
  return { width: g.width, height: y + g.pad, lanes, cardH, lifeTop, lifeBottom: y - 6, items, small: mode === "narrow" };
}

function SequenceSvg({
  layout,
  className,
  ids,
  arrow,
  active,
}: {
  layout: Layout;
  className: string;
  ids: { title: string; desc: string };
  arrow: string;
  active: number | null;
}): ReactNode {
  const lit = active !== null;
  return (
    <svg
      className={className}
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      role="img"
      aria-labelledby={`${ids.title} ${ids.desc}`}
      style={{ aspectRatio: `${layout.width} / ${layout.height}`, maxWidth: `${layout.width}px` }}>
      <defs>
        {(["", "On"] as const).map((v) => (
          <marker
            key={v}
            id={`${arrow}${v}`}
            className={v ? styles.arrowOn : styles.arrow}
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="8"
            markerHeight="8"
            markerUnits="userSpaceOnUse"
            orient="auto-start-reverse">
            <path d="M0,1 L10,5 L0,9 z" />
          </marker>
        ))}
      </defs>
      {layout.items
        .filter((it) => it.kind === "loop")
        .map((it, i) =>
          it.kind === "loop" ? (
            <g key={`loop-${i}`} className={styles.loop}>
              <rect x={it.x} y={it.y} width={it.w} height={it.h} rx={10} />
              <text x={it.x + 10} y={it.y + 15}>
                {it.label.map((line, j) => (
                  <tspan key={j} x={it.x + 10} dy={j === 0 ? 0 : STYLE.label.line}>
                    {line}
                  </tspan>
                ))}
              </text>
            </g>
          ) : null,
        )}
      {layout.lanes.map((l) => (
        <line key={`life-${l.id}`} className={styles.lifeline} x1={l.x} y1={layout.lifeTop} x2={l.x} y2={layout.lifeBottom} />
      ))}
      {layout.lanes.map((l) => (
        <g key={l.id} className={clsx(styles.card, l.accent && styles.accent, lit && styles.faded)}>
          <rect className={styles.box} x={l.cardX} y={14} width={l.cardW} height={layout.cardH} rx={10} />
          {l.kicker && (
            <text className={styles.kicker} x={l.x} y={14 + 12 + 9} textAnchor="middle">
              {l.kicker}
            </text>
          )}
          <text
            className={clsx(styles.title, layout.small && styles.titleSmall)}
            x={l.x}
            y={14 + 12 + (l.kicker ? STYLE.kicker.line + 4 : 0) + 12.5}
            textAnchor="middle">
            {l.title.map((line, i) => (
              <tspan key={i} x={l.x} dy={i === 0 ? 0 : layout.small ? STYLE.subtitle.line : STYLE.title.line}>
                {line}
              </tspan>
            ))}
          </text>
        </g>
      ))}
      {layout.items.map((it, i) => {
        if (it.kind === "note") {
          return (
            <g key={`note-${i}`} className={clsx(styles.seqNote, lit && styles.faded)}>
              <rect x={it.x} y={it.y} width={it.w} height={it.h} rx={6} />
              <text x={it.x + it.w / 2} y={it.y + 15} textAnchor="middle">
                {it.lines.map((line, j) => (
                  <tspan key={j} x={it.x + it.w / 2} dy={j === 0 ? 0 : STYLE.label.line}>
                    {line}
                  </tspan>
                ))}
              </text>
            </g>
          );
        }
        if (it.kind !== "message") return null;
        const on = lit && it.n === active;
        const dir = it.x2 > it.x1 ? 1 : -1;
        const bx = it.x1 + dir * 14;
        const mid = (it.x1 + it.x2) / 2;
        return (
          <g key={`msg-${it.n}`} className={clsx(styles.edge, on && styles.edgeOn, lit && !on && styles.faded)}>
            <path
              d={`M${it.x1 + dir * 4},${it.y} H${it.x2 - dir * 2}`}
              className={clsx(styles.line, it.reply && styles.dashed)}
              markerEnd={`url(#${arrow}${on ? "On" : ""})`}
            />
            {it.lines.length > 0 && (
              <text className={styles.label} x={mid} y={it.labelY} textAnchor="middle">
                {it.lines.map((line, j) => (
                  <tspan key={j} x={mid} dy={j === 0 ? 0 : STYLE.label.line}>
                    {line}
                  </tspan>
                ))}
              </text>
            )}
            <circle className={styles.badge} cx={bx} cy={it.y} r={8.5} />
            <text className={styles.badgeText} x={bx} y={it.y} dy="0.35em" textAnchor="middle">
              {it.n}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export default function SequenceDiagram({ seq, spec }: { seq: Sequence; spec: SequenceSpec }): ReactNode {
  const [active, setActive] = useState<number | null>(null);
  const ids = useDiagramIds(spec.id);
  const layouts = useMemo(() => ({ wide: layoutSequence(seq, spec, "wide"), narrow: layoutSequence(seq, spec, "narrow") }), [seq, spec]);
  const label = (id: string) => seq.lanes.find((l) => l.id === id)?.label ?? id;
  const messages = seq.events.filter((e): e is SequenceMessage => e.kind === "message");
  const notes = messages.map((m, i) => ({
    n: i + 1,
    title: `${label(m.from)} → ${label(m.to)}: ${m.text}`,
    text: spec.explain?.[i + 1],
  }));
  const description = `Participants: ${seq.lanes.map((l) => l.label).join(", ")}. ${seq.events
    .map((e) => (e.kind === "message" ? `${label(e.from)} to ${label(e.to)}: ${e.text}.` : `Note over ${label(e.over)}: ${e.text}.`))
    .join(" ")}`;
  return (
    <DiagramFigure
      id={spec.id}
      ids={ids}
      title={spec.title}
      description={description}
      active={active}
      setActive={setActive}
      notes={notes}
      wide={<SequenceSvg layout={layouts.wide} className={styles.wide} ids={ids} arrow={`${ids.base}-aw`} active={active} />}
      narrow={<SequenceSvg layout={layouts.narrow} className={styles.narrow} ids={ids} arrow={`${ids.base}-an`} active={active} />}
    />
  );
}

/** Whether the spec names exactly the block's participants. */
export function sequenceMatches(seq: Sequence, spec: SequenceSpec): boolean {
  return seq.lanes.length === spec.lanes.length && seq.lanes.every((l) => spec.lanes.some((s) => s.id === l.id));
}
