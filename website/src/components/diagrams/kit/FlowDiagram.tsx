// A flow (or state) drawing: cards on a grid with an uppercase kicker, a title and a
// subtitle; stacks, cylinders, questions and terminals; solid or dashed, curved edges with
// labels and numbered badges; numbered notes below. Wide and narrow layouts are computed
// from the same spec and the same Mermaid block.
import { useMemo, useState, type ReactNode } from "react";
import clsx from "clsx";
import type { Flowchart } from "../flowchart";
import { DiagramFigure, useDiagramIds } from "./Figure";
import { layoutFlow, type FlowLayout, type Mode, type PlacedCard } from "./layout";
import { STYLE } from "./text";
import type { FlowSpec } from "./types";
import styles from "./kit.module.css";

function Card({ c, faded, on }: { c: PlacedCard; faded: boolean; on: boolean }): ReactNode {
  const cx = c.x + c.w / 2;
  const cls = clsx(styles.card, c.accent && styles.accent, styles[`kind_${c.kind}`], faded && styles.faded, on && styles.on);
  if (c.kind === "start" || c.kind === "end") {
    return (
      <g className={cls}>
        {c.kind === "start" ? (
          <circle className={styles.dot} cx={cx} cy={c.y + 9} r={7} />
        ) : (
          <>
            <circle className={styles.ring} cx={cx} cy={c.y + 9} r={8.5} />
            <circle className={styles.dot} cx={cx} cy={c.y + 9} r={4.5} />
          </>
        )}
      </g>
    );
  }
  let y = c.y + 12 + (c.kind === "cylinder" ? 16 : 0);
  const kickerY = y + 9;
  if (c.kicker) y += STYLE.kicker.line + 4;
  const titleY = y + 12.5;
  const subY = titleY + (c.title.length - 1) * STYLE.title.line + 3 + 13;
  return (
    <g className={cls}>
      {c.kind === "stack" &&
        [12, 6].map((o) => <rect key={o} className={styles.stack} x={c.x + o} y={c.y + o} width={c.w} height={c.h} rx={10} />)}
      {c.kind === "cylinder" ? (
        <>
          <path
            className={styles.box}
            d={`M${c.x},${c.y + 9} V${c.y + c.h - 9} A${c.w / 2},9 0 0 0 ${c.x + c.w},${c.y + c.h - 9} V${c.y + 9}`}
          />
          <ellipse className={styles.box} cx={cx} cy={c.y + 9} rx={c.w / 2} ry={9} />
        </>
      ) : (
        <rect
          className={styles.box}
          x={c.x}
          y={c.y}
          width={c.w}
          height={c.h}
          rx={c.kind === "terminal" ? Math.min(c.h / 2, 22) : c.kind === "decision" ? 5 : 10}
        />
      )}
      {c.kicker && (
        <text className={styles.kicker} x={cx + (c.kind === "decision" ? 6 : 0)} y={kickerY} textAnchor="middle">
          {c.kicker}
        </text>
      )}
      {c.kind === "decision" && c.kicker && (
        <path
          className={styles.diamond}
          d={`M${cx + 6 - (c.kicker.length * 6.3) / 2 - 12},${kickerY - 7.5} l4.5,4.5 l-4.5,4.5 l-4.5,-4.5 z`}
        />
      )}
      <text className={styles.title} x={cx} y={titleY} textAnchor="middle">
        {c.title.map((line, i) => (
          <tspan key={i} x={cx} dy={i === 0 ? 0 : STYLE.title.line}>
            {line}
          </tspan>
        ))}
      </text>
      {c.subtitle.length > 0 && (
        <text className={styles.subtitle} x={cx} y={subY} textAnchor="middle">
          {c.subtitle.map((line, i) => (
            <tspan key={i} x={cx} dy={i === 0 ? 0 : STYLE.subtitle.line}>
              {line}
            </tspan>
          ))}
        </text>
      )}
      {c.badge !== undefined && (
        <>
          <circle className={styles.badge} cx={c.x + 2} cy={c.y + 2} r={9} />
          <text className={styles.badgeText} x={c.x + 2} y={c.y + 2} dy="0.35em" textAnchor="middle">
            {c.badge}
          </text>
        </>
      )}
    </g>
  );
}

function FlowSvg({
  layout,
  className,
  ids,
  arrow,
  active,
  setActive,
}: {
  layout: FlowLayout;
  className: string;
  ids: { title: string; desc: string };
  arrow: string;
  active: number | null;
  setActive: (n: number | null) => void;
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
      {layout.groups.map((g) => (
        <g key={g.id} className={styles.group}>
          <rect x={g.x} y={g.y} width={g.w} height={g.h} rx={12} />
          <text x={g.x + 12} y={g.y + 16}>
            {g.label}
          </text>
        </g>
      ))}
      {layout.edges.map((e) => {
        const on = lit && e.badge?.n === active;
        return (
          <g
            key={e.key}
            className={clsx(styles.edge, on && styles.edgeOn, lit && !on && styles.faded)}
            onPointerEnter={(ev) => e.badge && ev.pointerType === "mouse" && setActive(e.badge.n)}
            onPointerLeave={(ev) => e.badge && ev.pointerType === "mouse" && setActive(null)}>
            {e.badge && <path d={e.d} className={styles.hit} />}
            <path
              d={e.d}
              className={clsx(styles.line, e.dashed && styles.dashed)}
              markerEnd={`url(#${arrow}${on ? "On" : ""})`}
              markerStart={e.both ? `url(#${arrow}${on ? "On" : ""})` : undefined}
            />
          </g>
        );
      })}
      {layout.cards.map((c) => (
        <Card key={c.id} c={c} faded={lit && c.badge !== active} on={lit && c.badge === active} />
      ))}
      {layout.edges.map((e) => {
        const on = lit && e.badge?.n === active;
        return (
          <g key={`${e.key}-text`} className={clsx(styles.edgeText, lit && !on && styles.faded, on && styles.edgeOn)}>
            {e.label && (
              <>
                <rect className={styles.labelBox} x={e.label.box.x} y={e.label.box.y} width={e.label.box.w} height={e.label.box.h} rx={4} />
                <text className={styles.label} x={e.label.x} y={e.label.box.y + 12} textAnchor={e.label.anchor}>
                  {e.label.lines.map((line, i) => (
                    <tspan key={i} x={e.label!.x} dy={i === 0 ? 0 : STYLE.label.line}>
                      {line}
                    </tspan>
                  ))}
                </text>
              </>
            )}
            {e.badge && (
              <>
                <circle className={styles.badge} cx={e.badge.x} cy={e.badge.y} r={9} />
                <text className={styles.badgeText} x={e.badge.x} y={e.badge.y} dy="0.35em" textAnchor="middle">
                  {e.badge.n}
                </text>
              </>
            )}
          </g>
        );
      })}
    </svg>
  );
}

/** The drawing in words, for the image's description. */
function describe(graph: Flowchart): string {
  const name = (id: string) => graph.nodes.get(id)?.label || (id === "__start" ? "the start" : id === "__end" ? "the end" : id);
  const nodes = Array.from(graph.nodes.values())
    .filter((n) => n.label)
    .map((n) => n.label)
    .join("; ");
  const edges = graph.edges
    .map((e) => `${name(e.from)} ${e.both ? "and" : "to"} ${name(e.to)}${e.label ? ` (${e.label})` : ""}`)
    .join("; ");
  return `Parts: ${nodes}. Connections: ${edges}.`;
}

export default function FlowDiagram({ graph, spec }: { graph: Flowchart; spec: FlowSpec }): ReactNode {
  const [active, setActive] = useState<number | null>(null);
  const ids = useDiagramIds(spec.id);
  const layouts = useMemo(
    () => ({ wide: layoutFlow(graph, spec, "wide"), narrow: layoutFlow(graph, spec, "narrow") }) as Record<Mode, FlowLayout>,
    [graph, spec],
  );
  return (
    <DiagramFigure
      id={spec.id}
      ids={ids}
      title={spec.title}
      description={describe(graph)}
      active={active}
      setActive={setActive}
      notes={spec.notes}
      wide={<FlowSvg layout={layouts.wide} className={styles.wide} ids={ids} arrow={`${ids.base}-aw`} active={active} setActive={setActive} />}
      narrow={<FlowSvg layout={layouts.narrow} className={styles.narrow} ids={ids} arrow={`${ids.base}-an`} active={active} setActive={setActive} />}
    />
  );
}
