// The architecture page's crate graph, drawn from its Mermaid source: the subgraphs
// become horizontal bands, top to bottom, and each crate a card with its name and its
// role. The edges stay out of the way until a crate (or a layer's "uses" chip) is
// hovered, focused or tapped; then its own edges are drawn and the rest is dimmed.
import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import clsx from "clsx";
import { splitLabel, type FlowEdge, type Flowchart } from "./flowchart";
import styles from "./CrateLayers.module.css";

type Selection = { kind: "node"; id: string } | { kind: "layers"; from: string; to: string };
type Role = "focus" | "uses" | "usedBy";
interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

const useIsoLayoutEffect = typeof window === "undefined" ? useEffect : useLayoutEffect;

/** The crate view needs every node inside a subgraph and at least one edge. */
export function acceptsCrateLayers(graph: Flowchart): boolean {
  return graph.groups.length > 0 && graph.edges.length > 0 && Array.from(graph.nodes.values()).every((n) => n.group !== undefined);
}

/** "packages/ (npm)" reads as the layer "packages/" with the note "npm". */
function splitLayer(label: string): { name: string; note?: string } {
  const m = /^(.*?)\s*\(([^)]*)\)$/.exec(label);
  return m ? { name: m[1], note: m[2] } : { name: label };
}

function sameSelection(a: Selection | null, b: Selection | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.kind === "node" && b.kind === "node") return a.id === b.id;
  if (a.kind === "layers" && b.kind === "layers") return a.from === b.from && a.to === b.to;
  return false;
}

interface Drawn {
  key: string;
  d: string;
  role: "uses" | "usedBy";
  dotted: boolean;
  label?: string;
  mid: { x: number; y: number };
}

/** Curves for the highlighted edges, from the measured card boxes. */
function route(list: { edge: FlowEdge; role: "uses" | "usedBy" }[], rects: Map<string, Rect>): Drawn[] {
  type Side = "top" | "bottom";
  interface End {
    node: string;
    side: Side;
    other: number;
    x: number;
  }
  const plans = list.flatMap(({ edge, role }) => {
    const a = rects.get(edge.from);
    const b = rects.get(edge.to);
    if (!a || !b) return [];
    const kind = b.y >= a.y + a.h - 1 ? "down" : b.y + b.h <= a.y + 1 ? "up" : "arch";
    const start: End = { node: edge.from, side: kind === "down" ? "bottom" : "top", other: b.x + b.w / 2, x: 0 };
    const end: End = { node: edge.to, side: kind === "up" ? "bottom" : "top", other: a.x + a.w / 2, x: 0 };
    return [{ edge, role, kind, a, b, start, end }];
  });
  // Spread the ends that share a card's side, so the edges do not all meet in one point.
  const bySide = new Map<string, End[]>();
  for (const p of plans) {
    for (const e of [p.start, p.end]) {
      const k = `${e.node}:${e.side}`;
      bySide.set(k, [...(bySide.get(k) ?? []), e]);
    }
  }
  bySide.forEach((ends, k) => {
    const r = rects.get(k.slice(0, k.lastIndexOf(":")))!;
    ends.sort((p, q) => p.other - q.other);
    ends.forEach((e, i) => {
      e.x = r.x + r.w * (ends.length === 1 ? 0.5 : 0.22 + (0.56 * i) / (ends.length - 1));
    });
  });
  return plans.map(({ edge, role, kind, a, b, start, end }) => {
    const sx = start.x;
    const ex = end.x;
    let sy: number, ey: number, c1y: number, c2y: number;
    if (kind === "down") {
      sy = a.y + a.h;
      ey = b.y - 1;
      const k = Math.max(18, (ey - sy) / 2);
      c1y = sy + k;
      c2y = ey - k;
    } else if (kind === "up") {
      sy = a.y;
      ey = b.y + b.h + 1;
      const k = Math.max(18, (sy - ey) / 2);
      c1y = sy - k;
      c2y = ey + k;
    } else {
      sy = a.y;
      ey = b.y - 1;
      // A low arch over the row, which stays in the gap above the cards.
      const lift = 16 + Math.min(12, Math.abs(ex - sx) * 0.03);
      c1y = sy - lift;
      c2y = ey - lift;
    }
    const mid = { x: (sx + 3 * sx + 3 * ex + ex) / 8, y: (sy + 3 * c1y + 3 * c2y + ey) / 8 };
    return {
      key: `${edge.from}>${edge.to}`,
      d: `M${sx.toFixed(1)},${sy.toFixed(1)} C${sx.toFixed(1)},${c1y.toFixed(1)} ${ex.toFixed(1)},${c2y.toFixed(1)} ${ex.toFixed(1)},${ey.toFixed(1)}`,
      role,
      dotted: edge.dotted,
      label: edge.label,
      mid,
    };
  });
}

function nameList(ids: string[], name: (id: string) => string): string {
  return ids.length === 0 ? "no crate in this picture" : ids.map(name).join(", ");
}

export default function CrateLayers({ graph }: { graph: Flowchart }): ReactNode {
  const markerId = `crate-arrow-${React.useId().replace(/[^A-Za-z0-9_-]/g, "")}`;
  const bodyRef = useRef<HTMLDivElement>(null);
  const cardRefs = useRef(new Map<string, HTMLButtonElement>());
  const [hover, setHover] = useState<Selection | null>(null);
  const [focus, setFocus] = useState<Selection | null>(null);
  const [pinned, setPinned] = useState<Selection | null>(null);
  const [rects, setRects] = useState<Map<string, Rect>>(new Map());
  const [size, setSize] = useState({ w: 0, h: 0 });
  const active = hover ?? focus ?? pinned;

  const crateName = useCallback((id: string) => splitLabel(graph.nodes.get(id)?.label ?? id).name, [graph]);
  const layerOf = useCallback((id: string) => graph.nodes.get(id)?.group ?? "", [graph]);
  const layerName = useCallback(
    (id: string) => splitLayer(graph.groups.find((g) => g.id === id)?.label ?? id).name,
    [graph],
  );

  // What each layer uses: the other layers its crates have an edge to, in band order.
  const layerUses = useMemo(() => {
    const order = graph.groups.map((g) => g.id);
    return new Map(
      graph.groups.map((g) => {
        const to = new Set(graph.edges.filter((e) => layerOf(e.from) === g.id && layerOf(e.to) !== g.id).map((e) => layerOf(e.to)));
        return [g.id, order.filter((id) => to.has(id))];
      }),
    );
  }, [graph, layerOf]);

  // The edges and the roles of the crates for the current selection.
  const { lit, roles } = useMemo(() => {
    const roles = new Map<string, Role>();
    const lit: { edge: FlowEdge; role: "uses" | "usedBy" }[] = [];
    if (active?.kind === "node") {
      roles.set(active.id, "focus");
      for (const edge of graph.edges) {
        if (edge.from === active.id) {
          lit.push({ edge, role: "uses" });
          if (!roles.has(edge.to)) roles.set(edge.to, "uses");
        } else if (edge.to === active.id) {
          lit.push({ edge, role: "usedBy" });
          if (!roles.has(edge.from)) roles.set(edge.from, "usedBy");
        }
      }
    } else if (active?.kind === "layers") {
      for (const edge of graph.edges) {
        if (layerOf(edge.from) === active.from && layerOf(edge.to) === active.to) {
          lit.push({ edge, role: "uses" });
          roles.set(edge.from, "focus");
          if (!roles.has(edge.to)) roles.set(edge.to, "uses");
        }
      }
    }
    return { lit, roles };
  }, [active, graph, layerOf]);

  // Card boxes relative to the diagram, measured while something is selected.
  const measure = useCallback(() => {
    const body = bodyRef.current;
    if (!body) return;
    const base = body.getBoundingClientRect();
    const next = new Map<string, Rect>();
    cardRefs.current.forEach((el, id) => {
      const r = el.getBoundingClientRect();
      next.set(id, { x: r.left - base.left, y: r.top - base.top, w: r.width, h: r.height });
    });
    setRects(next);
    setSize({ w: base.width, h: base.height });
  }, []);
  useIsoLayoutEffect(() => {
    if (active) measure();
  }, [active, measure]);
  useEffect(() => {
    const body = bodyRef.current;
    if (!body || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => measure());
    observer.observe(body);
    return () => observer.disconnect();
  }, [measure]);

  const drawn = useMemo(() => (active ? route(lit, rects) : []), [active, lit, rects]);

  const enter = (sel: Selection) => (e: React.PointerEvent) => {
    if (e.pointerType === "mouse") setHover(sel);
  };
  const leave = (e: React.PointerEvent) => {
    if (e.pointerType === "mouse") setHover(null);
  };
  const onFocus = (sel: Selection) => (e: React.FocusEvent<HTMLElement>) => {
    // A mouse click focuses a button too; only a keyboard focus is a selection of its own.
    if (e.currentTarget.matches(":focus-visible")) setFocus(sel);
  };
  const toggle = (sel: Selection) => () => {
    setPinned((p) => (sameSelection(p, sel) ? null : sel));
    setFocus(null);
  };

  const status = (() => {
    if (active?.kind === "node") {
      const uses = lit.filter((l) => l.role === "uses").map((l) => l.edge.to);
      const usedBy = lit.filter((l) => l.role === "usedBy").map((l) => l.edge.from);
      return (
        <>
          <strong className={styles.mono}>{crateName(active.id)}</strong> ({layerName(layerOf(active.id))}){" "}
          <span className={styles.usesText}>uses</span> {nameList(uses, crateName)};{" "}
          <span className={styles.usedByText}>used by</span> {nameList(usedBy, crateName)}.
        </>
      );
    }
    if (active?.kind === "layers") {
      return (
        <>
          <strong className={styles.mono}>{layerName(active.from)}</strong> <span className={styles.usesText}>uses</span>{" "}
          <strong className={styles.mono}>{layerName(active.to)}</strong> through{" "}
          {lit.map((l) => `${crateName(l.edge.from)} → ${crateName(l.edge.to)}`).join(", ")}.
        </>
      );
    }
    return <>Hover, focus or tap a crate to draw what it uses and what uses it; tap again to let go.</>;
  })();

  return (
    <figure
      className={styles.figure}
      data-diagram="crate-layers"
      aria-label="The crates of the repository by layer, with their dependencies"
      onClick={(e) => {
        if (!(e.target as HTMLElement).closest("button")) setPinned(null);
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          setPinned(null);
          setFocus(null);
        }
      }}>
      <div ref={bodyRef} className={styles.body}>
        <svg className={styles.edges} width={size.w} height={size.h} aria-hidden="true" focusable="false">
          <defs>
            {(["uses", "usedBy"] as const).map((role) => (
              <marker
                key={role}
                id={`${markerId}-${role}`}
                className={styles[`marker_${role}`]}
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                markerUnits="userSpaceOnUse"
                orient="auto-start-reverse">
                <path d="M0,1 L10,5 L0,9 z" />
              </marker>
            ))}
          </defs>
          {drawn.map((d) => (
            <path
              key={d.key}
              d={d.d}
              className={clsx(styles.edge, styles[`edge_${d.role}`], d.dotted && styles.dotted)}
              markerEnd={`url(#${markerId}-${d.role})`}
            />
          ))}
        </svg>
        {/* The same edges, faint, over the cards: an edge that passes behind a card stays traceable. */}
        <svg className={styles.edgesGhost} width={size.w} height={size.h} aria-hidden="true" focusable="false">
          {drawn.map((d) => (
            <path key={d.key} d={d.d} className={clsx(styles.edge, styles[`edge_${d.role}`], d.dotted && styles.dotted)} />
          ))}
        </svg>
        {drawn
          .filter((d) => d.label)
          .map((d) => (
            <span key={d.key} className={clsx(styles.edgeLabel, styles[`edgeLabel_${d.role}`])} style={{ left: d.mid.x, top: d.mid.y }}>
              {d.label}
            </span>
          ))}
        {graph.groups.map((group) => {
          const layer = splitLayer(group.label);
          const uses = layerUses.get(group.id) ?? [];
          return (
            <section key={group.id} className={styles.band} aria-label={`Layer ${group.label}`}>
              <header className={styles.bandHead}>
                <span className={styles.layerName}>{layer.name}</span>
                {layer.note && <span className={styles.layerNote}>{layer.note}</span>}
                {uses.length > 0 && (
                  <span className={styles.layerUses}>
                    <span className={styles.layerUsesWord}>uses</span>
                    {uses.map((to) => {
                      const sel: Selection = { kind: "layers", from: group.id, to };
                      const on = active?.kind === "layers" && active.from === group.id && active.to === to;
                      return (
                        <button
                          key={to}
                          type="button"
                          data-layers={`${group.id}>${to}`}
                          className={clsx(styles.chip, on && styles.chipOn)}
                          aria-pressed={sameSelection(pinned, sel)}
                          aria-label={`${layer.name} uses ${layerName(to)}: show the edges`}
                          onPointerEnter={enter(sel)}
                          onPointerLeave={leave}
                          onFocus={onFocus(sel)}
                          onBlur={() => setFocus(null)}
                          onClick={toggle(sel)}>
                          {layerName(to)}
                        </button>
                      );
                    })}
                  </span>
                )}
              </header>
              <div className={styles.cards}>
                {group.nodes.map((id) => {
                  const { name, detail } = splitLabel(graph.nodes.get(id)!.label);
                  const role = roles.get(id);
                  const sel: Selection = { kind: "node", id };
                  const uses = graph.edges.filter((e) => e.from === id).length;
                  const usedBy = graph.edges.filter((e) => e.to === id).length;
                  return (
                    <button
                      key={id}
                      ref={(el) => {
                        if (el) cardRefs.current.set(id, el);
                        else cardRefs.current.delete(id);
                      }}
                      type="button"
                      data-node={id}
                      className={clsx(styles.card, role && styles[`card_${role}`], active && !role && styles.dimmed)}
                      aria-pressed={sameSelection(pinned, sel)}
                      aria-label={`${name}${detail ? `, ${detail}` : ""}. Uses ${uses}, used by ${usedBy}.`}
                      onPointerEnter={enter(sel)}
                      onPointerLeave={leave}
                      onFocus={onFocus(sel)}
                      onBlur={() => setFocus(null)}
                      onClick={toggle(sel)}>
                      <span className={styles.crate}>{name}</span>
                      {detail && <span className={styles.role}>{detail}</span>}
                    </button>
                  );
                })}
              </div>
            </section>
          );
        })}
      </div>
      <figcaption className={styles.caption}>
        <span className={styles.legend} aria-hidden="true">
          <span className={styles.key}>
            <svg width="22" height="8">
              <line x1="1" y1="4" x2="21" y2="4" className={styles.edge_uses} />
            </svg>
            uses
          </span>
          <span className={styles.key}>
            <svg width="22" height="8">
              <line x1="1" y1="4" x2="21" y2="4" className={styles.edge_usedBy} />
            </svg>
            used by
          </span>
          <span className={styles.key}>
            <svg width="22" height="8">
              <line x1="1" y1="4" x2="21" y2="4" className={clsx(styles.edge_neutral, styles.dotted)} />
            </svg>
            connected at run time
          </span>
        </span>
        <span className={styles.status} aria-live="polite">
          {status}
        </span>
      </figcaption>
      <div className={styles.srOnly}>
        <p>Every dependency, by crate. Dotted ones are connections made at run time.</p>
        <ul>
          {graph.groups.flatMap((g) =>
            g.nodes.map((id) => {
              const out = graph.edges.filter((e) => e.from === id);
              return (
                <li key={id}>
                  {crateName(id)} ({layerName(g.id)}):{" "}
                  {out.length === 0
                    ? "no dependencies in this picture"
                    : out.map((e) => `${crateName(e.to)}${e.dotted ? ` (${e.label ?? "run time"})` : ""}`).join(", ")}
                </li>
              );
            }),
          )}
        </ul>
      </div>
    </figure>
  );
}
