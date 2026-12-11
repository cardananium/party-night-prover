// The layout of a flow drawing: cards placed on a grid, sized to their wrapped text, and
// edges routed between them as curves (direct), rounded paths through grid gaps (`via`) or
// loops through a lane on the right (back edges). Pure functions of the spec and the parsed
// Mermaid block, so the wide and the narrow drawing are both computed on the server.
import type { Flowchart, FlowNode } from "../flowchart";
import { STATE_END, STATE_START } from "./sources";
import { STYLE, charsFor, splitTitle, widthOf, wrap } from "./text";
import type { CardKind, CardSpec, EdgeSpec, FlowSpec, GridPoint, Side } from "./types";

export type Mode = "wide" | "narrow";

const GEOMETRY = {
  wide: { width: 760, pad: 14, gapX: 34, gapY: 58, labelChars: 26 },
  narrow: { width: 360, pad: 8, gapX: 18, gapY: 50, labelChars: 18 },
} as const;
const LANE = 44;
const GROUP_HEAD = 26;

export interface PlacedCard {
  id: string;
  kind: CardKind;
  x: number;
  y: number;
  w: number;
  h: number;
  kicker?: string;
  title: string[];
  subtitle: string[];
  accent: boolean;
  badge?: number;
  row: number;
  col: number;
}

export interface RoutedEdge {
  key: string;
  d: string;
  dashed: boolean;
  both: boolean;
  badge?: { n: number; x: number; y: number };
  label?: { lines: string[]; x: number; y: number; anchor: "start" | "middle" | "end"; box: { x: number; y: number; w: number; h: number } };
  from: string;
  to: string;
}

export interface PlacedGroup {
  id: string;
  label: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface FlowLayout {
  width: number;
  height: number;
  cards: PlacedCard[];
  edges: RoutedEdge[];
  groups: PlacedGroup[];
}

function kindOf(node: FlowNode, spec: CardSpec): CardKind {
  if (spec.kind) return spec.kind;
  if (node.id === STATE_START) return "start";
  if (node.id === STATE_END) return "end";
  switch (node.shape) {
    case "cylinder":
      return "cylinder";
    case "diamond":
      return "decision";
    case "stadium":
      return "terminal";
    default:
      return "box";
  }
}

/** Whether the spec places exactly the block's nodes; otherwise the page shows Mermaid. */
export function specMatches(graph: Flowchart, spec: FlowSpec): boolean {
  const ids = new Set(spec.cards.map((c) => c.id));
  return ids.size === spec.cards.length && ids.size === graph.nodes.size && Array.from(ids).every((id) => graph.nodes.has(id));
}

export function layoutFlow(graph: Flowchart, spec: FlowSpec, mode: Mode): FlowLayout {
  const base = GEOMETRY[mode];
  const g = { ...base, gapX: (mode === "wide" ? spec.gapX : spec.narrowGapX) ?? base.gapX };
  const cols = mode === "wide" ? spec.cols : spec.narrowCols ?? 1;
  const hasGroups = (spec.groups?.length ?? 0) > 0;
  const gapY = g.gapY + (hasGroups ? GROUP_HEAD : 0);

  // Positions on this mode's grid.
  const ordered = [...spec.cards].sort((a, b) => a.at[1] - b.at[1] || a.at[0] - b.at[0]);
  const place = new Map<string, { col: number; row: number; span: number }>();
  ordered.forEach((c, i) => {
    if (mode === "wide") place.set(c.id, { col: c.at[0], row: c.at[1], span: c.span ?? 1 });
    else if (c.narrow) place.set(c.id, { col: c.narrow[0], row: c.narrow[1], span: c.narrowSpan ?? 1 });
    else place.set(c.id, { col: 0, row: i, span: cols });
  });

  // A lane on the right for edges that loop back up.
  const edgeSpecOf = (from: string, to: string): EdgeSpec => spec.edges?.[`${from}>${to}`] ?? {};
  const sidesOf = (e: { from: string; to: string }): { from?: Side; to?: Side } => {
    const s = edgeSpecOf(e.from, e.to);
    return mode === "wide" ? { from: s.from, to: s.to } : { from: s.narrowFrom ?? s.from, to: s.narrowTo ?? s.to };
  };
  const viaOf = (e: { from: string; to: string }): GridPoint[] | undefined => {
    const s = edgeSpecOf(e.from, e.to);
    return mode === "wide" ? s.via : s.narrowVia;
  };
  const backEdge = (e: { from: string; to: string }) => {
    const a = place.get(e.from)!;
    const b = place.get(e.to)!;
    const sides = sidesOf(e);
    if (sides.from || sides.to || viaOf(e)) return sides.from === "right" && sides.to === "right";
    return b.row < a.row;
  };
  const lane = graph.edges.some(backEdge) ? LANE : 0;

  const inner = g.width - 2 * g.pad - lane;
  const colW = (inner - (cols - 1) * g.gapX) / cols;
  const cellX = (c: number) => g.pad + c * (colW + g.gapX);

  // Cards, sized to their text.
  const cards: PlacedCard[] = spec.cards.map((c) => {
    const node = graph.nodes.get(c.id)!;
    const p = place.get(c.id)!;
    const kind = kindOf(node, c);
    const cellW = p.span * colW + (p.span - 1) * g.gapX;
    if (kind === "start" || kind === "end") {
      return { id: c.id, kind, x: cellX(p.col) + cellW / 2 - 9, y: 0, w: 18, h: 18, title: [], subtitle: [], accent: false, row: p.row, col: p.col, badge: c.badge };
    }
    const w = kind === "stack" ? cellW - 12 : cellW;
    const innerW = w - 24 - (kind === "decision" ? 4 : 0);
    const { title, subtitle } = splitTitle(node.label, c.titleWords);
    const titleLines = wrap(title, charsFor(innerW, "title"));
    const subLines = subtitle ? wrap(subtitle, charsFor(innerW, "subtitle")) : [];
    const kicker = c.kicker ?? (kind === "decision" ? "question" : undefined);
    let h = 12 + (kicker ? STYLE.kicker.line + 4 : 0) + titleLines.length * STYLE.title.line + (subLines.length ? 3 + subLines.length * STYLE.subtitle.line : 0) + 10;
    if (kind === "cylinder") h += 16;
    h = Math.max(h, 40);
    return {
      id: c.id,
      kind,
      x: cellX(p.col),
      y: 0,
      w,
      h,
      kicker,
      title: titleLines,
      subtitle: subLines,
      accent: c.accent ?? false,
      badge: c.badge,
      row: p.row,
      col: p.col,
    };
  });
  const byId = new Map(cards.map((c) => [c.id, c]));

  // Rows: each as tall as its tallest card, cards centred in it.
  const rows = Math.max(...cards.map((c) => c.row)) + 1;
  const rowH = Array.from({ length: rows }, (_, r) => Math.max(18, ...cards.filter((c) => c.row === r).map((c) => c.h)));
  const top = g.pad + (hasGroups ? GROUP_HEAD : 0) + 4;
  const rowY: number[] = [];
  rowH.forEach((h, r) => rowY.push(r === 0 ? top : rowY[r - 1] + rowH[r - 1] + gapY));
  for (const c of cards) {
    c.y = rowY[c.row] + (rowH[c.row] - c.h) / 2;
    const p = place.get(c.id)!;
    if (c.kind !== "start" && c.kind !== "end") {
      const cellW = p.span * colW + (p.span - 1) * g.gapX;
      c.x = cellX(p.col) + (cellW - (c.kind === "stack" ? c.w + 12 : c.w)) / 2;
    }
  }
  const height = rowY[rows - 1] + rowH[rows - 1] + g.pad + 4;

  // Grid points to pixels; halves are the gaps between cells.
  const gx = (c: number) => {
    const i = Math.floor(c);
    const f = c - i;
    return f === 0 ? cellX(i) + colW / 2 : f === 0.5 ? cellX(i) + colW + g.gapX / 2 : cellX(i) + colW / 2 + f * (colW + g.gapX);
  };
  const gy = (r: number) => {
    const i = Math.floor(r);
    const f = r - i;
    if (i < 0) return top - gapY / 2;
    if (i >= rows) return rowY[rows - 1] + rowH[rows - 1] + gapY / 2;
    return f === 0 ? rowY[i] + rowH[i] / 2 : f === 0.5 ? rowY[i] + rowH[i] + gapY / 2 : rowY[i] + rowH[i] / 2 + f * (rowH[i] + gapY);
  };

  // Groups: regions around their members.
  const groups: PlacedGroup[] = (spec.groups ?? []).flatMap((id) => {
    const grp = graph.groups.find((x) => x.id === id);
    const members = grp ? cards.filter((c) => grp.nodes.includes(c.id)) : [];
    if (!grp || members.length === 0) return [];
    const x0 = Math.min(...members.map((c) => c.x)) - 10;
    const y0 = Math.min(...members.map((c) => c.y)) - GROUP_HEAD;
    const x1 = Math.max(...members.map((c) => c.x + c.w + (c.kind === "stack" ? 12 : 0))) + 10;
    const y1 = Math.max(...members.map((c) => c.y + c.h)) + 10;
    return [{ id, label: grp.label, x: x0, y: y0, w: x1 - x0, h: y1 - y0 }];
  });

  // Edge ends: the side each edge leaves and enters by.
  interface End {
    edge: number;
    card: PlacedCard;
    side: Side;
    toward: { x: number; y: number };
    pos: { x: number; y: number };
  }
  const centre = (c: PlacedCard) => ({ x: c.x + c.w / 2, y: c.y + c.h / 2 });
  const sideToward = (c: PlacedCard, p: { x: number; y: number }): Side => {
    const o = centre(c);
    const dx = p.x - o.x;
    const dy = p.y - o.y;
    if (Math.abs(dy) * (c.w / c.h) * 0.5 >= Math.abs(dx) || (p.x >= c.x && p.x <= c.x + c.w)) return dy >= 0 ? "bottom" : "top";
    return dx >= 0 ? "right" : "left";
  };
  const blocked = (a: PlacedCard, b: PlacedCard) => {
    const lo = Math.min(a.row, b.row);
    const hi = Math.max(a.row, b.row);
    const x0 = Math.min(centre(a).x, centre(b).x) - 4;
    const x1 = Math.max(centre(a).x, centre(b).x) + 4;
    return cards.some((c) => c.row > lo && c.row < hi && c.x < x1 && c.x + c.w > x0);
  };

  const plans = graph.edges.map((e, i) => {
    const a = byId.get(e.from)!;
    const b = byId.get(e.to)!;
    const via = (viaOf(e) ?? []).map(([c, r]) => ({ x: gx(c), y: gy(r) }));
    const sides = sidesOf(e);
    let fromSide: Side;
    let toSide: Side;
    let loop = false;
    if (via.length > 0) {
      fromSide = sides.from ?? sideToward(a, via[0]);
      toSide = sides.to ?? sideToward(b, via[via.length - 1]);
    } else if (sides.from || sides.to) {
      fromSide = sides.from ?? sideToward(a, centre(b));
      toSide = sides.to ?? sideToward(b, centre(a));
      loop = fromSide === "right" && toSide === "right";
    } else if (b.row > a.row && !blocked(a, b)) {
      fromSide = "bottom";
      toSide = "top";
    } else if (b.row < a.row || blocked(a, b)) {
      fromSide = "right";
      toSide = "right";
      loop = true;
    } else if (centre(b).x >= centre(a).x) {
      fromSide = "right";
      toSide = "left";
    } else {
      fromSide = "left";
      toSide = "right";
    }
    return { e, i, a, b, via, fromSide, toSide, loop };
  });

  // Spread the ends that share a side, ordered by where their other end is.
  const ends: End[] = [];
  for (const p of plans) {
    const first = p.via[0] ?? centre(p.b);
    const last = p.via[p.via.length - 1] ?? centre(p.a);
    ends.push({ edge: p.i, card: p.a, side: p.fromSide, toward: first, pos: { x: 0, y: 0 } });
    ends.push({ edge: p.i, card: p.b, side: p.toSide, toward: last, pos: { x: 0, y: 0 } });
  }
  const bySide = new Map<string, End[]>();
  for (const end of ends) {
    const k = `${end.card.id}:${end.side}`;
    bySide.set(k, [...(bySide.get(k) ?? []), end]);
  }
  bySide.forEach((list) => {
    const c = list[0].card;
    const vertical = list[0].side === "top" || list[0].side === "bottom";
    list.sort((p, q) => (vertical ? p.toward.x - q.toward.x : p.toward.y - q.toward.y));
    const n = list.length;
    list.forEach((end, i) => {
      const round = c.kind === "start" || c.kind === "end";
      const step = round ? 0 : vertical ? Math.min(30, (c.w * 0.6) / n) : Math.min(14, (c.h * 0.6) / n);
      const off = (i - (n - 1) / 2) * step;
      const o = centre(c);
      switch (end.side) {
        case "top":
          end.pos = { x: o.x + off, y: c.y };
          break;
        case "bottom":
          end.pos = { x: o.x + off, y: c.y + c.h + (c.kind === "stack" ? 12 : 0) };
          break;
        case "left":
          end.pos = { x: c.x, y: o.y + off };
          break;
        case "right":
          end.pos = { x: c.x + c.w + (c.kind === "stack" ? 12 : 0), y: o.y + off };
          break;
      }
    });
  });

  const normal = (side: Side) =>
    side === "top" ? { x: 0, y: -1 } : side === "bottom" ? { x: 0, y: 1 } : side === "left" ? { x: -1, y: 0 } : { x: 1, y: 0 };

  let loops = 0;
  const edges: RoutedEdge[] = plans.map((p) => {
    // Ends were pushed in pairs: the edge's start, then its end.
    const s = ends[2 * p.i].pos;
    const t = ends[2 * p.i + 1].pos;
    const es = edgeSpecOf(p.e.from, p.e.to);
    let d: string;
    let at: (t: number) => { x: number; y: number };
    let tangent: "h" | "v";
    if (p.via.length > 0) {
      const pts = orthogonal([s, ...p.via, t], p.fromSide, p.toSide);
      d = rounded(pts);
      at = (u) => along(pts, u);
      tangent = Math.abs(pts[1].x - pts[0].x) > Math.abs(pts[1].y - pts[0].y) ? "h" : "v";
    } else if (p.loop) {
      const reach = Math.max(s.x, t.x) + 22 + (loops++ % 3) * 10;
      const pts = [s, { x: reach, y: s.y }, { x: reach, y: t.y }, t];
      d = rounded(pts, 14);
      at = (u) => (u === 0.5 ? { x: reach, y: (s.y + t.y) / 2 } : along(pts, u));
      tangent = "v";
    } else {
      const ns = normal(p.fromSide);
      const nt = normal(p.toSide);
      const dx = Math.abs(t.x - s.x);
      const dy = Math.abs(t.y - s.y);
      const ks = Math.max(18, (ns.y !== 0 ? dy : dx) / 2);
      const kt = Math.max(18, (nt.y !== 0 ? dy : dx) / 2);
      const c1 = { x: s.x + ns.x * ks, y: s.y + ns.y * ks };
      const c2 = { x: t.x + nt.x * kt, y: t.y + nt.y * kt };
      const straight = (ns.y !== 0 && Math.abs(s.x - t.x) < 1) || (ns.x !== 0 && Math.abs(s.y - t.y) < 1);
      d = straight ? `M${f(s.x)},${f(s.y)} L${f(t.x)},${f(t.y)}` : `M${f(s.x)},${f(s.y)} C${f(c1.x)},${f(c1.y)} ${f(c2.x)},${f(c2.y)} ${f(t.x)},${f(t.y)}`;
      at = (u) => {
        if (straight) return { x: s.x + (t.x - s.x) * u, y: s.y + (t.y - s.y) * u };
        const v = 1 - u;
        return {
          x: v * v * v * s.x + 3 * v * v * u * c1.x + 3 * v * u * u * c2.x + u * u * u * t.x,
          y: v * v * v * s.y + 3 * v * v * u * c1.y + 3 * v * u * u * c2.y + u * u * u * t.y,
        };
      };
      tangent = ns.y !== 0 ? "v" : "h";
    }
    const mid = at(es.labelAt ?? 0.5);
    const badgePoint = at(es.badgeAt ?? 0.5);
    const badge = es.badge !== undefined ? { n: es.badge, x: badgePoint.x, y: badgePoint.y } : undefined;
    const showLabels = mode === "wide" || spec.narrowLabels !== false;
    const where = (mode === "wide" ? es.label : es.narrowLabel ?? es.label) ?? (tangent === "v" ? "right" : "above");
    let label: RoutedEdge["label"];
    if (p.e.label && showLabels && where !== "none") {
      const lines = wrap(p.e.label, g.labelChars);
      const w = Math.max(...lines.map((l) => widthOf(l, "label"))) + 10;
      const h = lines.length * STYLE.label.line + 5;
      const off = badge && Math.hypot(badgePoint.x - mid.x, badgePoint.y - mid.y) < 12 ? 13 : 6;
      let x = mid.x;
      let y = mid.y;
      let anchor: "start" | "middle" | "end" = "middle";
      if (where === "right") {
        x = mid.x + off + 3;
        anchor = "start";
      } else if (where === "left") {
        x = mid.x - off - 3;
        anchor = "end";
      } else if (where === "above") y = mid.y - off - h / 2 - 2;
      else y = mid.y + off + h / 2 + 2;
      const bx = anchor === "start" ? x - 5 : anchor === "end" ? x - w + 5 : x - w / 2;
      label = { lines, x, y, anchor, box: { x: bx, y: y - h / 2, w, h } };
    }
    return { key: `${p.e.from}>${p.e.to}`, d, dashed: p.e.dotted, both: p.e.both, badge, label, from: p.e.from, to: p.e.to };
  });

  return { width: g.width, height, cards, edges, groups };
}

const f = (n: number) => n.toFixed(1);

/** Points joined by horizontal and vertical segments, leaving and entering along the sides' normals. */
function orthogonal(points: { x: number; y: number }[], from: Side, to: Side): { x: number; y: number }[] {
  const out = [points[0]];
  let vertical = from === "top" || from === "bottom";
  for (let i = 1; i < points.length; i++) {
    const a = out[out.length - 1];
    const b = points[i];
    const last = i === points.length - 1;
    if (Math.abs(a.x - b.x) > 0.5 && Math.abs(a.y - b.y) > 0.5) {
      const endVertical = to === "top" || to === "bottom";
      const goVertical = last ? !endVertical : vertical;
      out.push(goVertical ? { x: a.x, y: b.y } : { x: b.x, y: a.y });
      vertical = !goVertical;
    } else {
      vertical = Math.abs(a.x - b.x) <= 0.5;
    }
    out.push(b);
  }
  return out;
}

/** A path through the points with rounded corners. */
function rounded(points: { x: number; y: number }[], radius = 12): string {
  let d = `M${f(points[0].x)},${f(points[0].y)}`;
  for (let i = 1; i < points.length - 1; i++) {
    const p = points[i - 1];
    const c = points[i];
    const n = points[i + 1];
    const l1 = Math.hypot(c.x - p.x, c.y - p.y);
    const l2 = Math.hypot(n.x - c.x, n.y - c.y);
    const r = Math.min(radius, l1 / 2, l2 / 2);
    const a = { x: c.x - ((c.x - p.x) / (l1 || 1)) * r, y: c.y - ((c.y - p.y) / (l1 || 1)) * r };
    const b = { x: c.x + ((n.x - c.x) / (l2 || 1)) * r, y: c.y + ((n.y - c.y) / (l2 || 1)) * r };
    d += ` L${f(a.x)},${f(a.y)} Q${f(c.x)},${f(c.y)} ${f(b.x)},${f(b.y)}`;
  }
  const last = points[points.length - 1];
  return `${d} L${f(last.x)},${f(last.y)}`;
}

/** The point a fraction of the way along a polyline. */
function along(points: { x: number; y: number }[], u: number): { x: number; y: number } {
  const lengths = points.slice(1).map((p, i) => Math.hypot(p.x - points[i].x, p.y - points[i].y));
  let rest = lengths.reduce((a, b) => a + b, 0) * u;
  for (let i = 0; i < lengths.length; i++) {
    if (rest <= lengths[i]) {
      const t = rest / (lengths[i] || 1);
      return { x: points[i].x + (points[i + 1].x - points[i].x) * t, y: points[i].y + (points[i + 1].y - points[i].y) * t };
    }
    rest -= lengths[i];
  }
  return points[points.length - 1];
}
