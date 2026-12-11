// A reader for the small part of Mermaid's flowchart syntax that the pages use: a
// direction, subgraphs, nodes with a label and a shape, and edges with an optional
// label, solid or dotted, one-way or both ways. Anything else (styling lines aside)
// makes it return null, and the caller then shows the block as Mermaid draws it,
// so a diagram the site's own drawings do not understand is never drawn wrong.

export type NodeShape = "box" | "round" | "cylinder" | "stadium" | "diamond";

export interface FlowNode {
  id: string;
  label: string;
  shape: NodeShape;
  /** The subgraph the node is first mentioned in, if any. */
  group?: string;
}

export interface FlowGroup {
  id: string;
  label: string;
  /** Node ids in the order they appear in the source. */
  nodes: string[];
}

export interface FlowEdge {
  from: string;
  to: string;
  label?: string;
  /** Dotted edges are the run-time connections of the pages' diagrams. */
  dotted: boolean;
  /** `<-->`: the edge points both ways. */
  both: boolean;
}

export interface Flowchart {
  direction: "TB" | "BT" | "LR" | "RL";
  nodes: Map<string, FlowNode>;
  groups: FlowGroup[];
  edges: FlowEdge[];
  /** The `%% site: <name>` comment of the block, which picks the site's own drawing. */
  site?: string;
}

const SITE_MARKER = /^%%\s*site:\s*([A-Za-z0-9_-]+)\s*$/;

/** The site marker of a Mermaid block, without parsing the rest. */
export function siteMarker(source: string): string | undefined {
  for (const raw of source.split("\n")) {
    const m = SITE_MARKER.exec(raw.trim());
    if (m) return m[1];
  }
  return undefined;
}

// Shapes, in the order they must be tried: the longer brackets first.
const SHAPES: { open: string; close: string; shape: NodeShape }[] = [
  { open: "[(", close: ")]", shape: "cylinder" },
  { open: "([", close: "])", shape: "stadium" },
  { open: "[", close: "]", shape: "box" },
  { open: "(", close: ")", shape: "round" },
  { open: "{", close: "}", shape: "diamond" },
];

const ID = /[A-Za-z_][A-Za-z0-9_]*/y;
// Edge operators: `-->`, `<-->`, `-- text -->`, `-.->`, `<-.->`, `-. text .->`.
const SOLID = /(<)?--(?:\s+(.+?)\s+--)?>/y;
const DOTTED = /(<)?-\.(?:\s+(.+?)\s+\.)?->/y;
const PIPE_LABEL = /\s*\|\s*(?:"([^"]*)"|([^|]*?))\s*\|/y;

function unquote(text: string): string {
  const t = text.trim();
  return t.length >= 2 && t.startsWith('"') && t.endsWith('"') ? t.slice(1, -1) : t;
}

interface NodeRef {
  id: string;
  label?: string;
  shape?: NodeShape;
  next: number;
}

function readNodeRef(line: string, at: number): NodeRef | null {
  ID.lastIndex = at;
  const m = ID.exec(line);
  if (!m) return null;
  let next = at + m[0].length;
  for (const { open, close, shape } of SHAPES) {
    if (!line.startsWith(open, next)) continue;
    const body = next + open.length;
    let end: number;
    if (line[body] === '"') {
      // A quoted label may hold any bracket; it ends at the closing quote.
      const quote = line.indexOf('"', body + 1);
      if (quote < 0 || !line.startsWith(close, quote + 1)) return null;
      end = quote + 1;
    } else {
      end = line.indexOf(close, body);
      if (end < 0) return null;
    }
    return { id: m[0], label: unquote(line.slice(body, end)), shape, next: end + close.length };
  }
  return { id: m[0], next };
}

function skipSpaces(line: string, at: number): number {
  while (at < line.length && /\s/.test(line[at])) at++;
  return at;
}

interface EdgeOp {
  dotted: boolean;
  both: boolean;
  label?: string;
  next: number;
}

function readEdgeOp(line: string, at: number): EdgeOp | null {
  for (const [re, dotted] of [[DOTTED, true], [SOLID, false]] as const) {
    re.lastIndex = at;
    const m = re.exec(line);
    if (!m) continue;
    let next = at + m[0].length;
    let label = m[2] ? unquote(m[2]) : undefined;
    PIPE_LABEL.lastIndex = next;
    const pipe = PIPE_LABEL.exec(line);
    if (pipe) {
      if (label !== undefined) return null;
      label = (pipe[1] ?? pipe[2] ?? "").trim() || undefined;
      next += pipe[0].length;
    }
    return { dotted, both: m[1] === "<", label, next };
  }
  return null;
}

/** Parses a flowchart, or returns null when the source uses syntax this reader does not know. */
export function parseFlowchart(source: string): Flowchart | null {
  const nodes = new Map<string, FlowNode>();
  const groups: FlowGroup[] = [];
  const edges: FlowEdge[] = [];
  let direction: Flowchart["direction"] | undefined;
  let site: string | undefined;
  const open: FlowGroup[] = [];

  const mention = (ref: NodeRef) => {
    const group = open[open.length - 1];
    const known = nodes.get(ref.id);
    if (known) {
      if (ref.label !== undefined) {
        known.label = ref.label;
        known.shape = ref.shape ?? known.shape;
      }
      if (known.group === undefined && group) {
        known.group = group.id;
        group.nodes.push(ref.id);
      }
      return;
    }
    nodes.set(ref.id, { id: ref.id, label: ref.label ?? ref.id, shape: ref.shape ?? "box", group: group?.id });
    group?.nodes.push(ref.id);
  };

  for (const raw of source.split("\n")) {
    const line = raw.trim();
    if (line === "") continue;
    if (line.startsWith("%%")) {
      const m = SITE_MARKER.exec(line);
      if (m) site = m[1];
      continue;
    }
    if (direction === undefined) {
      const m = /^(?:flowchart|graph)\s+(TB|TD|BT|LR|RL)$/.exec(line);
      if (!m) return null;
      direction = m[1] === "TD" ? "TB" : (m[1] as Flowchart["direction"]);
      continue;
    }
    // Styling and interaction lines change nothing the site's drawings use.
    if (/^(classDef|class|style|linkStyle|click|direction)\b/.test(line)) continue;
    if (line === "end") {
      if (!open.pop()) return null;
      continue;
    }
    const sub = /^subgraph\s+(.*)$/.exec(line);
    if (sub) {
      const ref = readNodeRef(sub[1], 0);
      if (!ref || skipSpaces(sub[1], ref.next) !== sub[1].length) return null;
      const group: FlowGroup = { id: ref.id, label: ref.label ?? ref.id, nodes: [] };
      groups.push(group);
      open.push(group);
      continue;
    }
    // A node, or a chain of nodes joined by edges.
    let at = 0;
    const first = readNodeRef(line, at);
    if (!first) return null;
    mention(first);
    let prev = first.id;
    at = skipSpaces(line, first.next);
    while (at < line.length) {
      const op = readEdgeOp(line, at);
      if (!op) return null;
      at = skipSpaces(line, op.next);
      const ref = readNodeRef(line, at);
      if (!ref) return null;
      mention(ref);
      edges.push({ from: prev, to: ref.id, label: op.label, dotted: op.dotted, both: op.both });
      prev = ref.id;
      at = skipSpaces(line, ref.next);
    }
  }
  if (direction === undefined || open.length > 0) return null;
  return { direction, nodes, groups, edges, site };
}

/** Splits a label "name: what it is" into its two parts. */
export function splitLabel(label: string): { name: string; detail?: string } {
  const i = label.indexOf(": ");
  return i < 0 ? { name: label } : { name: label.slice(0, i), detail: label.slice(i + 2) };
}
