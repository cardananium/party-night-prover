// Readers for the Mermaid diagram types the kit draws besides flowcharts: state diagrams
// (as a flowchart with a start and an end node), sequence diagrams and Gantt charts (as
// lanes of bars). Like the flowchart reader, each returns null on syntax it does not know,
// and the page then shows Mermaid.
import type { FlowEdge, FlowNode, Flowchart } from "../flowchart";

export const STATE_START = "__start";
export const STATE_END = "__end";

/** A state diagram as a flowchart: states are nodes, `[*]` is a start or an end node. */
export function parseState(source: string): Flowchart | null {
  const nodes = new Map<string, FlowNode>();
  const edges: FlowEdge[] = [];
  let header = false;
  const node = (raw: string, side: "from" | "to"): string => {
    const id = raw === "[*]" ? (side === "from" ? STATE_START : STATE_END) : raw;
    if (!nodes.has(id)) nodes.set(id, { id, label: raw === "[*]" ? "" : raw, shape: "round" });
    return id;
  };
  for (const raw of source.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("%%")) continue;
    if (!header) {
      if (!/^stateDiagram(-v2)?$/.test(line)) return null;
      header = true;
      continue;
    }
    if (/^direction\s/.test(line)) continue;
    const m = /^(\[\*\]|[A-Za-z_][A-Za-z0-9_]*)\s*-->\s*(\[\*\]|[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*(.+))?$/.exec(line);
    if (!m) return null;
    edges.push({ from: node(m[1], "from"), to: node(m[2], "to"), label: m[3]?.trim(), dotted: false, both: false });
  }
  return header ? { direction: "TB", nodes, groups: [], edges } : null;
}

export interface SequenceMessage {
  kind: "message";
  from: string;
  to: string;
  text: string;
  /** `-->>`: a reply, drawn dashed. */
  reply: boolean;
  loop?: number;
}

export interface SequenceNote {
  kind: "note";
  over: string;
  text: string;
  loop?: number;
}

export interface Sequence {
  lanes: { id: string; label: string }[];
  events: (SequenceMessage | SequenceNote)[];
  loops: string[];
}

export function parseSequence(source: string): Sequence | null {
  const lanes: { id: string; label: string }[] = [];
  const events: (SequenceMessage | SequenceNote)[] = [];
  const loops: string[] = [];
  let header = false;
  let open: number | undefined;
  const lane = (id: string) => {
    if (!lanes.some((l) => l.id === id)) lanes.push({ id, label: id });
  };
  for (const raw of source.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("%%") || line === "autonumber") continue;
    if (!header) {
      if (line !== "sequenceDiagram") return null;
      header = true;
      continue;
    }
    let m = /^(?:participant|actor)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+as\s+(.+))?$/.exec(line);
    if (m) {
      if (lanes.some((l) => l.id === m![1])) return null;
      lanes.push({ id: m[1], label: (m[2] ?? m[1]).trim() });
      continue;
    }
    m = /^([A-Za-z_][A-Za-z0-9_]*)\s*(-->>|->>)\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$/.exec(line);
    if (m) {
      lane(m[1]);
      lane(m[3]);
      events.push({ kind: "message", from: m[1], to: m[3], text: m[4].trim(), reply: m[2] === "-->>", loop: open });
      continue;
    }
    m = /^Note\s+over\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$/i.exec(line);
    if (m) {
      lane(m[1]);
      events.push({ kind: "note", over: m[1], text: m[2].trim(), loop: open });
      continue;
    }
    m = /^loop\s+(.+)$/.exec(line);
    if (m) {
      if (open !== undefined) return null;
      loops.push(m[1].trim());
      open = loops.length - 1;
      continue;
    }
    if (line === "end") {
      if (open === undefined) return null;
      open = undefined;
      continue;
    }
    return null;
  }
  return header && open === undefined ? { lanes, events, loops } : null;
}

export type GanttTone = "plain" | "active" | "idle";

export interface GanttTask {
  id?: string;
  label: string;
  /** Positions on the axis, in the block's own units. */
  start: number;
  end: number;
  /** `active` is the part the drawing is about, `done` a wait or an idle stretch. */
  tone: GanttTone;
}

export interface GanttLane {
  /** The lane's name; "Group / Lane" names a lane that belongs to a group of lanes. */
  group?: string;
  name: string;
  tasks: GanttTask[];
}

export interface Gantt {
  lanes: GanttLane[];
}

/**
 * A Gantt chart as lanes of bars: each `section` is one lane, whose tasks do not overlap.
 * The chart's units are arbitrary: `dateFormat x`, a start as an integer, a length in `ms`
 * or `after <id>`. A section named "Group / Lane" puts the lane in a group of lanes.
 */
export function parseGantt(source: string): Gantt | null {
  const lanes: GanttLane[] = [];
  const ends = new Map<string, number>();
  let header = false;
  for (const raw of source.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("%%")) continue;
    if (!header) {
      if (line !== "gantt") return null;
      header = true;
      continue;
    }
    if (/^(dateFormat|axisFormat|tickInterval|title|excludes|todayMarker)(\s|$)/.test(line)) continue;
    let m = /^section\s+(.+)$/.exec(line);
    if (m) {
      const parts = m[1].split(" / ").map((x) => x.trim());
      if (parts.length > 2 || parts.some((x) => x === "")) return null;
      lanes.push({ group: parts.length === 2 ? parts[0] : undefined, name: parts[parts.length - 1], tasks: [] });
      continue;
    }
    m = /^([^:]+?)\s*:\s*(.+)$/.exec(line);
    const lane = lanes[lanes.length - 1];
    if (!m || !lane) return null;
    const meta = m[2].split(",").map((x) => x.trim());
    let tone: GanttTone = "plain";
    if (meta[0] === "active" || meta[0] === "done") tone = meta.shift() === "done" ? "idle" : "active";
    if (meta.length !== 3 && meta.length !== 2) return null;
    const id = meta.length === 3 ? meta[0] : undefined;
    const [startText, lengthText] = meta.slice(-2);
    const after = /^after\s+([A-Za-z_][A-Za-z0-9_]*)$/.exec(startText);
    const start = after ? ends.get(after[1]) : /^\d+$/.test(startText) ? Number(startText) : undefined;
    const length = /^(\d+)ms$/.exec(lengthText);
    if (start === undefined || !length || Number(length[1]) === 0) return null;
    if (id !== undefined && (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(id) || ends.has(id))) return null;
    const end = start + Number(length[1]);
    if (lane.tasks.some((t) => start < t.end && end > t.start)) return null;
    if (id !== undefined) ends.set(id, end);
    lane.tasks.push({ id, label: m[1].trim(), start, end, tone });
  }
  return header && lanes.length > 0 && lanes.every((l) => l.tasks.length > 0) ? { lanes } : null;
}
