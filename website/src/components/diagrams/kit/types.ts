// The specs of the site's own drawings of the pages' Mermaid diagrams. A spec says where
// each card sits, what kind of card it is, which cards and edges carry a numbered badge,
// and the numbered notes under the drawing, taken from the page's own text. The labels
// themselves (titles, subtitles, edge labels, messages) are read from the block's Mermaid
// source, so the drawing says what the page says; a spec that no longer matches its block
// (a node added or removed) makes the page fall back to Mermaid.

/** A position on the drawing's grid: column, row. Halves name the gaps between cells. */
export type GridPoint = [number, number];

export type CardKind = "box" | "stack" | "cylinder" | "decision" | "terminal" | "start" | "end";

export interface CardSpec {
  /** The node's id in the Mermaid block. */
  id: string;
  /** Column and row on the wide grid; `span` columns wide. */
  at: GridPoint;
  span?: number;
  /** Column and row on the narrow grid (phones); without it the card stacks in order. */
  narrow?: GridPoint;
  narrowSpan?: number;
  /** Defaults from the Mermaid shape: [( )] cylinder, { } decision, ([ ]) terminal. */
  kind?: CardKind;
  /** A short uppercase line above the title: what kind of thing the card is. */
  kicker?: string;
  /**
   * Where the Mermaid label is split into a title and a subtitle, when "title: subtitle"
   * is not the split: the title is the label's first `titleWords` words.
   */
  titleWords?: number;
  /** The card the drawing is about: drawn with the accent border. */
  accent?: boolean;
  /** A numbered badge on the card, tied to the note of that number. */
  badge?: number;
}

export type Side = "top" | "bottom" | "left" | "right";

export interface EdgeSpec {
  /** A numbered badge on the edge, tied to the note of that number. */
  badge?: number;
  /** Grid points the edge passes through (halves are the gaps), on the wide grid. */
  via?: GridPoint[];
  narrowVia?: GridPoint[];
  /** Force the sides the edge leaves and enters by. */
  from?: Side;
  to?: Side;
  narrowFrom?: Side;
  narrowTo?: Side;
  /** Where the edge's label sits relative to its anchor point. */
  label?: "above" | "below" | "left" | "right" | "none";
  narrowLabel?: "above" | "below" | "left" | "right" | "none";
  /** How far along the edge (0 to 1) its label and its badge sit; the middle by default. */
  labelAt?: number;
  badgeAt?: number;
}

export interface Note {
  n: number;
  title: string;
  text: string;
}

export interface FlowSpec {
  kind: "flow";
  id: string;
  /** The drawing's accessible name. */
  title: string;
  cols: number;
  narrowCols?: number;
  /** The gap between columns, wider where horizontal edges carry labels. */
  gapX?: number;
  narrowGapX?: number;
  cards: CardSpec[];
  /** Presentation of edges, by "from>to" (Mermaid ids). Edges not listed are drawn plainly. */
  edges?: Record<string, EdgeSpec>;
  /** Subgraphs drawn as labelled regions, by Mermaid subgraph id. */
  groups?: string[];
  /** Hide edge labels on phones (the badges and notes carry them). */
  narrowLabels?: boolean;
  notes: Note[];
}

export interface LaneSpec {
  /** The participant's id in the Mermaid block. */
  id: string;
  kicker?: string;
  accent?: boolean;
}

export interface SequenceSpec {
  kind: "sequence";
  id: string;
  title: string;
  lanes: LaneSpec[];
  /** One line from the page per message, by the message's number (1 = the first). */
  explain?: Record<number, string>;
}

export interface LanesSpec {
  kind: "lanes";
  id: string;
  title: string;
  /** What the horizontal axis stands for, said under the lanes: "time", "rows of a column". */
  axis: string;
  /** Numbered badges on bars, by the task id in the Mermaid block. */
  badges?: Record<string, number>;
  notes: Note[];
}

export type DiagramSpec = FlowSpec | SequenceSpec | LanesSpec;
