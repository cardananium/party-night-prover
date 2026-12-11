// The picture at the head of the home page: a proof made on the user's own device, inside a
// memory budget, whatever the circuit's size. A phone, a browser tab and a laptop stand for
// the device; inside it the memory budget is a fixed frame that holds three blocks of the
// circuit, one being worked on, while the rest of the circuit sits in storage and a block is
// read in and written back; a GPU helps when the probe accepts it; a proof comes out. Hand
// drawn in the kit's manner (cards, thin strokes, the site's tokens), no text but plain
// labels. Four blocks move through the frame in a loop, which stops under
// prefers-reduced-motion; the still picture is the same drawing with the blocks at rest.
import type { ReactNode } from "react";
import clsx from "clsx";
import styles from "./hero.module.css";

const LABEL =
  "A phone, a browser tab or a laptop proves a circuit of any size inside a fixed memory budget: one block at a time is read from storage into memory and written back, a GPU can help, and a proof comes out.";

// The memory budget's three slots: where a block enters, where it is worked on, where it
// waits to be written back. Their centres are the columns of the storage below.
const SLOT = { w: 44, h: 34, y: 68, pitch: 54, x: 176 };
// Blocks in storage: 6 columns by 3 rows, as many as fit; columns 1 and 4 sit under the
// read and the write arrow.
const COLS = [162, 198, 234, 270, 306, 342];
const ROWS = [242, 266, 290];
const BLOCK = { w: 28, h: 18 };

function Phone(): ReactNode {
  return (
    <g className={styles.glyph}>
      <rect x="27" y="32" width="34" height="60" rx="8" />
      <path className={styles.fine} d="M37 40h14M39 86h10" />
    </g>
  );
}

function BrowserTab(): ReactNode {
  return (
    <g className={styles.glyph}>
      <rect x="5" y="158" width="78" height="56" rx="8" />
      <path className={styles.fine} d="M5 174h78M16 189h34M16 198h22" />
      <g className={styles.dots}>
        <circle cx="15" cy="166" r="2" />
        <circle cx="22" cy="166" r="2" />
        <circle cx="29" cy="166" r="2" />
      </g>
    </g>
  );
}

function Laptop(): ReactNode {
  return (
    <g className={styles.glyph}>
      <rect x="12" y="285" width="64" height="42" rx="6" />
      <rect x="3" y="331" width="82" height="7" rx="3.5" />
      <path className={styles.fine} d="M38 334.5h12" />
    </g>
  );
}

/** One block of storage. */
function StoredBlock({ col, row, mark }: { col: number; row: number; mark?: boolean }): ReactNode {
  return (
    <rect
      className={clsx(styles.stored, mark && styles.storedMark)}
      x={COLS[col] - BLOCK.w / 2}
      y={ROWS[row]}
      width={BLOCK.w}
      height={BLOCK.h}
      rx="4"
    />
  );
}

/** The key of the loop: block j rests at slot 1, 2 or 3 (j = 1..3), and block 0 waits in storage. */
function Mover({ j }: { j: 0 | 1 | 2 | 3 }): ReactNode {
  return (
    <rect
      className={clsx(styles.mover, styles[`mover${j}`])}
      x={SLOT.x}
      y={SLOT.y}
      width={SLOT.w}
      height={SLOT.h}
      rx="6"
    />
  );
}

export default function HeroArt({ className }: { className?: string }): ReactNode {
  return (
    <svg className={clsx(styles.art, className)} viewBox="0 0 480 372" role="img" aria-label={LABEL} focusable="false">
      <defs>
        <marker id="hero-head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto">
          <path d="M0.5,0.8 L9.5,5 L0.5,9.2 z" className={styles.head} />
        </marker>
      </defs>

      {/* The devices, and the line from any of them to the frame that stands for its resources. */}
      <path className={styles.conn} d="M69 62H100V310M100 186H120M92 186H100M84 310H100" />
      <circle className={styles.junction} cx="100" cy="186" r="3.2" />
      <Phone />
      <BrowserTab />
      <Laptop />

      {/* The device. */}
      <rect className={styles.device} x="120" y="6" width="260" height="360" rx="18" />

      {/* The memory budget: a frame of fixed size around three blocks. */}
      <rect className={styles.budget} x="146" y="30" width="212" height="92" rx="12" />
      <text className={styles.label} x="160" y="54">
        memory budget
      </text>
      {[0, 1, 2].map((i) => (
        <rect key={i} className={styles.slot} x={SLOT.x + i * SLOT.pitch - 3} y={SLOT.y - 3} width={SLOT.w + 6} height={SLOT.h + 6} rx="8" />
      ))}

      {/* The GPU, and the probe that decides whether it is used. */}
      <path className={styles.probe} d="M252 147V102" />
      <circle className={styles.probeEnd} cx="252" cy="102" r="3" />
      <text className={styles.small} x="262" y="140">
        probe
      </text>
      <g className={styles.chip}>
        <path className={styles.pins} d="M243 147v5M252 147v5M261 147v5M243 184v5M252 184v5M261 184v5M231 160h5M231 168h5M231 176h5M268 160h5M268 168h5M268 176h5" />
        <rect x="236" y="152" width="32" height="32" rx="5" />
        <text className={styles.chipText} x="252" y="172" textAnchor="middle">
          GPU
        </text>
      </g>

      {/* Reading a block in and writing it back. */}
      <path className={styles.arrow} d="M198 213V126" markerEnd="url(#hero-head)" />
      <text className={styles.small} x="188" y="176" textAnchor="end">
        read
      </text>
      <path className={styles.arrow} d="M306 124V211" markerEnd="url(#hero-head)" />
      <text className={styles.small} x="316" y="176">
        write
      </text>

      {/* Storage: the rest of the circuit, in blocks. */}
      <path className={styles.cylinder} d="M136 226a116 11 0 0 1 232 0V344a116 11 0 0 1-232 0Z" />
      <path className={styles.cylinderTop} d="M136 226a116 11 0 0 0 232 0" />
      {ROWS.map((_, r) => COLS.map((_, c) => <StoredBlock key={`${r}-${c}`} col={c} row={r} mark={r === 0 && (c === 1 || c === 4)} />))}
      <text className={styles.label} x="252" y="334" textAnchor="middle">
        storage
      </text>

      {/* The blocks in flight: they rest in the slots and, in the loop, pass through them. */}
      <Mover j={0} />
      <Mover j={1} />
      <Mover j={2} />
      <Mover j={3} />

      {/* The proof. */}
      <path className={styles.arrow} d="M358 76H382Q394 76 394 88V174Q394 186 406 186" markerEnd="url(#hero-head)" />
      <g className={styles.proof}>
        <rect className={styles.card} x="408" y="130" width="68" height="112" rx="10" />
        <circle className={styles.seal} cx="442" cy="158" r="15" />
        <path className={styles.tick} d="M435 158.5l5 5 10-11" />
        <text className={styles.label} x="442" y="198" textAnchor="middle">
          proof
        </text>
        <path className={styles.fine} d="M424 211h36M424 223h24" />
      </g>
    </svg>
  );
}
