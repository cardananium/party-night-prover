// The frame every kit drawing shares: a wide and a narrow drawing (the column's width
// picks one), the drawing's name and description for assistive technology, and the
// numbered notes below it. Hovering, focusing or tapping a note lights its badge in the
// drawing; the notes are plain text either way.
import React, { type ReactNode } from "react";
import clsx from "clsx";
import type { Note } from "./types";
import styles from "./kit.module.css";

export function useDiagramIds(id: string) {
  const base = `dg-${id}-${React.useId().replace(/[^A-Za-z0-9_-]/g, "")}`;
  return { title: `${base}-title`, desc: `${base}-desc`, base };
}

export function Notes({
  notes,
  active,
  setActive,
}: {
  notes: { n: number; title: string; text?: string }[];
  active: number | null;
  setActive: (n: number | null) => void;
}): ReactNode {
  if (notes.length === 0) return null;
  return (
    <ol className={styles.notes}>
      {notes.map((note) => (
        <li key={note.n} className={clsx(styles.note, active === note.n && styles.noteOn)}>
          <button
            type="button"
            className={styles.noteButton}
            aria-pressed={active === note.n}
            onPointerEnter={(e) => e.pointerType === "mouse" && setActive(note.n)}
            onPointerLeave={(e) => e.pointerType === "mouse" && setActive(null)}
            onFocus={(e) => e.currentTarget.matches(":focus-visible") && setActive(note.n)}
            onBlur={() => setActive(null)}
            onClick={() => setActive(active === note.n ? null : note.n)}>
            <span className={styles.noteBadge} aria-hidden="true">
              {note.n}
            </span>
            <span>
              <strong className={styles.noteName}>{note.title}</strong>
              {note.text && <span className={styles.noteText}>{note.text}</span>}
            </span>
          </button>
        </li>
      ))}
    </ol>
  );
}

export function DiagramFigure({
  id,
  ids,
  title,
  description,
  wide,
  narrow,
  notes,
  active,
  setActive,
}: {
  id: string;
  ids: { title: string; desc: string };
  title: string;
  description: string;
  wide: ReactNode;
  narrow: ReactNode;
  notes: { n: number; title: string; text?: string }[];
  active: number | null;
  setActive: (n: number | null) => void;
}): ReactNode {
  return (
    <figure className={styles.figure} data-diagram={id} onKeyDown={(e) => e.key === "Escape" && setActive(null)}>
      <span id={ids.title} hidden>
        {title}
      </span>
      <span id={ids.desc} hidden>
        {description}
      </span>
      <div className={styles.canvas}>
        {wide}
        {narrow}
      </div>
      <figcaption>
        <Notes notes={notes} active={active} setActive={setActive} />
      </figcaption>
    </figure>
  );
}

export type { Note };
