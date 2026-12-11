// "Capabilities beside Midnight's provers": a matrix of what each prover offers a developer, in
// the versions named, from src/data/midnight-comparison.ts. A mark for Midnight's side stands
// only where its note, listed under the table, names a package and version or the command
// line or routes of a container. A dash means "not available in that version". The table opens
// on its first rows; "Show all" adds the rest, and the sources under it are those of the rows
// that are shown.
import React, { useEffect, useId, useState, type ReactNode } from "react";
import clsx from "clsx";
import Link from "@docusaurus/Link";
import { CHECKED_ON, COLUMNS, NOTES, ROWS, type Cell, type ColumnId } from "@site/src/data/midnight-comparison";
import { sourceHref, usePageLinks } from "./Sources";
import styles from "./capabilities.module.css";

const LABEL = { yes: "Available", no: "Not available in this version", limited: "Limited" } as const;

/** Text with `code` in backticks. */
function inline(text: string): ReactNode {
  return text.split("`").map((part, i) => (i % 2 === 1 ? <code key={i}>{part}</code> : <span key={i}>{part}</span>));
}

const noteId = (n: number) => `comparison-note-${n}`;

/** The rows shown before "Show all". */
const PREVIEW_ROWS = 4;

function Mark({ cell }: { cell: Cell }): ReactNode {
  return (
    <span className={clsx(styles.mark, styles[`mark_${cell.mark}`])}>
      {cell.mark === "yes" && (
        <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false">
          <path d="M3.6 8.6l2.7 2.7 6-6.2" />
        </svg>
      )}
      {cell.mark === "no" && <span aria-hidden="true">–</span>}
      {cell.mark === "limited" && <span aria-hidden="true">limited</span>}
      <span className={styles.srOnly}>{LABEL[cell.mark]}</span>
    </span>
  );
}

function ValueCell({ id, cell }: { id: ColumnId; cell: Cell }): ReactNode {
  return (
    <td className={clsx(styles.cell, id === "ours" && styles.ours)}>
      <span className={styles.cellInner}>
        <span className={styles.markLine}>
          <Mark cell={cell} />
          {cell.notes?.map((n) => (
            <a key={n} className={styles.noteRef} href={`#${noteId(n)}`} aria-label={`Note ${n}`}>
              {n}
            </a>
          ))}
        </span>
        {cell.caption && <span className={styles.caption}>{cell.caption}</span>}
      </span>
    </td>
  );
}

export default function Comparison(): ReactNode {
  const pages = usePageLinks();
  const [open, setOpen] = useState(false);
  const bodyId = useId();
  const rows = open ? ROWS : ROWS.slice(0, PREVIEW_ROWS);
  // Every Midnight mark has a note: the sources are those of the rows that are shown.
  const shown = new Set(rows.flatMap((row) => COLUMNS.flatMap((c) => row[c.id].notes ?? [])));
  const notes = NOTES.filter((note) => shown.has(note.n));

  // A link to a source that is not shown yet opens the rest of the table.
  useEffect(() => {
    if (window.location.hash.startsWith("#comparison-note-")) setOpen(true);
  }, []);

  return (
    <figure className={styles.cmp}>
      <div className={styles.legend} aria-hidden="true">
        <span className={styles.legendItem}>
          <span className={clsx(styles.mark, styles.mark_yes)}>
            <svg viewBox="0 0 16 16" focusable="false">
              <path d="M3.6 8.6l2.7 2.7 6-6.2" />
            </svg>
          </span>
          available
        </span>
        <span className={styles.legendItem}>
          <span className={clsx(styles.mark, styles.mark_no)}>–</span>
          not available in that version
        </span>
        <span className={styles.legendItem}>
          <span className={clsx(styles.mark, styles.mark_limited)}>limited</span>
          available in part
        </span>
      </div>
      <table className={styles.table}>
        <caption className={styles.srOnly}>
          What this library, Midnight's proof server 9.0.2 and Midnight's wasm prover offer a developer. The numbers refer to the notes under the table.
        </caption>
        <colgroup>
          <col className={styles.colWide} />
          {COLUMNS.map((c) => (
            <col key={c.id} className={styles.colMark} />
          ))}
        </colgroup>
        <thead>
          <tr>
            <th scope="col">
              <span className={styles.srOnly}>Capability</span>
            </th>
            {COLUMNS.map((c) => (
              <th key={c.id} scope="col" className={clsx(styles.colHead, c.id === "ours" && styles.ours)}>
                <span className={styles.colName}>{c.name}</span>
                <span className={styles.colDetail}>{c.detail}</span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody id={bodyId}>
          {rows.map((row) => (
            <tr key={row.capability}>
              <th scope="row" className={styles.rowHead}>
                {row.capability}
              </th>
              {COLUMNS.map((c) => (
                <ValueCell key={c.id} id={c.id} cell={row[c.id]} />
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {ROWS.length > PREVIEW_ROWS && (
        <button type="button" className={styles.more} aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen(!open)}>
          {open ? `Show the first ${PREVIEW_ROWS} rows` : `Show all ${ROWS.length} rows`}
          <svg className={clsx(styles.moreChevron, open && styles.moreOpen)} viewBox="0 0 16 16" aria-hidden="true" focusable="false">
            <path d="M3.5 6l4.5 4.5L12.5 6" />
          </svg>
        </button>
      )}
      <div className={styles.notesBlock}>
        <p className={styles.notesTitle}>
          Sources, read {CHECKED_ON}
        </p>
        <ol className={styles.notes}>
          {notes.map((note) => (
            <li key={note.n} id={noteId(note.n)} value={note.n}>
              <span className={styles.noteText}>{inline(note.text)}</span>
              <span className={styles.noteFrom}>
                {inline(note.from)}
                {note.more && (
                  <>
                    . See <Link to={sourceHref(pages, note.more)}>{note.more.section}</Link>
                  </>
                )}
              </span>
            </li>
          ))}
        </ol>
      </div>
    </figure>
  );
}
