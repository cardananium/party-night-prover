// The "Source" line under a figure: each source is a published page and a section of it,
// linked through the docs plugin's own data. A source that names a page the docs do not
// publish fails the render, and so the build; a wrong section fails the build's anchor check.
import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import { useAllDocsData } from "@docusaurus/plugin-content-docs/client";
import type { Source } from "@site/src/data/home-figures";
import styles from "./home.module.css";

/** Published pages by their path under docs/ ("architecture.md"), to their links. */
export type PageLinks = Map<string, string>;

export function usePageLinks(): PageLinks {
  const docs = useAllDocsData().default?.versions[0]?.docs ?? [];
  return new Map(docs.map((d) => [`${d.id}.md`, d.path]));
}

/** A published page's link; a page the site does not publish is an error. */
export function pageHref(pages: PageLinks, page: string): string {
  const to = pages.get(page);
  if (!to) throw new Error(`home: the home page links to ${page}, which is not a published page`);
  return to;
}

/** A section's link; an empty anchor is the page's opening, before its first heading. */
export function sourceHref(pages: PageLinks, source: Pick<Source, "page" | "anchor">): string {
  const to = pageHref(pages, source.page);
  return source.anchor ? `${to}#${source.anchor}` : to;
}

export default function Sources({ sources, label = "Source" }: { sources: Source[]; label?: string }): ReactNode {
  const pages = usePageLinks();
  return (
    <p className={styles.sources}>
      <span className={styles.sourcesLabel}>{sources.length > 1 ? `${label}s` : label}:</span>{" "}
      {sources.map((s, i) => (
        <span key={`${s.page}#${s.anchor}`}>
          {i > 0 && "; "}
          <Link to={sourceHref(pages, s)}>{s.section}</Link>
        </span>
      ))}
    </p>
  );
}
