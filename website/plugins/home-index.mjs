// Gives the home page (src/pages/index.tsx) what it needs from the docs: the docs sidebar,
// to show as the table of contents, and the "Where to look" groups of home-chapters.mjs with
// each page's title (its sidebar label) and link. It runs after the docs are loaded, and
// it fails the build when home-chapters.mjs and PUBLIC_PAGES disagree.
import { toSidebarsProp } from "@docusaurus/plugin-content-docs/lib/props.js";

const DOCS_PLUGIN = "docusaurus-plugin-content-docs";

/** The sidebar labels of the docs, by doc id. */
function labelsOf(items, labels = new Map()) {
  for (const item of items) {
    if (item.type === "link" && item.docId) labels.set(item.docId, item.label);
    if (item.type === "category") labelsOf(item.items, labels);
  }
  return labels;
}

/**
 * @param {unknown} _context
 * @param {any} options `{ publicPages, groups, sidebarId }`: PUBLIC_PAGES, HOME_GROUPS and the docs sidebar's id.
 */
export default function homeIndex(_context, options) {
  const { publicPages, groups, sidebarId } = options;
  return {
    name: "home-index",
    async allContentLoaded({ allContent, actions }) {
      const version = allContent[DOCS_PLUGIN]?.default?.loadedVersions?.[0];
      if (!version) throw new Error("home-index: the docs plugin has no loaded version");
      const sidebar = toSidebarsProp(version)[sidebarId];
      if (!sidebar) throw new Error(`home-index: the docs have no sidebar "${sidebarId}"`);
      const labels = labelsOf(sidebar);
      const docs = new Map(version.docs.map((doc) => [doc.id, doc]));

      const listed = new Set();
      const page = (path) => {
        if (!publicPages.includes(path)) throw new Error(`home-index: home-chapters.mjs names ${path}, which is not in PUBLIC_PAGES`);
        if (listed.has(path)) throw new Error(`home-index: home-chapters.mjs names ${path} twice`);
        listed.add(path);
        const id = path.replace(/\.mdx?$/, "");
        const doc = docs.get(id);
        if (!doc) throw new Error(`home-index: no doc with the id ${id}`);
        return { title: labels.get(id) ?? doc.title, to: doc.permalink };
      };
      const resolved = groups.map((group) => ({
        id: group.id,
        title: group.title,
        intro: group.intro,
        overview: group.overview ? { ...page(group.overview.page), text: group.overview.text } : undefined,
        chapters: group.chapters.map((c) =>
          c.page ? { ...page(c.page), text: c.text, tags: c.tags ?? [] } : { title: c.title, to: c.href, text: c.text, tags: c.tags ?? [] },
        ),
      }));
      const missing = publicPages.filter((p) => !listed.has(p));
      if (missing.length > 0) {
        throw new Error(`home-index: the home page lists no card for ${missing.join(", ")}; add it to home-chapters.mjs`);
      }
      actions.setGlobalData({ sidebar, groups: resolved });
    },
  };
}
