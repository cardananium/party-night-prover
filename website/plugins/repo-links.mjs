// A remark plugin that lets the pages in docs/ keep their repository-relative
// links (../SECURITY.md, ../packages/web/README.md, ../rust/crates/...) while the
// site renders them as links into the repository on GitHub.
//
// The docs are read in place from ../docs, so the same Markdown works on GitHub
// (where a relative link opens the file) and on the site (where it would be a
// broken link, because the target is not a page of the site). A link whose target
// lies outside docs/ is therefore rewritten to a blob or tree URL of the
// repository; a link that points at nothing is an error, which fails the build
// instead of publishing a dead link. Links that stay inside docs/ are left to
// Docusaurus, which checks them against the pages it publishes.
import fs from "node:fs";
import path from "node:path";

const SCHEME = /^[a-z][a-z0-9+.-]*:/i;

function walk(node, visit) {
  visit(node);
  if (Array.isArray(node.children)) for (const child of node.children) walk(child, visit);
}

export default function repoLinks({ repoRoot, docsDir, repoUrl, ref }) {
  const root = path.resolve(repoRoot);
  const docs = path.resolve(docsDir);
  return (tree, file) => {
    const from = file.path;
    walk(tree, (node) => {
      if (node.type !== "link" && node.type !== "definition" && node.type !== "image") return;
      const url = node.url;
      if (typeof url !== "string" || url === "" || url.startsWith("#") || url.startsWith("/") || SCHEME.test(url)) return;
      const hashAt = url.indexOf("#");
      const rel = hashAt < 0 ? url : url.slice(0, hashAt);
      const hash = hashAt < 0 ? "" : url.slice(hashAt);
      if (rel === "") return;
      const target = path.resolve(path.dirname(from), decodeURI(rel));
      if (target === docs || target.startsWith(docs + path.sep)) return;
      if (target !== root && !target.startsWith(root + path.sep)) {
        throw new Error(`${from}: the link "${url}" leaves the repository`);
      }
      let stat;
      try {
        stat = fs.statSync(target);
      } catch {
        throw new Error(`${from}: the link "${url}" points at a file that does not exist`);
      }
      const inRepo = path.relative(root, target).split(path.sep).join("/");
      node.url = `${repoUrl}/${stat.isDirectory() ? "tree" : "blob"}/${ref}/${inRepo}${hash}`;
    });
  };
}
