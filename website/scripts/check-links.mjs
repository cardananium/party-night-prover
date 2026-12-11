// Check the local links of the built site, the generated API reference included.
//
//   node scripts/check-links.mjs [BUILD_DIR]
//
// Docusaurus already fails the build on a broken link between its own pages. The
// generated reference (rustdoc, TypeDoc and the pages linking into them) is plain
// HTML copied from static/, which Docusaurus does not look into, so this walks every
// .html file of the build and checks that each href and src that stays on the site
// names a file that exists (a directory counts through its index.html). Links to
// other sites, mailto: and fragment-only links are not followed, and the part of a
// link after # is not checked: rustdoc builds its anchors in the browser. `npm run build` runs
// this as its last step (the postbuild script), so a dead link anywhere fails the build; a build
// made without the generated reference fails here too, on the menu entries that point into it.
import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
import { dirname, join, normalize, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const build = resolve(process.argv[2] ?? join(here, "..", "build"));
const BASE = "/party-night-prover/";

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* walk(path);
    else if (name.endsWith(".html")) yield path;
  }
}

function exists(path) {
  if (!existsSync(path)) return false;
  const stat = statSync(path);
  return stat.isFile() || existsSync(join(path, "index.html"));
}

// Targets that are not links to a file of the site, each with the reason:
const IGNORED = [
  // rustdoc's own inline scripts build file names from a template string ("static.files/${f}").
  /\$\{/,
  // rustdoc loads the list of implementors of a trait from trait.impl/<crate>/<path>/trait.<Name>.js and
  // writes that file only when it found one to write; a page without it simply lists none.
  /(^|\/)trait\.impl\/.*\.js$/,
  // Relative links inside the documentation of a third-party dependency that rustdoc shows with the blanket
  // implementations it brings into our types ("tracing"), which point at pages of that crate.
  /^(crate#per-style|dispatcher#setting-the-default-subscriber)$/,
  // Likewise for the documentation of "futures", shown on types that implement its traits.
  /^futures_core::/,
];

const ATTR = /\b(?:href|src)\s*=\s*"([^"]*)"/g;
let files = 0;
let links = 0;
const broken = new Map();

for (const file of walk(build)) {
  files += 1;
  // The canonical and alternate URLs are addresses for search engines, not links to follow.
  const html = readFileSync(file, "utf8").replace(/<link[^>]*rel="(?:canonical|alternate)"[^>]*>/g, "");
  const pageDir = dirname(file);
  for (const match of html.matchAll(ATTR)) {
    let target = match[1].replace(/&amp;/g, "&").trim();
    if (target === "" || target.startsWith("#") || /^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith("//")) {
      // The site's own absolute URL is the one external-looking form that stays local.
      if (!target.startsWith("https://cardananium.github.io" + BASE)) continue;
      target = target.slice("https://cardananium.github.io".length);
    }
    if (IGNORED.some((re) => re.test(target))) continue;
    target = target.replace(/[?#].*$/, "");
    if (target === "") continue;
    let path;
    if (target.startsWith("/")) {
      if (!target.startsWith(BASE)) {
        // Absolute and outside the base URL: GitHub Pages would not serve it.
        (broken.get(relative(build, file)) ?? broken.set(relative(build, file), []).get(relative(build, file))).push(`${match[1]} (outside ${BASE})`);
        continue;
      }
      path = join(build, target.slice(BASE.length));
    } else {
      path = normalize(join(pageDir, decodeURIComponent(target)));
    }
    if (!path.startsWith(build + sep) && path !== build) {
      (broken.get(relative(build, file)) ?? broken.set(relative(build, file), []).get(relative(build, file))).push(`${match[1]} (leaves the site)`);
      continue;
    }
    links += 1;
    if (!exists(decodeURIComponent(path))) {
      (broken.get(relative(build, file)) ?? broken.set(relative(build, file), []).get(relative(build, file))).push(match[1]);
    }
  }
}

if (broken.size > 0) {
  let total = 0;
  for (const [page, targets] of broken) {
    total += targets.length;
    if (broken.size <= 40) console.error(`${page}:\n${[...new Set(targets)].map((t) => `  ${t}`).join("\n")}`);
  }
  console.error(`check-links: ${total} broken links in ${broken.size} of ${files} pages (${links} local links checked)`);
  process.exit(1);
}
console.log(`check-links: ${files} pages, ${links} local links, none broken`);
