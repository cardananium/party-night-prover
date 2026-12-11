// Keep the code of the guides in step with the snippets that are compiled.
//
//   node scripts/snippets.mjs            rewrite the code blocks of the pages from the snippets
//   node scripts/snippets.mjs --check    write nothing; exit 1 when a page is not what the snippets
//                                        produce (the site's build and CI run this)
//
// The code blocks of the guides are not typed by hand. They are regions of the files under
// snippets/, which are compiled: the TypeScript ones by `npm run check-snippets` (against the
// declaration files the packages ship), the Rust ones by the crate pnp-doc-snippets (against
// the workspace). A region is a stretch of a snippet file between two comment lines:
//
//     // #region name
//     ...code...
//     // #endregion
//
// A region may be written in several parts (a module-level `import` and the statements that
// use it, which live in a function); the parts of one name are joined in file order with a
// blank line between them, each one dedented by its own indentation. A page shows a region by a marker line directly above a
// fenced block:
//
//     <!-- snippet: browser.ts#prove -->
//     ```js
//     ...whatever is there is replaced by the region...
//     ```
//
// A marker may carry substitutions applied to the text of the region, for the one thing a
// compiled snippet cannot say: a module specifier that depends on how the page's reader
// packages the code, written `from => to` (no spaces inside either) after the reference. The pages stay plain
// Markdown (an HTML comment is invisible on GitHub), and they hold the code itself, so they
// read the same there as on the site.
//
// A block of another language, whose example is compiled elsewhere (the Kotlin guide's, in a test
// source set of the Android module, as the Swift package's GuideExamples.swift is), says so with
//
//     <!-- snippet: unchecked: compiled in path/from/the/repository/File.kt#name -->
//
// and the block must then be what the region `// #region name` of that file says: the page and
// the compiled code cannot drift, and `npm run snippets` rewrites the page from the file. The
// path is relative to the repository's root. Without `#name` the block is merely unchecked.
//
// The script also fails when
//   * a fenced block in js, ts or rust has no marker (a hand-copied example is exactly what
//     drifts); a block that is deliberately not an example of the API, such as a bundler's
//     configuration, says so with `<!-- snippet: unchecked: <reason> -->`;
//   * a region does not exist, is never shown by any page, or is not closed;
//   * a block fenced as js does not parse as JavaScript (a region may be TypeScript source,
//     but a page that shows it as js must not carry type syntax).
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { PUBLIC_PAGES } from "../public-pages.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const site = join(here, "..");
// The directories and pages can be pointed elsewhere, which is how the tests run the script on fixtures.
const docs = process.env.PNP_SNIPPETS_DOCS ?? join(site, "..", "docs");
const snippets = process.env.PNP_SNIPPETS_DIR ?? join(site, "snippets");
const repo = process.env.PNP_SNIPPETS_REPO ?? join(site, "..");
const pages = process.env.PNP_SNIPPETS_PAGES ? process.env.PNP_SNIPPETS_PAGES.split(",") : PUBLIC_PAGES;
const check = process.argv.includes("--check");

// The languages whose blocks must come from a snippet.
const CHECKED = new Set(["js", "javascript", "jsx", "ts", "typescript", "tsx", "rust", "rs"]);
const JS = new Set(["js", "javascript", "jsx"]);
const SOURCE = /\.(ts|rs)$/;
const REGION_OPEN = /^(\s*)\/\/ #region ([a-z0-9][a-z0-9-]*)\s*$/;
const REGION_CLOSE = /^\s*\/\/ #endregion\s*$/;
const MARKER = /^<!--\s*snippet:\s*(.*?)\s*-->\s*$/;
const FENCE = /^(\s*)(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$/;

const errors = [];
const fail = (where, message) => errors.push(`${where}: ${message}`);

// ---------------------------------------------------------------------------
// The regions of the snippet files

function* walk(dir) {
  for (const name of readdirSync(dir).sort()) {
    if (name === "node_modules") continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* walk(path);
    else if (SOURCE.test(name) && !name.endsWith(".d.ts")) yield path;
  }
}

function dedent(lines) {
  let indent = Infinity;
  for (const line of lines) if (line.trim() !== "") indent = Math.min(indent, line.length - line.trimStart().length);
  if (indent === Infinity) indent = 0;
  return lines.map((line) => line.slice(indent).trimEnd());
}

// file (relative to snippets/, with "/"; or "repo:<path>" for a file of the repository that a block
// says it is compiled in) -> name -> { lines, used }
const regions = new Map();

function readRegions(file, path, where) {
  const byName = new Map();
  regions.set(file, byName);
  let open = null;
  readFileSync(path, "utf8")
    .split("\n")
    .forEach((line, index) => {
      const here = `${where}:${index + 1}`;
      const start = REGION_OPEN.exec(line);
      if (start) {
        if (open) fail(here, `region "${start[2]}" opens inside "${open.name}" (opened at line ${open.line})`);
        else open = { name: start[2], line: index + 1, lines: [] };
      } else if (REGION_CLOSE.test(line)) {
        if (!open) fail(here, "#endregion without a #region");
        else {
          const entry = byName.get(open.name) ?? { lines: [], used: false };
          if (entry.lines.length > 0) entry.lines.push("");
          entry.lines.push(...dedent(open.lines));
          byName.set(open.name, entry);
          open = null;
        }
      } else if (open) open.lines.push(line);
    });
  if (open) fail(`${where}:${open.line}`, `region "${open.name}" is never closed`);
}

for (const path of walk(snippets)) {
  const file = relative(snippets, path).split(sep).join("/");
  readRegions(file, path, `snippets/${file}`);
}

// The regions of a repository file that a block is compiled in, read when a block names it.
function externalRegions(relPath) {
  const key = `repo:${relPath}`;
  if (!regions.has(key)) {
    const path = join(repo, relPath);
    if (!existsSync(path)) {
      fail(key, "no such file in the repository");
      regions.set(key, new Map());
    } else readRegions(key, path, relPath);
  }
  return key;
}

// ---------------------------------------------------------------------------
// The pages

async function jsErrors(text) {
  const ts = (await import("typescript")).default;
  const out = ts.transpileModule(text, {
    fileName: "snippet.js",
    reportDiagnostics: true,
    compilerOptions: { allowJs: true, target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, moduleDetection: ts.ModuleDetectionKind.Force },
  });
  return (out.diagnostics ?? []).filter((d) => d.category === ts.DiagnosticCategory.Error).map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"));
}

function trimBlank(lines) {
  let from = 0;
  let to = lines.length;
  while (from < to && lines[from] === "") from += 1;
  while (to > from && lines[to - 1] === "") to -= 1;
  return lines.slice(from, to);
}

// Parse "file#region" followed by any number of `from => to` pairs.
function parseReference(text) {
  const head = /^(\S+?)#([a-z0-9][a-z0-9-]*)((?:\s+\S+\s*=>\s*\S+)*)$/.exec(text);
  if (!head) return null;
  const subs = [...head[3].matchAll(/(\S+)\s*=>\s*(\S+)/g)].map((m) => [m[1], m[2]]);
  return { file: head[1], name: head[2], subs };
}

let stale = 0;
let blocks = 0;
for (const page of pages) {
  const path = join(docs, page);
  const source = readFileSync(path, "utf8");
  const lines = source.split("\n");
  const out = [];
  let pending = null; // the marker above the next fenced block
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const where = `docs/${page}:${i + 1}`;
    const marker = MARKER.exec(line);
    if (marker) {
      if (pending) fail(`docs/${page}:${pending.line}`, "this marker is followed by another marker, not by a fenced block");
      const body = marker[1];
      if (body.startsWith("unchecked")) {
        const reason = body.replace(/^unchecked:?\s*/, "");
        if (reason === "") fail(where, "an unchecked block must say why: <!-- snippet: unchecked: reason -->");
        const compiled = /^compiled in (\S+?)#([a-z0-9][a-z0-9-]*)$/.exec(reason);
        pending = compiled
          ? { line: i + 1, ref: { file: externalRegions(compiled[1]), name: compiled[2], subs: [], external: true } }
          : { line: i + 1, unchecked: true };
      } else {
        const ref = parseReference(body);
        if (!ref) fail(where, `cannot read the marker "${body}" (expected file#region, then optional from => to pairs)`);
        pending = ref ? { line: i + 1, ref } : { line: i + 1, unchecked: true };
      }
      out.push(line);
      continue;
    }
    const fence = FENCE.exec(line);
    if (!fence) {
      if (pending && line.trim() !== "") {
        fail(`docs/${page}:${pending.line}`, "the marker is not followed by a fenced block");
        pending = null;
      }
      out.push(line);
      continue;
    }
    // A fenced block: find its end.
    const [, indent, ticks, lang] = fence;
    let end = i + 1;
    while (end < lines.length && !(lines[end].trim() === ticks && lines[end].startsWith(indent))) end += 1;
    if (end >= lines.length) {
      fail(where, "the fenced block is never closed");
      out.push(...lines.slice(i));
      break;
    }
    const body = lines.slice(i + 1, end);
    const marked = pending;
    pending = null;
    if (!marked) {
      if (CHECKED.has(lang.toLowerCase())) {
        fail(where, `a ${lang} block without a marker: show a region of a compiled snippet (<!-- snippet: file#region -->), or say why it is no example of the API (<!-- snippet: unchecked: reason -->)`);
      }
      out.push(line, ...body, lines[end]);
      i = end;
      continue;
    }
    if (marked.unchecked) {
      out.push(line, ...body, lines[end]);
      i = end;
      continue;
    }
    if (indent !== "") fail(where, "a block generated from a snippet must start at the first column");
    const { file, name, subs } = marked.ref;
    const region = regions.get(file)?.get(name);
    if (!region) {
      fail(`docs/${page}:${marked.line}`, `there is no region "${name}" in ${marked.ref.external ? file.slice("repo:".length) : `snippets/${file}`}`);
      out.push(line, ...body, lines[end]);
      i = end;
      continue;
    }
    region.used = true;
    blocks += 1;
    let text = trimBlank(region.lines).join("\n");
    for (const [from, to] of subs) {
      if (!text.includes(from)) fail(`docs/${page}:${marked.line}`, `the substitution "${from}" does not occur in ${file}#${name}`);
      text = text.split(from).join(to);
    }
    if (JS.has(lang.toLowerCase())) {
      for (const message of await jsErrors(text)) fail(where, `${file}#${name} is shown as ${lang} but is not JavaScript: ${message}`);
    }
    const generated = text.split("\n");
    if (generated.join("\n") !== body.join("\n")) {
      stale += 1;
      const at = generated.findIndex((l, k) => l !== body[k]);
      const k = at === -1 ? generated.length : at;
      if (check) {
        fail(
          `docs/${page}:${i + 2 + k}`,
          `not what ${file.replace(/^repo:/, "")}#${name} says\n    page:    ${body[k] ?? "(end of block)"}\n    snippet: ${generated[k] ?? "(end of region)"}`,
        );
      }
    }
    out.push(line, ...generated, lines[end]);
    i = end;
  }
  if (pending) fail(`docs/${page}:${pending.line}`, "the marker is not followed by a fenced block");
  const updated = out.join("\n");
  if (!check && updated !== source) writeFileSync(path, updated);
}

for (const [file, byName] of regions) {
  for (const [name, region] of byName) {
    if (!region.used) fail(file.startsWith("repo:") ? file.slice("repo:".length) : `snippets/${file}`, `the region "${name}" is not shown by any page`);
  }
}

if (errors.length > 0) {
  for (const message of errors) console.error(`snippets: ${message}`);
  if (check && stale > 0) console.error(`snippets: ${stale} block(s) differ from their snippets; run \`npm run snippets\` to rewrite the pages`);
  process.exit(1);
}
console.log(check ? `snippets: ${blocks} blocks of ${pages.length} pages match their snippets` : `snippets: ${blocks} blocks written (${stale} changed)`);
