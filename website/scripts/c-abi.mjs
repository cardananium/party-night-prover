// Render the C ABI header as a Markdown page.
//
//   node scripts/c-abi.mjs [--check]
//
// Reads rust/crates/host/pnp-ffi/include/pnp.h and writes docs/api/c-abi.md: every
// declaration of the header (functions, structs, callback types, constants) with the
// comment that documents it, in the header's order. The header is the specification;
// this page is a view of it, so nothing is written here that the header does not say.
// The script refuses a header line it does not understand, so a declaration can never
// be dropped silently. With --check it writes nothing and exits 1 when the committed
// page is not what the header produces now (CI runs it).
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const HEADER = join(root, "rust/crates/host/pnp-ffi/include/pnp.h");
const OUTPUT = join(root, "docs/api/c-abi.md");

// Sections the header does not mark with a `/* ---- Title ---- */` comment: the title
// opens where the named symbol is declared. A name that is no longer in the header is
// an error, so a renamed symbol cannot leave the page without its heading.
const SECTION_AT = {
  pnp_version: "Library version and error codes",
  pnp_available_memory: "Memory, threads and power",
  PnpContextConfig: "Contexts: one circuit, one proof",
  pnp_cancel: "Cancel and trim",
  PNP_BACKEND_CPU: "The GPU backend",
  pnp_set_artefact_dir: "Artefact directory and process settings",
  PnpEstimate: "Estimates",
};

// ---------------------------------------------------------------------------
// Parsing

const lines = readFileSync(HEADER, "utf8").split("\n");
let pos = 0;

function fail(message) {
  throw new Error(`c-abi: ${HEADER}:${pos + 1}: ${message}`);
}

/** The text of a block comment: the delimiters and the leading ` * ` of each line removed. */
function commentText(raw) {
  const body = raw.replace(/^\s*\/\*+/, "").replace(/\*+\/\s*$/, "");
  return body
    .split("\n")
    .map((l) => l.replace(/^\s*\* ?/, "").replace(/\s+$/, ""))
    .join("\n")
    .replace(/^\s+|\s+$/g, "");
}

/** Read a block comment that starts on the current line; leaves `pos` after it. */
function readComment() {
  const out = [];
  for (;;) {
    if (pos >= lines.length) fail("unterminated comment");
    const l = lines[pos];
    out.push(l);
    pos += 1;
    const rest = out.length === 1 ? l.replace(/^\s*\/\*/, "") : l;
    if (rest.includes("*/")) break;
  }
  return out.join("\n");
}

const items = [];
let pending = []; // comments waiting for the declaration they document
let preamble = null;
let marker = null; // a `---- Title ----` comment that opens a section

function takeComment() {
  const c = pending.join("\n\n");
  pending = [];
  return c;
}

while (pos < lines.length) {
  const line = lines[pos];
  if (line.trim() === "") {
    pos += 1;
    continue;
  }
  if (/^#(ifndef|ifdef|endif|include)\b/.test(line) || /^#define PNP_H\b/.test(line) || /^extern "C"/.test(line) || line === "}") {
    pos += 1;
    continue;
  }
  if (line.startsWith("/*")) {
    const text = commentText(readComment());
    if (preamble === null) {
      preamble = text;
      continue;
    }
    const m = /^-{2,}\s*(.+?)\s*-{2,}\s*$/m.exec(text.split("\n")[0]);
    if (m) {
      marker = m[1];
      const rest = text.split("\n").slice(1).join("\n").replace(/^\n+/, "");
      if (rest) pending.push(rest);
    } else {
      pending.push(text);
    }
    continue;
  }
  const define = /^#define\s+(\w+)\s*(.*?)\s*(\/\*.*\*\/)?\s*$/.exec(line);
  if (define) {
    const trailing = define[3] ? commentText(define[3]) : "";
    items.push({ kind: "macro", name: define[1], value: define[2], comment: [takeComment(), trailing].filter(Boolean).join("\n\n"), marker });
    marker = null;
    pos += 1;
    continue;
  }
  if (/^typedef struct\b/.test(line)) {
    const name = /^typedef struct (\w+)/.exec(line)[1];
    const body = [];
    for (;;) {
      body.push(lines[pos]);
      pos += 1;
      if (/^\}\s*\w+;/.test(lines[pos - 1])) break;
      if (pos >= lines.length) fail(`struct ${name} is not closed`);
    }
    items.push({ kind: "struct", name, code: body.join("\n"), comment: takeComment(), marker });
    marker = null;
    continue;
  }
  const callback = /^typedef\s+[^;]*\(\*(\w+)\)\s*\(/.exec(line);
  if (callback) {
    const code = [];
    for (;;) {
      code.push(lines[pos]);
      pos += 1;
      if (/;\s*$/.test(lines[pos - 1])) break;
      if (pos >= lines.length) fail("a typedef is not closed");
    }
    items.push({ kind: "callback", name: callback[1], code: code.join("\n"), comment: takeComment(), marker });
    marker = null;
    continue;
  }
  const fn = /^[A-Za-z_][\w\s*]*?\b(\w+)\s*\(/.exec(line);
  if (fn && !line.startsWith("typedef")) {
    const code = [];
    for (;;) {
      code.push(lines[pos]);
      pos += 1;
      if (/;\s*$/.test(lines[pos - 1])) break;
      if (pos >= lines.length) fail(`the declaration of ${fn[1]} is not closed`);
    }
    items.push({ kind: "function", name: fn[1], code: code.join("\n"), comment: takeComment(), marker });
    marker = null;
    continue;
  }
  fail(`a line this script does not understand: ${line}`);
}
if (pending.length > 0) {
  // A trailing comment documents nothing: refuse it rather than lose it.
  fail("a comment at the end of the header documents no declaration");
}

// Sections the header leaves unmarked get their title from SECTION_AT.
for (const [symbol, title] of Object.entries(SECTION_AT)) {
  const item = items.find((i) => i.name === symbol);
  if (!item) throw new Error(`c-abi: SECTION_AT names ${symbol}, which pnp.h does not declare`);
  if (!item.marker) item.marker = title;
}

// ---------------------------------------------------------------------------
// Rendering

const declared = new Map(); // name -> anchor, for cross-references
function anchorOf(name) {
  return name.toLowerCase();
}
for (const item of items) {
  if (item.kind !== "macro") declared.set(item.name, anchorOf(item.name));
}

const IDENT = /\b(pnp_[a-z0-9_]+(?:\.h|\(\))?|Pnp[A-Za-z0-9]+(?:\.[a-z_]+)?|PNP_[A-Z0-9_]+(?:\*)?)/g;

/** Inline Markdown for one run of prose: identifiers in code spans (linked when the page declares them), everything else escaped. */
function inline(text) {
  const parts = text.split(/(`[^`]*`)/);
  return parts
    .map((part, i) => {
      if (i % 2 === 1) return part;
      let out = "";
      let last = 0;
      for (const m of part.matchAll(IDENT)) {
        out += escapeProse(part.slice(last, m.index));
        const bare = m[1].replace(/\(\)$/, "").split(".")[0];
        const target = declared.get(bare);
        const code = `\`${m[1]}\``;
        out += target ? `[${code}](#${target})` : code;
        last = m.index + m[1].length;
      }
      out += escapeProse(part.slice(last));
      return out;
    })
    .join("");
}

function escapeProse(s) {
  return s
    .replace(/\\/g, "\\\\")
    .replace(/\*/g, "\\*")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/\|/g, "\\|")
    .replace(/{/g, "&#123;")
    .replace(/}/g, "&#125;")
    .replace(/(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])/g, "\\_");
}

/** A comment as Markdown paragraphs. Indented runs stay code blocks. */
function prose(comment) {
  if (!comment) return "";
  const out = [];
  let paragraph = [];
  let code = [];
  const flushParagraph = () => {
    if (paragraph.length) out.push(inline(paragraph.join(" ")));
    paragraph = [];
  };
  const flushCode = () => {
    if (code.length) out.push("```text\n" + code.join("\n") + "\n```");
    code = [];
  };
  for (const raw of comment.split("\n")) {
    if (raw.trim() === "") {
      flushParagraph();
      flushCode();
    } else if (/^ {3,}\S/.test(raw)) {
      flushParagraph();
      code.push(raw.replace(/^ {2}/, ""));
    } else {
      flushCode();
      paragraph.push(raw.trim());
    }
  }
  flushParagraph();
  flushCode();
  return out.join("\n\n");
}

const cell = (s) => inline(s.replace(/\s+/g, " ").trim()).replace(/\|/g, "\\|");
const isShort = (m) => !m.comment.includes("\n") && m.comment.length <= 180;

const md = [];
md.push("# C ABI reference (`pnp.h`)");
md.push(
  "This page is generated from [`pnp.h`](https://github.com/cardananium/party-night-prover/blob/main/rust/crates/host/pnp-ffi/include/pnp.h) by `website/scripts/c-abi.mjs` and is never edited by hand: " +
    "change the header's comments and run `npm run c-abi` in `website/`. The header is the specification; this page shows each declaration with the comment that documents it, in the header's order.",
);
md.push(prose(preamble));
for (let i = 0; i < items.length; i += 1) {
  const item = items[i];
  if (item.marker) md.push(`## ${item.marker}`);

  if (item.kind === "macro") {
    // A run of macros with short comments is one table; a macro with a long comment is a section of its own.
    if (!isShort(item)) {
      md.push(`### ${item.name}`);
      md.push("```c\n" + `#define ${item.name}${item.value ? " " + item.value : ""}` + "\n```");
      md.push(prose(item.comment));
      continue;
    }
    const run = [item];
    while (i + 1 < items.length && items[i + 1].kind === "macro" && !items[i + 1].marker && isShort(items[i + 1])) {
      run.push(items[i + 1]);
      i += 1;
    }
    const first = run[0].name;
    const last = run[run.length - 1].name;
    md.push(`### Constants: \`${first}\`${run.length > 1 ? ` to \`${last}\`` : ""}`);
    md.push(
      ["| Name | Value | Meaning |", "| --- | --- | --- |", ...run.map((m) => `| \`${m.name}\` | ${m.value ? "`" + m.value.replace(/\|/g, "\\|") + "`" : ""} | ${cell(m.comment)} |`)].join("\n"),
    );
    continue;
  }

  // A declaration without a comment is shown bare, with no pointer to a neighbour's comment.
  md.push(`### ${item.name}`);
  md.push("```c\n" + item.code.replace(/\s+$/, "") + "\n```");
  md.push(prose(item.comment));
}

const page = md.filter((s) => s !== "").join("\n\n") + "\n";

if (process.argv.includes("--check")) {
  let current = "";
  try {
    current = readFileSync(OUTPUT, "utf8");
  } catch {
    // reported below
  }
  if (current !== page) {
    console.error("docs/api/c-abi.md is not what pnp.h produces: run `npm run c-abi` in website/ and commit the result");
    process.exit(1);
  }
  console.log("c-abi: docs/api/c-abi.md is current");
} else {
  writeFileSync(OUTPUT, page);
  console.log(`c-abi: wrote ${OUTPUT} (${items.length} declarations)`);
}
