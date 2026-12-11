// Tests of scripts/snippets.mjs, run on small fixtures: `npm test` (node --test).
// The checker is what keeps the guides from drifting, so each way it must refuse is pinned here.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const script = join(dirname(fileURLToPath(import.meta.url)), "snippets.mjs");

const SNIPPET = `import { open } from "pkg";
// #region use
import { open as o } from "pkg";
// #endregion
async function f() {
  // #region use
  const x = await o();   // the comment
  x.close();
  // #endregion
}
`;
const FENCE = "```";

// Run the script on a fixture: files maps "pages/<page>" and "snippets/<file>" to their text.
function run(files, args = ["--check"], pages = "page.md") {
  const dir = mkdtempSync(join(tmpdir(), "snippets-test-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  const result = spawnSync(process.execPath, [script, ...args], {
    encoding: "utf8",
    env: { ...process.env, PNP_SNIPPETS_DOCS: join(dir, "pages"), PNP_SNIPPETS_DIR: join(dir, "snippets"), PNP_SNIPPETS_REPO: dir, PNP_SNIPPETS_PAGES: pages },
  });
  return { ...result, read: (name) => readFileSync(join(dir, name), "utf8") };
}

const page = (marker, body, lang = "js") => `# Page\n\n${marker}\n${FENCE}${lang}\n${body}\n${FENCE}\n`;
const GOOD = 'import { open as o } from "pkg";\n\nconst x = await o();   // the comment\nx.close();';

test("a page that shows its region passes", () => {
  const r = run({ "pages/page.md": page("<!-- snippet: a.ts#use -->", GOOD), "snippets/a.ts": SNIPPET });
  assert.equal(r.status, 0, r.stderr);
});

test("a block that differs from its region fails, and writing repairs it", () => {
  const files = { "pages/page.md": page("<!-- snippet: a.ts#use -->", "const x = 1;"), "snippets/a.ts": SNIPPET };
  const r = run(files);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /not what a\.ts#use says/);
  const w = run(files, []);
  assert.equal(w.status, 0, w.stderr);
  assert.ok(w.read("pages/page.md").includes(GOOD));
});

test("a js, ts or rust block without a marker fails, unless it says why it is no example", () => {
  const files = { "pages/page.md": page("", "const x = 1;"), "snippets/a.ts": "" };
  assert.match(run(files).stderr, /block without a marker/);
  const ok = run({ ...files, "pages/page.md": page("<!-- snippet: unchecked: a bundler's configuration -->", "const x = 1;") });
  assert.equal(ok.status, 0, ok.stderr);
  const bare = run({ ...files, "pages/page.md": page("<!-- snippet: unchecked -->", "const x = 1;") });
  assert.match(bare.stderr, /must say why/);
  assert.equal(run({ ...files, "pages/page.md": page("", "echo hi", "sh") }).status, 0);
});

test("a region that no page shows, and a region that does not exist, fail", () => {
  const orphan = run({ "pages/page.md": "# Page\n", "snippets/a.ts": SNIPPET });
  assert.match(orphan.stderr, /region "use" is not shown by any page/);
  const missing = run({ "pages/page.md": page("<!-- snippet: a.ts#nope -->", GOOD), "snippets/a.ts": SNIPPET });
  assert.match(missing.stderr, /no region "nope"/);
});

test("an unclosed or stray region marker fails", () => {
  const open = run({ "pages/page.md": "# Page\n", "snippets/a.ts": "// #region a\nx;\n" });
  assert.match(open.stderr, /never closed/);
  const stray = run({ "pages/page.md": "# Page\n", "snippets/a.ts": "x;\n// #endregion\n" });
  assert.match(stray.stderr, /#endregion without a #region/);
});

test("type syntax in a block shown as js fails; the same block shown as ts passes", () => {
  const ts = "// #region a\nconst x: number = 1;\n// #endregion\n";
  const asJs = run({ "pages/page.md": page("<!-- snippet: a.ts#a -->", "const x: number = 1;"), "snippets/a.ts": ts });
  assert.match(asJs.stderr, /is not JavaScript/);
  const asTs = run({ "pages/page.md": page("<!-- snippet: a.ts#a -->", "const x: number = 1;", "ts"), "snippets/a.ts": ts });
  assert.equal(asTs.status, 0, asTs.stderr);
});

test("a substitution rewrites the text, and one that matches nothing fails", () => {
  const files = (marker, body) => ({ "pages/page.md": page(marker, body), "snippets/a.ts": SNIPPET });
  const body = GOOD.replaceAll("pkg", "/dist/pkg.js");
  const ok = run(files("<!-- snippet: a.ts#use pkg => /dist/pkg.js -->", body));
  assert.equal(ok.status, 0, ok.stderr);
  const none = run(files("<!-- snippet: a.ts#use nothing => x -->", GOOD));
  assert.match(none.stderr, /does not occur/);
});

test("a marker not followed by a fenced block fails", () => {
  const r = run({ "pages/page.md": "# Page\n\n<!-- snippet: a.ts#use -->\nSome text.\n", "snippets/a.ts": SNIPPET });
  assert.match(r.stderr, /not followed by a fenced block/);
});

const KOTLIN = "// #region demo\nfun f() {\n    call()\n}\n// #endregion\n";
const COMPILED = "<!-- snippet: unchecked: compiled in src/Guide.kt#demo -->";

test("a block compiled in a repository file is that file's region: drift fails, writing repairs it", () => {
  const files = { "snippets/a.ts": "", "src/Guide.kt": KOTLIN };
  const ok = run({ ...files, "pages/page.md": page(COMPILED, "fun f() {\n    call()\n}", "kotlin") });
  assert.equal(ok.status, 0, ok.stderr);
  const stale = { ...files, "pages/page.md": page(COMPILED, "fun f() {}", "kotlin") };
  const r = run(stale);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /not what src\/Guide\.kt#demo says/);
  const w = run(stale, []);
  assert.equal(w.status, 0, w.stderr);
  assert.ok(w.read("pages/page.md").includes("fun f() {\n    call()\n}"));
});

test("a block compiled in a file that is not there, or in a region that is not there, fails; so does a region no page shows", () => {
  const block = page(COMPILED, "x", "kotlin");
  assert.match(run({ "snippets/a.ts": "", "pages/page.md": block }).stderr, /no such file in the repository/);
  const other = "// #region other\nx\n// #endregion\n";
  assert.match(run({ "snippets/a.ts": "", "src/Guide.kt": other, "pages/page.md": block }).stderr, /no region "demo" in src\/Guide\.kt/);
  const two = KOTLIN + "// #region unused\ny\n// #endregion\n";
  const orphan = run({ "snippets/a.ts": "", "src/Guide.kt": two, "pages/page.md": page(COMPILED, "fun f() {\n    call()\n}", "kotlin") });
  assert.match(orphan.stderr, /src\/Guide\.kt: the region "unused" is not shown by any page/);
});
