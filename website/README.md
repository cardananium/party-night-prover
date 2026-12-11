# The documentation site

The site at <https://cardananium.github.io/party-night-prover/> is built with
[Docusaurus](https://docusaurus.io/) from the pages in [`../docs`](../docs), read in
place, plus three generated references. `.github/workflows/docs.yml` builds and
deploys it on every push to `main` and every `v*` tag.

Read this file before you add a page, change an example in a guide or build the site.

## What is where

| Path | What |
| --- | --- |
| `docusaurus.config.ts` | The site's configuration. The docs plugin reads `../docs` and publishes only the pages listed in `PUBLIC_PAGES` (in `public-pages.mjs`). Add a page to the list to publish it. A page that is not listed is not part of the site. |
| `sidebars.ts` | The sidebar: the order of the pages, in the categories "Getting started", "Concepts", "Guides" and "API reference". Architecture and Performance are categories inside "Concepts": `docs/architecture.md` and `docs/performance.md` are their indexes, and the pages of `docs/architecture/` and `docs/performance/` are their items. |
| `plugins/repo-links.mjs` | Keeps the repository-relative links of the pages (`../SECURITY.md`, `../packages/web/README.md`) working on GitHub and turns them into links into the repository on the site. |
| `src/pages/index.tsx`, `src/css/` | The home page and the theme. The home page shows the docs sidebar as its table of contents and a card for every published page. |
| `src/components/homepage/`, `src/data/` | The home page's figures and tables, and the numbers they draw. [The home page](#the-home-page) lists them. |
| `home-chapters.mjs`, `plugins/home-index.mjs` | The home page's "Where to look": every page of `PUBLIC_PAGES` in a group, with one line on what it is for. The plugin adds each page's title and link from the docs. It fails the build when a published page has no card or a card names a page that is not published. |
| `src/theme/Mermaid/`, `src/components/diagrams/`, `src/diagrams/` | The site's own drawings of the Mermaid diagrams that carry a `%% site: <name>` line (below): the crate graph's component, and a small diagram kit (`components/diagrams/kit/`: flow, state, sequence and lanes drawings) with one spec per diagram in `src/diagrams/`. Every other Mermaid block is drawn by Mermaid. |
| `scripts/rustdoc.sh` | `cargo doc --no-deps` for the public crates into `static/api/rust`. |
| `scripts/typedoc.sh` | TypeDoc for the four npm packages into `static/api/js`. |
| `scripts/c-abi.mjs` | Renders `rust/crates/host/pnp-ffi/include/pnp.h` as `../docs/api/c-abi.md` (committed). |
| `scripts/check-links.mjs` | Checks every local link of the built site, the generated reference included. `npm run build` runs it as its last step. |
| `scripts/snippets.mjs` | Keeps the code blocks of the guides equal to the snippets (below). `npm run snippets` rewrites the pages, and `--check` only compares. `npm test` runs its tests (`scripts/snippets.test.mjs`). |
| `snippets/` | The code of the guides, as files that are compiled. The TypeScript files, for the browser, extension and React Native pages, are type-checked against the packages' declarations. `rust.rs`, for the Rust page, is compiled as an example of the crate `pnp-doc-snippets`. |

## The home page

`src/components/homepage/` and `src/data/` hold what the home page draws above "Where to
look", in this order:

- under the buttons, three figures (`HeroFigures.tsx`), computed at render and never typed:
  the largest speed-up over the scenarios of `src/data/benchmarks.ts` where both provers
  finished (the ratio of the medians of one scenario) with the phone's shielded transfer
  beside it; the largest k this library proved in a browser where Midnight's wasm prover did
  not, with the k at which that prover ran out of memory; and the hosts, counted and listed
  from the "Start" group of `home-chapters.mjs` (the chapter cards' data, so the two cannot
  drift). A figure whose scenarios the data does not have is left out;
- "What it provides": what the prover gives an application, in five cards (Memory, Keys,
  Control of a call, Devices, Trust). `src/data/capabilities.ts` holds them. A card has a
  line on what the group gives and a link for each item to the section of a published page
  that explains it, with the item's sentence as the link's tooltip;
- "Capabilities beside Midnight's provers": a matrix of what this library, Midnight's proof
  server and Midnight's wasm prover offer a developer. `src/data/midnight-comparison.ts`
  holds it. Each mark for a Midnight prover has a note that names a package and its version,
  or the command line or the routes of a container and its version, and says when they were
  read. A capability whose Midnight side cannot be checked from such a source is left out
  of the matrix and appears only among the capabilities. The wording is "not available in
  version X", and the matrix is read again when Midnight publishes a new version. The table
  opens on its first four rows with the sources of those rows, and "Show all" adds the rest
  with theirs;
- the comparison with Midnight's provers on one contract call, from the benchmark page;
- the peak memory of one proof by circuit size, as a line chart: the resident prover
  against the paged prover at a fixed memory budget, from the "Measured memory" table of
  `docs/architecture/paged-prover.md`;
- "Where it runs": the host matrix.

`src/data/home-figures.ts` holds every number the home page draws. Each number carries
the published page and section it comes from, and the figure links to that section. A
number that no published page states does not belong there.

`src/data/benchmarks.ts` holds the comparison, filled from the tables of the benchmark
page. While it has no scenario, the home page shows nothing for it.

"Where to look" has six groups: "Start", "How it works", "Performance", "Understand",
"Configure and build" and "Reference". "How it works" holds the Architecture pages: a
link to the overview, `docs/architecture.md`, and a card for each page of
`docs/architecture/`. "Performance" holds `docs/performance.md` and the pages of
`docs/performance/` in the same way.

## Build it

You need Node 20 or newer, and the Rust toolchain of `rust-toolchain.toml` for the Rust
reference.

```sh
cd website
npm ci
npm run api       # rustdoc, TypeDoc and the C ABI page (the first two are slow)
npm run build     # fails when a page differs from its snippets, on a broken link or anchor
                  # of the pages, and on a dead link anywhere in the built output
npm run serve     # the built site at http://localhost:3000/party-night-prover/
```

The generated reference under `static/api/` is not committed. Without it the pages still
compile, but the API menu items point at files that are not there, and the link check at
the end of `npm run build` reports them. Run `npm run rustdoc` and `npm run typedoc`
first, as the workflow does. `npm run start` serves the guide with live reload and needs
neither.

After a change to the comments of `pnp.h`, run `npm run c-abi` and commit the result. The
workflow fails when `docs/api/c-abi.md` is not what the header produces.

## Writing pages

The pages in `docs/` are plain Markdown that must read well on GitHub as well as on the
site:

- no front matter and no JSX;
- repository-relative links to files outside `docs/`;
- relative links between pages that name the other page's file and a heading anchor.

The first heading is the page's title.

To add a page, list its path in `PUBLIC_PAGES`, give it a place in `sidebars.ts` and add a
card for it to `home-chapters.mjs`. The build fails without the card.

### Diagrams

A diagram is a ```` ```mermaid ```` block, which GitHub and the site both draw. A block may name one
of the site's own drawings in a comment line after its first line, `%% site: <name>`; Mermaid
ignores the line, and the site draws the block itself. `crate-layers` is the crate graph's own
component. Every other name is a spec in `src/diagrams/<name>.ts`, drawn by the kit in
`src/components/diagrams/kit/`: cards with a kicker, a title and a subtitle (boxes, stacks,
cylinders, questions, terminals), solid or dashed curved edges with numbered badges, flow and state
diagrams on a grid with a wide and a narrow layout, sequence diagrams as lanes and numbered messages,
lanes of bars along one axis (a timeline, or a column cut into blocks) read from a Mermaid `gantt`
block, and numbered notes below the drawing.

A `gantt` block draws as lanes when it follows a small form: `dateFormat x`, one `section` per lane
(`section Group / Lane` puts the lane in a group of lanes) and one line per task,
`Label :active, id, 3, 2ms`, where the tag (`active` or `done`) and the id are optional, the start is an
integer or `after <id>` and the length is in `ms`. The units are only proportions and are never
printed. `active` marks the part the drawing is about and `done` a wait, drawn hatched. The tasks of
one lane must not overlap, and the spec's `badges` name tasks by their id.

A spec holds only presentation and the notes: where each card sits, its kicker, which cards and
edges carry a badge, and one note per badge, in the words of the page around the block. The titles,
subtitles, edge labels and messages are read from the block itself, so a change to the block's text
reaches the site at once. A spec places exactly the block's nodes (or participants); when the block
gains or loses one, or uses syntax the readers do not take, the site falls back to Mermaid's drawing
until the spec is updated. To draw a new block: add the marker line, write a spec beside the others
and register it in `src/diagrams/index.ts`.

### Code in the guides

An example in a guide is not typed into the page. Every `js`, `ts` and `rust` block of a
page is a region of a file under `snippets/`. The region is compiled against the API it
documents, so the page cannot drift from it:

```ts
// snippets/browser.ts
async function prove() {
  // #region prove
  const prover = await Prover.create({ network: "ledger-9" });
  // #endregion
}
```

````md
<!-- snippet: browser.ts#prove -->
```js
(the block is written by `npm run snippets`; do not edit it by hand)
```
````

A region may come in several parts with one name, for example an `import` at the top of
the file and the statements below it. The parts are joined with a blank line. A marker
may add substitutions (`<!-- snippet: file#region from => to -->`) for what a compiled
snippet cannot contain, such as the path an extension without a bundler imports from. A
block that is not an example of the API, such as a bundler's configuration, is marked
`<!-- snippet: unchecked: <reason> -->`. The pages stay plain Markdown: the markers are
HTML comments, invisible on GitHub, and the blocks hold the code.

To change an example, edit the region and run `npm run snippets`.
`npm run check-snippets`, a step of the workflow, fails when:

- a page differs from its region, or a `js`, `ts` or `rust` block has no marker;
- a region is missing, not shown by any page, or not closed;
- a block fenced as `js` is not JavaScript (a region is TypeScript source, but a block
  shown as `js` must not carry type syntax);
- a TypeScript file does not type-check against the declaration files the packages ship.
  Build them first; `npm run typedoc` does.

`npm run build` runs the first three checks as its first step.

The Rust regions are compiled by `cargo check --locked -p pnp-doc-snippets --examples` in
`rust/`. The file `snippets/rust.rs` is that crate's example, so a change to the API that
a guide shows fails there.
