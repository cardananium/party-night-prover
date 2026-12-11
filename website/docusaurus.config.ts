import path from "node:path";
import { existsSync } from "node:fs";
import { themes as prismThemes } from "prism-react-renderer";
import type { Config } from "@docusaurus/types";
import type * as Preset from "@docusaurus/preset-classic";
import repoLinks from "./plugins/repo-links.mjs";
import homeIndex from "./plugins/home-index.mjs";
import { PUBLIC_PAGES } from "./public-pages.mjs";
import { HOME_GROUPS } from "./home-chapters.mjs";

// Where the site is served from: GitHub Pages of the project repository.
const ORG = "cardananium";
const PROJECT = "party-night-prover";
const REPO_URL = `https://github.com/${ORG}/${PROJECT}`;
const BASE_URL = `/${PROJECT}/`;

// The pages the site publishes, read in place from ../docs, are listed in public-pages.mjs.
// The list is explicit: a page appears on the site only when it is named there, so nothing
// else that might sit in that directory can be published by accident.
const DOCS_DIR = path.resolve(__dirname, "../docs");
// A guard on the list itself: a numbered design note or any page with a date in its
// name is never a page of this site, whatever an edit to the list says.
const NEVER_PUBLIC = /(^|\/)(\d\d-|[^/]*\d{4}-\d{2}-\d{2})/;
for (const page of PUBLIC_PAGES) {
  if (NEVER_PUBLIC.test(page)) throw new Error(`docusaurus.config.ts: ${page} is not a public page`);
  if (!existsSync(path.join(DOCS_DIR, page))) throw new Error(`docusaurus.config.ts: the page docs/${page} does not exist`);
}

const config: Config = {
  title: "Party Night Prover",
  tagline: "A zero-knowledge prover for Midnight transactions that works inside a memory budget you set, on phones, in browsers and natively",
  favicon: "img/logo.svg",

  url: `https://${ORG}.github.io`,
  baseUrl: BASE_URL,
  organizationName: ORG,
  projectName: PROJECT,
  // GitHub Pages serves a directory's index.html, so every page is /path/index.html and every URL ends in a slash.
  trailingSlash: true,

  // A dead link is a failed build.
  onBrokenLinks: "throw",
  onBrokenAnchors: "throw",
  onDuplicateRoutes: "throw",

  markdown: {
    // The pages are plain Markdown that reads the same on GitHub: .md is CommonMark
    // (no JSX, no braces to escape), only .mdx is MDX.
    format: "detect",
    // ```mermaid blocks (architecture.md) render as diagrams, as they do on GitHub.
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: "throw",
      onBrokenMarkdownImages: "throw",
    },
  },

  i18n: { defaultLocale: "en", locales: ["en"] },

  themes: ["@docusaurus/theme-mermaid"],
  clientModules: ["./src/clientModules/d3-transition.ts"],

  // The home page shows the docs sidebar and a card for every public page (home-chapters.mjs).
  plugins: [[homeIndex, { publicPages: PUBLIC_PAGES, groups: HOME_GROUPS, sidebarId: "guide" }]],

  presets: [
    [
      "classic",
      {
        docs: {
          path: "../docs",
          include: PUBLIC_PAGES,
          routeBasePath: "docs",
          sidebarPath: "./sidebars.ts",
          editUrl: ({ docPath }: { docPath: string }) => `${REPO_URL}/edit/main/docs/${docPath}`,
          beforeDefaultRemarkPlugins: [
            [repoLinks, { repoRoot: path.resolve(__dirname, ".."), docsDir: DOCS_DIR, repoUrl: REPO_URL, ref: "main" }],
          ],
        },
        blog: false,
        theme: { customCss: "./src/css/custom.css" },
        sitemap: { changefreq: "weekly", priority: 0.5 },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    image: "img/logo.svg",
    colorMode: { respectPrefersColorScheme: true },
    navbar: {
      title: "Party Night Prover",
      logo: { alt: "Party Night Prover", src: "img/logo.svg" },
      items: [
        { type: "docSidebar", sidebarId: "guide", position: "left", label: "Docs" },
        {
          type: "dropdown",
          label: "API",
          position: "left",
          items: [
            { type: "doc", docId: "api/README", label: "Overview" },
            { type: "doc", docId: "api/c-abi", label: "C ABI (pnp.h)" },
            { to: "pathname:///api/rust/index.html", label: "Rust (rustdoc)" },
            { to: "pathname:///api/js/index.html", label: "JavaScript (TypeDoc)" },
          ],
        },
        { href: REPO_URL, label: "GitHub", position: "right" },
      ],
    },
    footer: {
      style: "dark",
      links: [
        {
          title: "Documentation",
          items: [
            { label: "Getting started", to: "/docs/getting-started" },
            { label: "Architecture", to: "/docs/architecture" },
            { label: "Security", to: "/docs/security" },
          ],
        },
        {
          title: "Reference",
          items: [
            { label: "C ABI", to: "/docs/api/c-abi" },
            { label: "Rust API", to: "pathname:///api/rust/index.html" },
            { label: "JavaScript API", to: "pathname:///api/js/index.html" },
          ],
        },
        {
          title: "Project",
          items: [
            { label: "Repository", href: REPO_URL },
            { label: "Security policy", href: `${REPO_URL}/blob/main/SECURITY.md` },
            { label: "License (Apache-2.0)", href: `${REPO_URL}/blob/main/LICENSE` },
          ],
        },
      ],
      copyright: `Party Night Prover is licensed under Apache-2.0.`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ["bash", "toml", "diff", "c", "kotlin", "java", "swift"],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
