import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import { useLocation } from "@docusaurus/router";
import { usePluginData } from "@docusaurus/useGlobalData";
import type { PropSidebar } from "@docusaurus/plugin-content-docs";
import DocSidebar from "@theme/DocSidebar";
import Layout from "@theme/Layout";

import Capabilities from "@site/src/components/homepage/Capabilities";
import Comparison from "@site/src/components/homepage/Comparison";
import { MemoryFigure } from "@site/src/components/homepage/MemoryFigure";
import HostMatrix from "@site/src/components/homepage/HostMatrix";
import Benchmarks, { hasBenchmarks } from "@site/src/components/homepage/Benchmarks";
import HeroArt from "@site/src/components/homepage/HeroArt";
import HeroFigures from "@site/src/components/homepage/HeroFigures";

import styles from "./index.module.css";

// What plugins/home-index.mjs hands the page: the docs sidebar and the chapter groups of
// home-chapters.mjs with each page's title and link.
interface Chapter {
  title: string;
  to: string;
  text: string;
  tags: string[];
}
interface Group {
  /** Set on the group of the hosts, which the home page's first figures read. */
  id?: string;
  title: string;
  intro: string;
  overview?: { title: string; to: string; text: string };
  chapters: Chapter[];
}
interface HomeData {
  sidebar: PropSidebar;
  groups: Group[];
}

function Greeting(): ReactNode {
  return (
    <header className={styles.greeting}>
      <div className={styles.hero}>
        <div className={styles.heroText}>
          <p className={styles.preview}>
            <span className={styles.previewTag}>0.x preview</span>
            <span>
              Experimental and not audited: use at your own risk. Interfaces may change until the first stable release.{" "}
              <Link className={styles.previewLink} to="/docs/security">
                Security
              </Link>
            </span>
          </p>
          <h1 className={styles.title}>Party Night Prover</h1>
          <p className={styles.lead}>
            Proves Midnight transactions with the resources the device has. You set a memory budget, and a proof stays inside
            it whatever the circuit's size, so a phone or a browser tab can prove large contracts.
          </p>
          <p className={styles.sublead}>
            A zero-knowledge prover that runs on the user's own device: in a browser tab, in a Chrome extension, on an iPhone
            or an Android phone, or natively in a program or a service.
          </p>
          <div className={styles.actions}>
            <Link className="button button--primary" to="/docs/getting-started">
              Get started
            </Link>
            <Link className="button button--outline button--primary" to="/docs/architecture">
              How it works
            </Link>
          </div>
        </div>
        <HeroArt className={styles.heroArt} />
      </div>
      <HeroFigures />
    </header>
  );
}

function Section({ id, title, intro, children }: { id: string; title: string; intro?: ReactNode; children: ReactNode }): ReactNode {
  return (
    <section className={styles.section} aria-labelledby={id}>
      <h2 id={id} className={styles.sectionTitle}>
        {title}
      </h2>
      {intro && <p className={styles.sectionIntro}>{intro}</p>}
      {children}
    </section>
  );
}

function Chapters({ groups }: { groups: Group[] }): ReactNode {
  return (
    <section className={styles.section} aria-labelledby="where-to-look">
      <h2 id="where-to-look" className={styles.sectionTitle}>
        Where to look
      </h2>
      {groups.map((group) => (
        <div key={group.title} className={styles.group}>
          <div className={styles.groupHead}>
            <h3 className={styles.groupTitle}>{group.title}</h3>
            <p className={styles.groupIntro}>{group.intro}</p>
            {group.overview && (
              <Link className={styles.overview} to={group.overview.to}>
                {group.overview.text}
                <span aria-hidden="true"> →</span>
              </Link>
            )}
          </div>
          <ul className={styles.cards}>
            {group.chapters.map((c) => (
              <li key={c.to}>
                <Link className={styles.card} to={c.to}>
                  <span className={styles.cardTitle}>
                    {c.title}
                    <span className={styles.cardArrow} aria-hidden="true">
                      →
                    </span>
                  </span>
                  <span className={styles.cardText}>{c.text}</span>
                  {c.tags.length > 0 && (
                    <span className={styles.tags}>
                      {c.tags.map((t) => (
                        <span key={t} className={styles.tag}>
                          {t}
                        </span>
                      ))}
                    </span>
                  )}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}

export default function Home(): ReactNode {
  const { sidebar, groups } = usePluginData("home-index") as HomeData;
  const { pathname } = useLocation();
  return (
    <Layout description="A zero-knowledge prover for Midnight transactions that works within the resources the device has: inside a memory budget you set, on a phone, in a browser tab or natively.">
      <div className={styles.page}>
        {/* The docs sidebar as the table of contents; on a phone it moves into the navbar menu, as on a docs page. */}
        <aside className={styles.sidebar}>
          <div className={styles.sidebarViewport}>
            <DocSidebar sidebar={sidebar} path={pathname} onCollapse={() => {}} isHidden={false} />
          </div>
        </aside>
        <main className={styles.main}>
          <div className={styles.content}>
            <Greeting />
            <Section
              id="what-it-provides"
              title="What it provides"
              intro="What an application can set, ask and control, in five groups. Each item links to the page that explains it.">
              <Capabilities />
            </Section>
            <Section
              id="beside-midnights-provers"
              title="Capabilities beside Midnight's provers"
              intro="Midnight publishes two provers: a proof server, a native program in a Docker image that a wallet calls over HTTP, and a WebAssembly prover on npm that its wallet SDK runs in a web worker. This table lists what each offers a developer in the versions named. A dash means the capability is not available in that version; every comparison has its source below the table.">
              <Comparison />
            </Section>
            {hasBenchmarks && (
              <Section id="beside-midnights-prover" title="Against Midnight's provers on the same contract call">
                <Benchmarks />
              </Section>
            )}
            <Section
              id="memory-by-circuit-size"
              title="Memory by circuit size"
              intro={
                <>
                  A proof at size k works on columns of 2<sup>k</sup> rows, so memory grows with the circuit. The paged prover keeps nothing of that size in memory.
                </>
              }>
              <MemoryFigure />
            </Section>
            <Section id="where-it-runs" title="Where it runs" intro="One code base on six hosts. Each guide ends with a proven transaction.">
              <HostMatrix />
            </Section>
            <Chapters groups={groups} />
          </div>
        </main>
      </div>
    </Layout>
  );
}
