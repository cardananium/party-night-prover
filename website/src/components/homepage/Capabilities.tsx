// "What it provides": what the prover gives an application, in five cards (Memory, Keys,
// Control of a call, Devices, Trust). The cards come from src/data/capabilities.ts: each has a
// line on what the group gives and a link for each item to the section that explains it. The
// detail is on the linked pages. Nothing here compares with another prover: that is the next
// section, with its sources.
import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import { CAPABILITY_GROUPS } from "@site/src/data/capabilities";
import Icon from "./icons";
import { sourceHref, usePageLinks } from "./Sources";
import styles from "./capabilities.module.css";

export default function Capabilities(): ReactNode {
  const pages = usePageLinks();
  return (
    <div className={styles.box}>
      <div className={styles.groups}>
        {CAPABILITY_GROUPS.map((group) => (
          <section key={group.id} className={styles.group} aria-labelledby={`capability-${group.id}`}>
            <div className={styles.head}>
              <span className={styles.groupIcon}>
                <Icon name={group.icon} className={styles.groupSvg} />
              </span>
              <h3 id={`capability-${group.id}`} className={styles.groupTitle}>
                {group.title}
              </h3>
            </div>
            <p className={styles.groupIntro}>{group.intro}</p>
            <ul className={styles.items}>
              {group.items.map((item) => (
                <li key={item.title} className={styles.item}>
                  <Icon name={item.icon} className={styles.itemSvg} />
                  <Link to={sourceHref(pages, item.read)} title={item.text.replace("2^k", "2ᵏ")}>
                    {item.title}
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </div>
  );
}
