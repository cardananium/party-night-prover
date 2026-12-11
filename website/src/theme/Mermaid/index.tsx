// Wraps the theme's Mermaid component. A ```mermaid block whose source carries a
// `%% site: <name>` comment line is drawn by the site's own drawing of that name, from the
// same source: the crate graph by its own component, every other one by the diagram kit
// (flows, sequences, lanes of bars) from a spec in src/diagrams/. The page stays plain
// Markdown that GitHub renders with its own Mermaid (which ignores the comment). A block
// without the comment, with a name the site does not know, with syntax the readers do not
// take, or whose nodes no longer match its spec, is drawn by Mermaid as before.
import type { ReactNode } from "react";
import OriginalMermaid from "@theme-original/Mermaid";
import { parseFlowchart, siteMarker } from "@site/src/components/diagrams/flowchart";
import CrateLayers, { acceptsCrateLayers } from "@site/src/components/diagrams/CrateLayers";
import FlowDiagram from "@site/src/components/diagrams/kit/FlowDiagram";
import LanesDiagram, { lanesMatches } from "@site/src/components/diagrams/kit/LanesDiagram";
import SequenceDiagram, { sequenceMatches } from "@site/src/components/diagrams/kit/SequenceDiagram";
import { specMatches } from "@site/src/components/diagrams/kit/layout";
import { parseGantt, parseSequence, parseState } from "@site/src/components/diagrams/kit/sources";
import { DIAGRAMS } from "@site/src/diagrams";

/** The props of the theme's component: the block's source. */
interface Props {
  value: string;
}

function siteDrawing(name: string, source: string): ReactNode | null {
  if (name === "crate-layers") {
    const graph = parseFlowchart(source);
    return graph && acceptsCrateLayers(graph) ? <CrateLayers graph={graph} /> : null;
  }
  const spec = DIAGRAMS[name];
  if (!spec) return null;
  const head = source.trimStart();
  if (spec.kind === "sequence") {
    const seq = head.startsWith("sequenceDiagram") ? parseSequence(source) : null;
    return seq && sequenceMatches(seq, spec) ? <SequenceDiagram seq={seq} spec={spec} /> : null;
  }
  if (spec.kind === "lanes") {
    const chart = head.startsWith("gantt") ? parseGantt(source) : null;
    return chart && lanesMatches(chart, spec) ? <LanesDiagram chart={chart} spec={spec} /> : null;
  }
  const graph = head.startsWith("stateDiagram") ? parseState(source) : parseFlowchart(source);
  return graph && specMatches(graph, spec) ? <FlowDiagram graph={graph} spec={spec} /> : null;
}

export default function Mermaid(props: Props): ReactNode {
  const name = siteMarker(props.value);
  const drawing = name ? siteDrawing(name, props.value) : null;
  return drawing ?? <OriginalMermaid {...props} />;
}
