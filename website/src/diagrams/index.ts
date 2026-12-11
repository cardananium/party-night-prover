// The site's own drawings of the pages' Mermaid diagrams, by the name a block's
// `%% site: <name>` line gives. A block without the line, or whose name is not here, is
// drawn by Mermaid.
import type { DiagramSpec } from "@site/src/components/diagrams/kit/types";
import { artefactFetch } from "./artefact-fetch";
import { batchedTransforms } from "./batched-transforms";
import { blocksAndBudget } from "./blocks-and-budget";
import { browserRuntime } from "./browser-runtime";
import { callFlow } from "./call-flow";
import { callStates } from "./call-states";
import { commitmentsInFlight } from "./commitments-in-flight";
import { frameBudget } from "./frame-budget";
import { gpuProbe } from "./gpu-probe";
import { keyIndexForms } from "./key-index-forms";
import { largeProofWork } from "./large-proof-work";
import { memoryAndStorage } from "./memory-and-storage";
import { montgomeryLimbs } from "./montgomery-limbs";
import { msmSkewFold } from "./msm-skew-fold";
import { nativeHosts } from "./native-hosts";
import { numeratorWindowProgram } from "./numerator-window-program";
import { pagedPass } from "./paged-pass";
import { phoneGpus } from "./phone-gpus";
import { planning } from "./planning";
import { ringGrowth } from "./ring-growth";
import { scratchCipher } from "./scratch-cipher";
import { transactionProofs } from "./transaction-proofs";
import { transformsOnTheGpu } from "./transforms-on-the-gpu";
import { writeBehind } from "./write-behind";

export const DIAGRAMS: Record<string, DiagramSpec> = Object.fromEntries(
  [
    artefactFetch,
    batchedTransforms,
    blocksAndBudget,
    browserRuntime,
    callFlow,
    callStates,
    commitmentsInFlight,
    frameBudget,
    gpuProbe,
    keyIndexForms,
    largeProofWork,
    memoryAndStorage,
    montgomeryLimbs,
    msmSkewFold,
    nativeHosts,
    numeratorWindowProgram,
    pagedPass,
    phoneGpus,
    planning,
    ringGrowth,
    scratchCipher,
    transactionProofs,
    transformsOnTheGpu,
    writeBehind,
  ].map((spec) => [spec.id, spec]),
);
