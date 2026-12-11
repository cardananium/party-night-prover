// Small line icons of the home page, drawn on a 24-unit grid in the current colour.
import type { ReactNode } from "react";

export type IconName =
  | "device"
  | "budget"
  | "gpu"
  | "verify"
  | "pause"
  | "check"
  | "caps"
  | "disk"
  | "key"
  | "index"
  | "files"
  | "hash"
  | "progress"
  | "stop"
  | "ring"
  | "server"
  | "lock"
  | "equal";

const PATHS: Record<IconName, ReactNode> = {
  device: (
    <>
      <rect x="6.5" y="2.5" width="11" height="19" rx="2.5" />
      <path d="M10.5 18.5h3" />
      <path d="M10.4 11.2V10a1.6 1.6 0 0 1 3.2 0v1.2" />
      <rect x="9.6" y="11.2" width="4.8" height="3.6" rx="0.8" />
    </>
  ),
  budget: (
    <>
      <path d="M4 16.5a8 8 0 1 1 16 0" />
      <path d="M12 16.5l4-5" />
      <path d="M3.5 20.5h17" />
    </>
  ),
  gpu: (
    <>
      <rect x="6" y="6" width="12" height="12" rx="2" />
      <rect x="9.5" y="9.5" width="5" height="5" rx="0.8" />
      <path d="M9 2.5v3.5M15 2.5v3.5M9 18v3.5M15 18v3.5M2.5 9H6M2.5 15H6M18 9h3.5M18 15h3.5" />
    </>
  ),
  verify: (
    <>
      <path d="M12 2.8l7.2 2.7v5.6c0 4.6-3 8.3-7.2 10.1-4.2-1.8-7.2-5.5-7.2-10.1V5.5z" />
      <path d="M8.6 12.1l2.4 2.4 4.6-4.8" />
    </>
  ),
  pause: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M10 8.8v6.4M14 8.8v6.4" />
    </>
  ),
  caps: (
    <>
      <path d="M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1" />
      <circle cx="15" cy="7" r="2" />
      <circle cx="9" cy="12" r="2" />
      <circle cx="17" cy="17" r="2" />
    </>
  ),
  check: (
    <>
      <rect x="5" y="4" width="14" height="17" rx="2" />
      <path d="M9 4V2.8h6V4" />
      <path d="M8.8 12.6l2.2 2.2 4.2-4.4" />
    </>
  ),
  disk: (
    <>
      <ellipse cx="12" cy="6" rx="7" ry="2.8" />
      <path d="M5 6v6c0 1.55 3.13 2.8 7 2.8s7-1.25 7-2.8V6" />
      <path d="M5 12v6c0 1.55 3.13 2.8 7 2.8s7-1.25 7-2.8v-6" />
    </>
  ),
  key: (
    <>
      <circle cx="7.6" cy="12" r="3.6" />
      <path d="M11.2 12H21M17.4 12v3.2M20.9 12v2.2" />
    </>
  ),
  index: (
    <>
      <rect x="3.5" y="4" width="17" height="4.5" rx="1.2" />
      <path d="M5 8.5V19a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8.5" />
      <path d="M10 12.8h4" />
    </>
  ),
  files: (
    <>
      <path d="M7 3.5h7l4 4V20a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1z" />
      <path d="M14 3.5v4h4" />
      <path d="M9 12h6M9 15.5h6" strokeDasharray="2.4 2.2" />
    </>
  ),
  hash: (
    <>
      <path d="M9.6 4.5L8 19.5M16 4.5l-1.6 15" />
      <path d="M4.5 9h15M4 15h15" />
    </>
  ),
  progress: (
    <>
      <rect x="3" y="9" width="18" height="6" rx="3" />
      <path d="M6.2 12h5.6" strokeWidth="2.6" />
    </>
  ),
  stop: (
    <>
      <circle cx="12" cy="12" r="9" />
      <rect x="9" y="9" width="6" height="6" rx="1.2" />
    </>
  ),
  ring: (
    <>
      <rect x="3" y="4.5" width="18" height="15" rx="2" />
      <path d="M3 9h18" />
      <circle cx="12" cy="14.2" r="1.5" />
      <circle cx="12" cy="14.2" r="4" strokeDasharray="2.2 2.2" />
    </>
  ),
  server: (
    <>
      <rect x="4" y="4" width="16" height="6.5" rx="1.6" />
      <rect x="4" y="13.5" width="16" height="6.5" rx="1.6" />
      <path d="M7.5 7.25h.01M7.5 16.75h.01M11 7.25h6M11 16.75h6" />
    </>
  ),
  lock: (
    <>
      <rect x="5" y="10.5" width="14" height="10" rx="2" />
      <path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5M12 14.5v2.5" />
    </>
  ),
  equal: (
    <>
      <rect x="2.8" y="7" width="6.2" height="10" rx="1.4" />
      <rect x="15" y="7" width="6.2" height="10" rx="1.4" />
      <path d="M11 10.5h2M11 13.5h2" />
    </>
  ),
};

export default function Icon({ name, className }: { name: IconName; className?: string }): ReactNode {
  return (
    <svg className={className} viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      {PATHS[name]}
    </svg>
  );
}
