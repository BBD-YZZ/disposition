import { createLucideIcon, type LucideIcon } from "lucide-react";
import { siVirustotal } from "simple-icons";

import { CyberspaceSearchIcon } from "@/components/cyberspace-search-icon";

const marks = new Map<string, LucideIcon>([
  [
    "fofa",
    createLucideIcon("FofaMark", [
      ["path", { d: "M8.2 19.5a8.5 8.5 0 1 1 7.6 0", key: "outer-ring" }],
      ["circle", { cx: "12", cy: "11.9", r: "4.6", key: "inner-ring" }],
      ["path", { d: "M12 16.5v5", key: "stem" }],
    ]),
  ],
  [
    "hunter_qax",
    createLucideIcon("QaxMark", [
      [
        "path",
        {
          d: "M2.5 5.8c1-.6 2.1-1 3.3-1.4l.6-1 2.9-.2c.6-.6 1.4-.9 2.1-.8l-.1 1.1c3.3 2 6 4.8 9.1 6.6l1.1.5v8.1a2.8 2.8 0 0 1-2.8 2.8H8.4v-.8c0-1 .7-1.6 1.8-1.6h1.7c.8 0 1-.5.5-1.1-1.4-1.5-2.1-3.2-2.6-5.1-.5-2-1.5-2.8-3.2-3-.7-.1-1.2.2-1.9.2-.7 0-1-.5-1.1-1.5-.5-.7-.9-1.6-1.1-2.8Z",
          fill: "currentColor",
          fillOpacity: ".16",
          strokeWidth: "1.4",
          key: "profile",
        },
      ],
      [
        "path",
        {
          d: "m12.4 11.9 1.1-.6v3.6m-1.1 0h2.1m2.9-4v2.2a.9.9 0 0 0 1.8 0v-1.2m-2.6 6 1.1-.6v3.1",
          strokeWidth: "1.25",
          key: "binary",
        },
      ],
    ]),
  ],
  [
    "hunter_how",
    createLucideIcon("HunterHowMark", [
      ["circle", { cx: "12", cy: "12", r: "7.8", key: "outer-ring" }],
      ["circle", { cx: "12", cy: "12", r: "3.7", key: "inner-ring" }],
      ["path", { d: "M12 1.8v4.3m0 11.8v4.3M1.8 12h4.3m11.8 0h4.3", key: "aim" }],
    ]),
  ],
  [
    "shodan",
    createLucideIcon("ShodanMark", [
      ["circle", { cx: "13.1", cy: "6.6", r: "4", key: "top" }],
      ["circle", { cx: "6.4", cy: "10.3", r: "4", key: "left" }],
      ["circle", { cx: "16.5", cy: "16.7", r: "4.9", key: "bottom" }],
    ]),
  ],
  [
    "zoomeye",
    createLucideIcon("ZoomEyeMark", [
      [
        "path",
        {
          d: "M2 6.4c3.3.3 6.1-2.5 10.3-2.5 4.1 0 7.2 2.7 8.1 6.5.5 2.4 1 4.4 2.1 6.7-3.4-.2-5.3 2.4-9.7 2.4-4.4 0-7.3-2.7-8.4-6.8C3.8 10.2 3.1 8 2 6.4Z",
          key: "eye",
        },
      ],
      ["circle", { cx: "12.7", cy: "11.6", r: "3", key: "pupil" }],
    ]),
  ],
  [
    "quake_360",
    createLucideIcon("QuakeMark", [
      ["circle", { cx: "10.9", cy: "11.8", r: "8.7", key: "ring" }],
      ["path", { d: "M16.9 18.1c1.6 1.3 3.2 1.9 5 1.9", key: "tail" }],
      ["path", { d: "M10.9 8v7.6m-3.8-3.8h7.6", strokeWidth: "2.6", key: "cross" }],
    ]),
  ],
  [
    "virustotal",
    createLucideIcon("VirusTotalMark", [
      ["path", { d: siVirustotal.path, fill: "currentColor", stroke: "none", key: "mark" }],
    ]),
  ],
  [
    "chaos",
    createLucideIcon("ChaosMark", [
      ["circle", { cx: "12", cy: "12", r: "9.5", opacity: ".35", key: "disc" }],
      [
        "path",
        {
          d: "M12 5.4c-3.4 0-5.5 2.9-4.3 5.5m10.9 1.1c0-3.4-2.9-5.5-5.5-4.3M12 18.6c3.4 0 5.5-2.9 4.3-5.5M5.4 12c0 3.4 2.9 5.5 5.5 4.3",
          key: "spiral",
        },
      ],
    ]),
  ],
  [
    "securitytrails",
    createLucideIcon("SecurityTrailsMark", [
      ["circle", { cx: "12", cy: "12", r: "9.5", key: "disc" }],
      ["path", { d: "M11.7 8.2h-3c-2.5 0-2.8 2.8-.2 3.6l1.2.4c2.2.7 2.1 3.6-.7 3.6-1 0-2-.3-2.8-.9", key: "s" }],
      ["path", { d: "M10.8 8.2h7.2m-3.2 0v7.6", key: "t" }],
    ]),
  ],
]);

export function ProviderLogo({ id }: { id: string }) {
  const Mark = marks.get(id) ?? CyberspaceSearchIcon;
  return (
    <span
      aria-hidden="true"
      className="grid size-9 shrink-0 place-items-center rounded-lg bg-[var(--signal-trace)]/8 text-[var(--signal-trace)] ring-1 ring-indigo-500/15 dark:bg-[var(--signal-trace)]/10 dark:ring-indigo-400/20"
    >
      <Mark className="size-5" strokeWidth={1.75} />
    </span>
  );
}
