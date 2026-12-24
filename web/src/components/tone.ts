/** 语气色：一处定义，仪表、卡片、索引栏共用。 */
export type Tone = "primary" | "ok" | "warn" | "bad" | "trace";

export const TONE_COLOR: Record<Tone, string> = {
  primary: "var(--primary)",
  ok: "var(--signal-ok)",
  warn: "var(--signal-warn)",
  bad: "var(--signal-bad)",
  trace: "var(--signal-trace)",
};
