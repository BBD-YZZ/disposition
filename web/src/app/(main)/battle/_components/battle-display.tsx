"use client";

import * as React from "react";

import { MonitorPlayIcon, RadarIcon } from "lucide-react";

import { PageHeader, Signal } from "@/components/instrument";
import { api } from "@/lib/api";
import type {
  Activity as ActivityRow,
  Asset,
  AttackChainReport,
  Finding,
  InterceptPending,
  Stats,
  Task,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const POLL_MS = 4000;
const THEME_KEY = "disposition-battle-theme";
const TASK_KEY = "disposition-battle-task";

type Theme = "nebula" | "ion";

// 作战大屏执行方：planner / 主对话(mainagent) / worker(work#N) / system 的真实聚合。
export type BattleWorker = {
  name: string;
  role: "planner" | "main" | "worker" | "system";
  count: number;
  tools: number;
  errors: number;
  lastTs: string;
  tokens: number;
  samples: ActivityRow[];
};

// 发给主题静态页的归一化模型：主题只认这些字段，不直接访问后端。
export interface RealModel {
  at: number;
  activeTask: Task | null;
  tasks: Task[];
  rows: ActivityRow[];
  pending: InterceptPending[];
  stats: Stats | null;
  findings: Finding[];
  assets: { total: number; recent: Asset[] };
  workers: BattleWorker[];
  activityTotal: number;
  tokens: number;
  // 当前选中任务的真实攻击链（离子回路直接渲染其中的节点与阶段）
  attackChain: AttackChainReport | null;
  attackChainTaskId: string | null;
}

function workerRole(name: string): BattleWorker["role"] {
  if (name === "planner") return "planner";
  if (name === "mainagent" || name === "main") return "main";
  if (name === "system") return "system";
  return "worker";
}

function tokenTotal(tokens: Task["tokens"] | undefined | null): number {
  if (!tokens) return 0;
  return (
    (Number(tokens.input_tokens) || 0) +
    (Number(tokens.output_tokens) || 0) +
    (Number(tokens.cache_read_tokens) || 0) +
    (Number(tokens.cache_write_tokens) || 0)
  );
}

function buildWorkers(stats: Stats | null, rows: ActivityRow[]): BattleWorker[] {
  const listed = stats?.activity_workers ?? [];
  if (listed.length > 0) {
    return listed
      .map((item) => {
        const name = (item.worker || "system").trim() || "system";
        return {
          name,
          role: workerRole(name),
          count: item.count ?? 0,
          tools: item.tools ?? 0,
          errors: item.errors ?? 0,
          lastTs: item.last_at ?? "",
          tokens: tokenTotal(item.tokens),
          samples: (item.samples ?? []).slice(0, 6),
        };
      })
      .sort((a, b) => b.count - a.count);
  }
  const map = new Map<string, BattleWorker>();
  for (const row of rows) {
    const name = (row.worker || "system").trim() || "system";
    const item =
      map.get(name) ??
      { name, role: workerRole(name), count: 0, tools: 0, errors: 0, lastTs: "", tokens: 0, samples: [] };
    item.count += 1;
    if (row.kind === "tool_use") item.tools += 1;
    if (row.is_error) item.errors += 1;
    if (!item.lastTs || Date.parse(row.ts) > Date.parse(item.lastTs)) item.lastTs = row.ts;
    if (item.samples.length < 6) item.samples.push(row);
    map.set(name, item);
  }
  return [...map.values()].sort((a, b) => b.count - a.count);
}

export function BattleDisplay() {
  const [theme, setTheme] = React.useState<Theme>("nebula");
  const [taskId, setTaskId] = React.useState<string>("auto");
  const [model, setModel] = React.useState<RealModel | null>(null);

  const frameRef = React.useRef<HTMLIFrameElement | null>(null);
  const modelRef = React.useRef<RealModel | null>(null);

  // 记住上次主题与任务选择。
  React.useEffect(() => {
    try {
      const t = localStorage.getItem(THEME_KEY);
      if (t === "nebula" || t === "ion") setTheme(t);
      const k = localStorage.getItem(TASK_KEY);
      if (k) setTaskId(k);
    } catch {
      /* ignore */
    }
  }, []);
  React.useEffect(() => {
    try {
      localStorage.setItem(THEME_KEY, theme);
      localStorage.setItem(TASK_KEY, taskId);
    } catch {
      /* ignore */
    }
  }, [theme, taskId]);

  const load = React.useCallback(async () => {
    const listed = await api.tasks().catch(() => null);
    const tasks = listed?.tasks ?? [];
    const running =
      tasks.find((item) => item.id === listed?.active) ??
      tasks.find((item) => item.status === "running") ??
      tasks[0] ??
      null;
    const active = taskId === "auto" ? running : (tasks.find((item) => item.id === taskId) ?? running);

    const [activity, pending, stats, findings, assets, attackChain] = await Promise.all([
      api.activity(active?.id, { limit: 240, tail: true }).catch(() => ({ items: [] as ActivityRow[], cursor: 0 })),
      api.interceptPending().catch(() => [] as InterceptPending[]),
      api.stats(active?.id).catch(() => null),
      active ? api.findings(active.id).catch(() => [] as Finding[]) : Promise.resolve([] as Finding[]),
      active
        ? api.taskAssets(active.id, "", 24, 0).catch(() => ({ assets: [] as Asset[], total: 0 }))
        : api.assets("", 24, 0).catch(() => ({ assets: [] as Asset[], total: 0 })),
      active ? api.attackChain(active.id).catch(() => null) : Promise.resolve(null),
    ]);

    const next: RealModel = {
      at: Date.now(),
      activeTask: active,
      tasks,
      rows: activity.items,
      pending,
      stats,
      findings,
      assets: { total: assets.total, recent: assets.assets },
      workers: buildWorkers(stats, activity.items),
      activityTotal: stats?.activity_total ?? activity.items.length,
      tokens: tokenTotal(active?.tokens),
      attackChain,
      attackChainTaskId: active?.id ?? null,
    };
    modelRef.current = next;
    setModel(next);
  }, [taskId]);

  React.useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  // 下发数据：iframe 就绪(theme-ready) 与模型更新时各推一次。
  const push = React.useCallback(() => {
    const win = frameRef.current?.contentWindow;
    if (!win || !modelRef.current) return;
    win.postMessage({ type: "real-data", model: modelRef.current }, window.location.origin);
  }, []);

  React.useEffect(() => {
    push();
  }, [model, push]);

  React.useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const data = event.data as { type?: string } | null;
      if (!data) return;
      if (data.type === "theme-ready") push();
      if (data.type === "switch-theme") setTheme((prev) => (prev === "nebula" ? "ion" : "nebula"));
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [push]);

  const active = model?.activeTask ?? null;
  const running = Boolean(active && active.status === "running" && !active.paused);
  const findings = model?.findings.length ?? 0;

  return (
    <div className="flex h-[calc(100svh-88px)] min-h-0 min-w-0 flex-1 flex-col gap-3 overflow-hidden">
      <PageHeader
        index="20"
        channel="BATTLE / DISPLAY"
        title="作战大屏"
        subtitle="星核蜘蛛 · 离子回路 · 真实任务数据"
        meta={
          <>
            <Signal tone={running ? "trace" : "ok"} label={running ? "执行中" : "就绪"} pulse={running} />
            <span className="tech text-[12px] text-muted-foreground tabular-nums">
              {active ? (active.name || active.description || active.id) : "无任务"}
            </span>
            <span className="tech text-[12px] text-muted-foreground tabular-nums">漏洞 {findings}</span>
            <span className="tech text-[12px] text-muted-foreground tabular-nums">
              {model ? new Date(model.at).toLocaleTimeString("zh-CN", { hour12: false }) : "--:--:--"}
            </span>
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <div className="inline-flex overflow-hidden rounded-lg border border-border/60">
          {(
            [
              { id: "nebula", label: "星核蜘蛛", icon: RadarIcon },
              { id: "ion", label: "离子回路", icon: MonitorPlayIcon },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTheme(item.id)}
              className={cn(
                "inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] transition-colors",
                theme === item.id
                  ? "bg-primary/15 text-primary"
                  : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
              )}
            >
              <item.icon className="size-3.5" />
              {item.label}
            </button>
          ))}
        </div>

        <label className="inline-flex items-center gap-2 rounded-lg border border-border/60 px-2.5 py-1.5 text-[12px] text-muted-foreground">
          任务
          <select
            value={taskId}
            onChange={(event) => setTaskId(event.target.value)}
            className="max-w-[240px] bg-transparent text-foreground outline-none"
          >
            <option value="auto">跟随运行任务</option>
            {(model?.tasks ?? []).map((task) => (
              <option key={task.id} value={task.id}>
                {(task.name || task.description || task.id).slice(0, 36)}
              </option>
            ))}
          </select>
        </label>

      </div>

      <div className="relative min-h-0 flex-1 overflow-hidden rounded-xl border border-border/60 bg-[#03050c]">
        <iframe
          ref={frameRef}
          key={theme}
          src={`/display/${theme}.html?v=3`}
          title={theme === "nebula" ? "NEBULA 星核蜘蛛" : "ION 离子回路"}
          onLoad={push}
          allow="fullscreen"
          className="h-full w-full border-0"
        />
      </div>
    </div>
  );
}
