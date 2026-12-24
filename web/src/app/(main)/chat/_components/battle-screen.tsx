"use client";

import * as React from "react";
import { AlertTriangleIcon, BoxesIcon, BugIcon, Maximize2Icon, Minimize2Icon, RadioIcon, ShieldCheckIcon, TargetIcon } from "lucide-react";

import { api } from "@/lib/api";
import type { Activity as ActivityRow, InterceptPending, Stats, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const POLL_MS = 4000;

/* ---------------------------------------------------------------- 引擎接口 */

interface EngineStats {
  fps: number;
  particles: number;
  activity: number;
}

interface EngineInstance {
  setParams: (params: Record<string, number>) => void;
  resize: () => void;
  start: () => void;
  stop: () => void;
  dispose: () => void;
  revolve: () => void;
  switchFx: () => void;
  setIdle: (ms: number) => void;
  activity: () => number;
  isRunning: () => boolean;
}

interface EngineLive {
  sessionPresent: boolean;
  running: boolean;
  thinking: boolean;
  streaming: boolean;
  model?: string;
  tools: { name: string }[];
  activity: number;
  lastToolAt: number;
  step: number;
  turn: number;
  pullTokens?: (n: number) => string[];
}

interface EngineFactory {
  create: (cfg: {
    canvas: HTMLCanvasElement;
    params?: Record<string, number>;
    live?: EngineLive;
    onStats?: (stats: EngineStats) => void;
  }) => EngineInstance;
}

// 光环参数：深色底 + 透明发光、关掉内置 HUD（机架由本组件用真实数据渲染）。
const HALO_PARAMS: Record<string, number> = {
  backdrop: 1,
  blend: 0,
  opacity: 0.95,
  scale: 0.5,
  centerX: 0,
  centerY: 0,
  hudOn: 0,
  statsOn: 0,
  feedOn: 0,
  labOn: 0,
  dataMode: 2,
  runLevel: 1.4,
  idleMotion: 0.62,
  voidLevel: 0.34,
  guardOn: 0,
  fieldBlur: 0,
  fieldBright: 1.15,
  vignette: 0.85,
  scan: 0.4,
  camera: 0,
  tempo: 1,
  ringData: 0.8,
  tintAmount: 0,
  tintFollow: 0,
  hudAutoHide: 0,
};

/* ---------------------------------------------------------------- 数据快照 */

interface Snapshot {
  tasks: Task[];
  activeTask: Task | null;
  // 后端当前绑定的“运行中任务”，用于「跟随运行任务」的展示。
  autoTask: Task | null;
  rows: ActivityRow[];
  pending: InterceptPending[];
  stats: Stats | null;
  at: number;
}

const EMPTY: Snapshot = { tasks: [], activeTask: null, autoTask: null, rows: [], pending: [], stats: null, at: 0 };

function stamp(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "--:--:--";
  return d.toLocaleTimeString("zh-CN", { hour12: false });
}

function isRecent(ts: string, windowMs: number): boolean {
  const t = Date.parse(ts);
  return Number.isFinite(t) && Date.now() - t < windowMs;
}

// worker 名的展示映射：planner → 规划器、mainagent → 主控、work#N → 作战单元。
function workerLabel(worker: string): string {
  const raw = (worker || "").trim();
  if (!raw) return "系统";
  if (raw === "planner") return "规划器";
  if (raw === "mainagent" || raw === "main") return "主控";
  if (/^workers?$/i.test(raw)) return "作战单元";
  const m = /^work#?(\d+)$/i.exec(raw);
  if (m) return `单元-${m[1]}`;
  return raw;
}

// 调度层级：主控 0 → 规划器 1 → 作战单元 2。
function workerRank(worker: string): number {
  if (worker === "mainagent" || worker === "main") return 0;
  if (worker === "planner") return 1;
  return 2;
}

// 节点动向：把每个 Agent 最近一条真实活动翻译成「此刻在做什么」。
function nodePhase(worker: string, row: ActivityRow, alive: boolean): { label: string; tone: string } {
  const rank = workerRank(worker);
  if (!alive) return { label: "待命", tone: "border-slate-600/50 text-slate-500" };
  if (row.is_error) return { label: "执行异常", tone: "border-rose-400/45 text-rose-300" };
  if (row.kind === "intercept_request") return { label: "等待审批", tone: "border-amber-400/45 text-amber-300" };
  if (row.kind === "intent") return { label: "领受意图", tone: "border-emerald-400/45 text-emerald-300" };
  if (row.kind === "thinking") {
    return rank === 1
      ? { label: "拆解目标", tone: "border-violet-400/45 text-violet-300" }
      : { label: "推理中", tone: "border-cyan-400/35 text-cyan-300" };
  }
  if (row.kind === "tool_use") {
    if (rank === 1) return { label: "下发意图", tone: "border-violet-400/45 text-violet-300" };
    if (rank === 0) return { label: "调度编队", tone: "border-cyan-400/35 text-cyan-300" };
    return { label: "执行工具", tone: "border-cyan-400/35 text-cyan-300" };
  }
  if (row.kind === "round") return { label: "推进回合", tone: "border-violet-400/45 text-violet-300" };
  if (rank === 0) return { label: "调度编队", tone: "border-cyan-400/35 text-cyan-300" };
  if (rank === 1) return { label: "意图已下发", tone: "border-violet-400/45 text-violet-300" };
  return { label: "产出结果", tone: "border-emerald-400/35 text-emerald-300" };
}

/* ---------------------------------------------------------------- 面板外壳 */

function Frame(props: {
  index: string;
  title: string;
  note?: string;
  className?: string;
  bodyClassName?: string;
  // scroll=true 时面板内容可滚动查看，不被裁掉。
  scroll?: boolean;
  children: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "relative flex min-h-0 flex-col overflow-hidden rounded-md border border-cyan-400/15 bg-slate-950/60 backdrop-blur-[2px]",
        props.className,
      )}
    >
      <div className="flex shrink-0 items-center gap-1.5 border-b border-cyan-400/10 px-2.5 py-1.5">
        <span className="font-mono text-[9.5px] tracking-[0.2em] text-cyan-300/60">{props.index}</span>
        <span className="truncate text-[11.5px] font-medium tracking-[0.08em] text-slate-200">{props.title}</span>
        {props.note ? (
          <span className="ml-auto shrink-0 font-mono text-[9.5px] tabular-nums text-slate-500">{props.note}</span>
        ) : null}
      </div>
      <div
        className={cn(
          "min-h-0 flex-1 px-2.5 py-2",
          props.scroll ? "overflow-y-auto overscroll-contain" : "overflow-hidden",
          props.bodyClassName,
        )}
      >
        {props.children}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- 主组件 */

export function BattleScreen({
  className,
  style,
  taskId = "auto",
  onTaskChange,
  onTasksLoaded,
}: {
  className?: string;
  style?: React.CSSProperties;
  // 受控数据源：auto = 跟随后端运行中的任务，其余为指定任务 id。
  taskId?: string;
  onTaskChange?: (taskId: string) => void;
  // 把任务列表回传给外层，用于与左侧会话做联动匹配。
  onTasksLoaded?: (tasks: Task[]) => void;
}) {
  const rootRef = React.useRef<HTMLDivElement | null>(null);
  const canvasRef = React.useRef<HTMLCanvasElement | null>(null);
  const engineRef = React.useRef<EngineInstance | null>(null);
  const liveRef = React.useRef<EngineLive>({
    sessionPresent: false,
    running: false,
    thinking: false,
    streaming: false,
    model: "",
    tools: [],
    activity: 0.16,
    lastToolAt: 0,
    step: 0,
    turn: 0,
    pullTokens: () => [],
  });
  const wordPoolRef = React.useRef<string[]>([]);
  const [snapshot, setSnapshot] = React.useState<Snapshot>(EMPTY);
  const [engineStats, setEngineStats] = React.useState<EngineStats>({ fps: 0, particles: 0, activity: 0 });
  const [fullscreen, setFullscreen] = React.useState(false);

  /* ---- 数据轮询：任务 → 活动 / 审批 / 统计 ---- */
  const load = React.useCallback(async () => {
    const listed = await api.tasks().catch(() => null);
    const tasks = listed?.tasks ?? [];
    const autoTask =
      tasks.find((item) => item.id === listed?.active) ??
      tasks.find((item) => item.status === "running") ??
      null;
    const activeTask =
      taskId === "auto"
        ? autoTask
        : tasks.find((item) => item.id === taskId) ?? autoTask;
    const [activity, pending, stats] = await Promise.all([
      api.activity(activeTask?.id, { limit: 30 }).catch(() => ({ items: [] as ActivityRow[], cursor: 0 })),
      api.interceptPending().catch(() => [] as InterceptPending[]),
      api.stats(activeTask?.id).catch(() => null),
    ]);
    onTasksLoaded?.(tasks);
    setSnapshot({
      tasks,
      activeTask,
      autoTask,
      rows: activity.items,
      pending,
      stats,
      at: Date.now(),
    });
  }, [taskId, onTasksLoaded]);

  React.useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  /* ---- 把真实数据喂给光环引擎（同一 live 对象，引擎每帧读取） ---- */
  React.useEffect(() => {
    const live = liveRef.current;
    const { activeTask, rows, tasks } = snapshot;
    const running = Boolean(activeTask && activeTask.status === "running" && !activeTask.paused);
    const lastRow = rows.length > 0 ? rows[rows.length - 1] : null;
    const lastTool = [...rows].reverse().find((row) => row.kind === "tool_use");

    live.sessionPresent = tasks.length > 0 || rows.length > 0;
    live.running = running;
    live.streaming = running && Boolean(lastRow && isRecent(lastRow.ts, 20000));
    live.thinking = running && lastRow?.kind === "thinking";
    live.lastToolAt = lastTool ? Date.parse(lastTool.ts) || 0 : 0;
    live.tools = rows
      .filter((row) => row.kind === "tool_use" && row.tool)
      .slice(-6)
      .map((row) => ({ name: String(row.tool).slice(0, 13) }));
    live.activity = running ? 0.88 : rows.length > 0 ? 0.32 : 0.12;
    live.step = rows.length;
    live.turn = activeTask?.goals_total ?? 0;
    live.model = activeTask?.name || activeTask?.description || "";

    // 光环上滚动的词元：真实的活动摘要 / 工具名 / 任务名。
    const pool: string[] = [];
    for (const row of rows.slice(-22)) {
      if (row.tool) pool.push(row.tool);
      for (const word of row.summary.split(/[\s,，。；;:：|/\\()（）[\]「」]+/)) {
        const token = word.trim();
        if (token.length > 1) pool.push(token.slice(0, 14));
      }
    }
    if (activeTask?.name) pool.push(activeTask.name);
    wordPoolRef.current = pool;
    live.pullTokens = (n: number) => {
      const src = wordPoolRef.current;
      if (src.length === 0) return [];
      const out: string[] = [];
      for (let i = 0; i < n; i++) out.push(src[(Math.random() * src.length) | 0]);
      return out;
    };
  }, [snapshot]);

  /* ---- 事件驱动光环：每来一条新的真实活动，光环整圈脉冲一次（非纯动图） ---- */
  const lastSeqRef = React.useRef(0);
  React.useEffect(() => {
    const rows = snapshot.rows;
    if (rows.length === 0) return;
    const newest = rows[rows.length - 1];
    if (lastSeqRef.current && newest.seq !== lastSeqRef.current) {
      try {
        engineRef.current?.revolve();
      } catch {
        /* 引擎未就绪时忽略 */
      }
    }
    lastSeqRef.current = newest.seq;
  }, [snapshot.rows]);

  /* ---- 装载 HALOFLUX 引擎 ---- */
  React.useEffect(() => {
    let disposed = false;
    let instance: EngineInstance | null = null;

    const boot = () => {
      if (disposed) return;
      const canvas = canvasRef.current;
      const factory = (window as unknown as { HalofluxEngine?: EngineFactory }).HalofluxEngine;
      if (!canvas || !factory) return;
      try {
        instance = factory.create({
          canvas,
          params: HALO_PARAMS,
          live: liveRef.current,
          onStats: (stats) => setEngineStats(stats),
        });
        engineRef.current = instance;
        instance.resize();
        instance.start();
      } catch {
        // 引擎异常时保留深色底与 HUD，不影响其余功能。
      }
    };

    if ((window as unknown as { HalofluxEngine?: EngineFactory }).HalofluxEngine) {
      boot();
    } else {
      const existing = document.querySelector<HTMLScriptElement>('script[data-haloflux="1"]');
      const script = existing ?? document.createElement("script");
      if (!existing) {
        script.src = "/haloflux/engine.js";
        script.async = true;
        script.dataset.haloflux = "1";
        document.head.appendChild(script);
      }
      script.addEventListener("load", boot);
    }

    const onResize = () => engineRef.current?.resize();
    window.addEventListener("resize", onResize);
    return () => {
      disposed = true;
      window.removeEventListener("resize", onResize);
      try {
        instance?.dispose();
      } catch {
        /* ignore */
      }
      engineRef.current = null;
    };
  }, []);

  /* ---- 全屏：整块大屏进入浏览器全屏 ---- */
  const toggleFullscreen = React.useCallback(async () => {
    const el = rootRef.current;
    if (!el) return;
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await el.requestFullscreen();
    } catch {
      /* 浏览器拒绝（例如无用户手势）时保持原状 */
    }
  }, []);

  React.useEffect(() => {
    const onChange = () => {
      setFullscreen(document.fullscreenElement === rootRef.current);
      window.setTimeout(() => engineRef.current?.resize(), 80);
    };
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);

  /* ---- 派生读数 ---- */
  const active = snapshot.activeTask;
  const running = Boolean(active && active.status === "running" && !active.paused);
  const severity = active?.findings ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const errors = snapshot.rows.filter((row) => row.is_error).length;
  const incidents = snapshot.rows.filter((row) => row.kind === "intercept_request").length;

  // 作战编队：主控 / 规划器 / 各作战单元的实时状态（由活动流聚合）。
  const squads = React.useMemo(() => {
    const map = new Map<
      string,
      { worker: string; last: ActivityRow; tools: number; intents: number; events: number; errors: number }
    >();
    for (const row of snapshot.rows) {
      const key = row.worker || "system";
      const entry = map.get(key);
      if (!entry) {
        map.set(key, {
          worker: key,
          last: row,
          tools: row.kind === "tool_use" ? 1 : 0,
          intents: row.kind === "intent" ? 1 : 0,
          events: 1,
          errors: row.is_error ? 1 : 0,
        });
        continue;
      }
      entry.last = row;
      entry.events += 1;
      if (row.kind === "tool_use") entry.tools += 1;
      if (row.kind === "intent") entry.intents += 1;
      if (row.is_error) entry.errors += 1;
    }
    return [...map.values()].sort((a, b) => workerRank(a.worker) - workerRank(b.worker) || a.worker.localeCompare(b.worker));
  }, [snapshot.rows]);

  // 战役五阶段：从「收到目标」到「战果交付」全部由真实活动推导。
  const stages = React.useMemo(() => {
    const rows = snapshot.rows;
    return [
      {
        key: "intake",
        label: "收到目标",
        hint: active ? "任务已入库" : "等待下发",
        done: Boolean(active),
      },
      {
        key: "plan",
        label: "意图规划",
        hint: "规划器拆解",
        done: rows.some((row) => row.worker === "planner"),
      },
      {
        key: "squad",
        label: "编队分派",
        hint: "作战单元下发",
        done: rows.some((row) => /^work#?\d+$/i.test(row.worker)),
      },
      {
        key: "exec",
        label: "执行验证",
        hint: "工具调用链",
        done: rows.some((row) => row.kind === "tool_use"),
      },
      {
        key: "deliver",
        label: "战果交付",
        hint: "发现与报告",
        done: (snapshot.stats?.findings_confirmed ?? 0) > 0 || active?.report_status === "complete",
      },
    ];
  }, [snapshot.rows, snapshot.stats, active]);

  const stageIndex = Math.max(0, stages.filter((stage) => stage.done).length - 1);
  const progress = active?.goals_total ? Math.min(100, Math.round(((active.goals_met ?? 0) / active.goals_total) * 100)) : 0;

  const kpis = [
    { label: "作战任务", value: String(snapshot.tasks.length), tone: "text-slate-100" },
    { label: "运行状态", value: running ? "进行中" : active ? "已挂起" : "待命", tone: running ? "text-emerald-400" : "text-slate-300" },
    { label: "资产总量", value: String(snapshot.stats?.assets ?? 0), tone: "text-slate-100" },
    { label: "确认战果", value: String(snapshot.stats?.findings_confirmed ?? 0), tone: "text-amber-400" },
    { label: "待审批", value: String(snapshot.pending.length), tone: snapshot.pending.length > 0 ? "text-rose-400" : "text-slate-300" },
    { label: "引擎负载", value: `${Math.round(engineStats.activity * 100)}%`, tone: "text-cyan-300" },
  ];

  return (
    <div
      ref={rootRef}
      style={style}
      className={cn(
        "relative min-h-0 w-full overflow-hidden rounded-xl border border-cyan-400/20 bg-[#02040a]",
        fullscreen && "rounded-none border-0",
        className,
      )}
    >
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />

      {/* 深空压暗 + 扫描网格，保证 HUD 文字始终清晰 */}
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_62%_58%_at_50%_48%,rgba(2,6,23,0)_0%,rgba(2,6,23,0.5)_72%,rgba(2,6,23,0.86)_100%)]" />
      <div className="pointer-events-none absolute inset-0 opacity-[0.22] [background-image:linear-gradient(rgba(56,189,248,0.14)_1px,transparent_1px),linear-gradient(90deg,rgba(56,189,248,0.14)_1px,transparent_1px)] [background-size:52px_52px] [mask-image:radial-gradient(ellipse_at_center,black_28%,transparent_76%)]" />

      {/* 顶部：标题 + KPI 读数条 */}
      <div className="absolute inset-x-3 top-3 z-10 flex items-stretch gap-2">
        <div className="flex shrink-0 flex-col justify-center gap-1.5 rounded-md border border-cyan-400/20 bg-slate-950/70 px-3 py-2 backdrop-blur-md">
          <div className="flex items-center gap-1.5 font-mono text-[9px] leading-none tracking-[0.22em] text-cyan-300/70">
            <RadioIcon className="size-3" />
            LIVE OPS
          </div>
          <div className="flex items-center gap-2 text-[13px] font-semibold leading-none tracking-[0.06em] text-slate-100">
            作战大屏
            <span className="relative flex size-1.5">
              <span className={cn("absolute inline-flex size-full rounded-full", running ? "animate-ping bg-emerald-400/70" : "bg-slate-500/60")} />
              <span className={cn("relative inline-flex size-1.5 rounded-full", running ? "bg-emerald-400" : "bg-slate-500")} />
            </span>
          </div>
        </div>

        <div className="flex min-w-0 flex-1 items-stretch divide-x divide-cyan-400/15 rounded-md border border-cyan-400/20 bg-slate-950/60 backdrop-blur-md">
          {kpis.map((kpi) => (
            <div key={kpi.label} className="flex min-w-0 flex-1 flex-col justify-center gap-1 px-2.5 py-2">
              <div className="truncate font-mono text-[9.5px] leading-none tracking-[0.16em] text-slate-500">{kpi.label}</div>
              <div className={cn("truncate font-mono text-[16px] leading-none tabular-nums", kpi.tone)}>{kpi.value}</div>
            </div>
          ))}
          <button
            type="button"
            onClick={() => void toggleFullscreen()}
            title={fullscreen ? "退出全屏（Esc）" : "全屏显示作战大屏"}
            aria-label={fullscreen ? "退出全屏" : "全屏显示"}
            className="flex w-9 shrink-0 items-center justify-center text-slate-500 transition-colors hover:text-cyan-300"
          >
            {fullscreen ? <Minimize2Icon className="size-4" /> : <Maximize2Icon className="size-4" />}
          </button>
        </div>
      </div>

      {/* 当前任务审视条：目标、模式、推进度、战果分级 */}
      <div className="absolute inset-x-3 top-[62px] z-10 flex h-[30px] items-center gap-3 overflow-hidden rounded-md border border-cyan-400/15 bg-slate-950/55 px-2.5 backdrop-blur-md">
        <span className="shrink-0 font-mono text-[9.5px] tracking-[0.2em] text-cyan-300/60">TARGET</span>
        <div className="relative min-w-0 flex-1">
          <select
            value={taskId === "auto" ? "auto" : active?.id ?? "auto"}
            onChange={(event) => onTaskChange?.(event.target.value)}
            title="切换大屏的数据来源任务（与左侧会话联动）"
            className="w-full cursor-pointer appearance-none truncate rounded-sm border border-cyan-400/15 bg-slate-950/70 py-0.5 pl-1.5 pr-6 text-[11.5px] text-slate-200 outline-none transition-colors hover:border-cyan-400/35 focus:border-cyan-400/50"
          >
            <option value="auto">
              {snapshot.autoTask ? `跟随运行任务 · ${snapshot.autoTask.name || snapshot.autoTask.description}` : "跟随运行任务（暂无）"}
            </option>
            {snapshot.tasks.map((task) => (
              <option key={task.id} value={task.id}>
                {task.name || task.description || task.id}
              </option>
            ))}
          </select>
          <span className="pointer-events-none absolute right-1.5 top-1/2 -translate-y-1/2 font-mono text-[8px] text-cyan-300/60">▼</span>
        </div>
        <span className="shrink-0 font-mono text-[9.5px] text-slate-500">{active?.engine_mode ?? "idle"}</span>
        <div className="h-1 w-20 shrink-0 overflow-hidden rounded-full bg-slate-800">
          <div
            className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-sky-300"
            style={{ width: `${progress}%` }}
          />
        </div>
        <span className="shrink-0 font-mono text-[10px] tabular-nums text-cyan-300">{progress}%</span>
        <span className="shrink-0 font-mono text-[9.5px] tabular-nums text-slate-400">
          目标 {active?.goals_met ?? 0}/{active?.goals_total ?? 0}
        </span>
        <span className="shrink-0 font-mono text-[9.5px] tabular-nums text-slate-400">在飞 {active?.in_flight ?? 0}</span>
        <span className="shrink-0 font-mono text-[9.5px] tabular-nums text-rose-400">严重 {severity.critical}</span>
        <span className="shrink-0 font-mono text-[9.5px] tabular-nums text-orange-400">高危 {severity.high}</span>
        <span className="shrink-0 font-mono text-[9.5px] tabular-nums text-amber-300">中危 {severity.medium}</span>
      </div>

      {/* 左列：方法工作台（战役阶段 + 当前目标）+ 作战编队（主控/规划器/单元） */}
      <div className="absolute bottom-[104px] left-3 top-[100px] z-10 flex w-[252px] flex-col gap-2.5">
        <Frame index="01" title="方法工作台" note={`阶段 ${stageIndex + 1}/5`} className="flex-[4]" scroll>
          <div className="flex min-h-full flex-col gap-1">
            <ol className="flex flex-col gap-1.5">
            {stages.map((stage, index) => {
              const current = index === stageIndex;
              const done = stage.done;
              return (
                <li key={stage.key} className="flex items-center gap-2">
                  <span
                    className={cn(
                      "relative flex size-2.5 shrink-0 items-center justify-center rounded-full border",
                      done
                        ? "border-cyan-300/80 bg-cyan-400/80 shadow-[0_0_10px_rgba(34,211,238,0.8)]"
                        : "border-slate-600/80 bg-slate-900",
                    )}
                  >
                    {current && running ? <span className="absolute size-2.5 animate-ping rounded-full bg-cyan-400/60" /> : null}
                  </span>
                  <span className={cn("w-16 shrink-0 text-[11px]", done ? "text-slate-100" : "text-slate-500")}>
                    {stage.label}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-[9.5px] text-slate-500">{stage.hint}</span>
                  <span className={cn("shrink-0 font-mono text-[9px]", done ? "text-cyan-300/80" : "text-slate-600")}>
                    {done ? "OK" : "--"}
                  </span>
                </li>
              );
            })}
            </ol>
          </div>
        </Frame>

        <Frame index="02" title="Agent 用量" note="工具 / 事件" className="flex-[4]" scroll>
          {squads.length === 0 ? (
            <div className="flex h-full items-center justify-center font-mono text-[10px] text-slate-500">编队待命</div>
          ) : (
            <ul className="flex flex-col gap-2">
              {squads.map((squad) => {
                const max = Math.max(1, ...squads.map((item) => item.tools + item.intents));
                const load = squad.tools + squad.intents;
                return (
                  <li key={squad.worker} className="flex flex-col gap-1" style={{ paddingLeft: workerRank(squad.worker) * 10 }}>
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="w-[46px] shrink-0 truncate font-mono text-[10px] text-slate-200">
                        {workerLabel(squad.worker)}
                      </span>
                      <div className="h-1 min-w-0 flex-1 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-cyan-400/80 to-sky-300/80"
                          style={{ width: `${Math.round((load / max) * 100)}%` }}
                        />
                      </div>
                      <span className="shrink-0 font-mono text-[9.5px] tabular-nums text-cyan-300/85">{squad.tools}</span>
                      <span className="shrink-0 font-mono text-[9px] tabular-nums text-slate-500">/ {squad.events}</span>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </Frame>
      </div>

      {/* 右列：实时事件流 / 协作链路 / 审批队列 */}
      <div className="absolute bottom-[104px] right-3 top-[100px] z-10 flex w-[340px] flex-col gap-2.5">
        <Frame index="04" title="实时事件流" note={`${snapshot.rows.length} 条`} className="flex-[3]" bodyClassName="px-2 py-1.5" scroll>
          {snapshot.rows.length === 0 ? (
            <div className="flex h-full items-center justify-center font-mono text-[10px] text-slate-500">等待事件…</div>
          ) : (
            <ul className="flex flex-col gap-[3px]">
              {[...snapshot.rows].reverse().map((row) => (
                <li key={`${row.seq}-${row.ts}`} className="flex min-w-0 items-baseline gap-1.5 font-mono text-[10.5px]">
                  <span className="shrink-0 tabular-nums text-slate-600">{stamp(row.ts).slice(0, 8)}</span>
                  <span
                    className={cn(
                      "shrink-0 rounded-sm border px-1 text-[9px] leading-[15px]",
                      row.is_error
                        ? "border-rose-400/40 bg-rose-500/10 text-rose-300"
                        : row.worker === "planner"
                          ? "border-violet-400/30 bg-violet-500/10 text-violet-300"
                          : "border-cyan-400/25 bg-cyan-500/10 text-cyan-300",
                    )}
                  >
                    {workerLabel(row.worker)}
                  </span>
                  {row.tool ? (
                    <span className="shrink-0 text-[9px] text-cyan-200/70">{row.tool}</span>
                  ) : null}
                  <span
                    className={cn("min-w-0 flex-1 truncate", row.is_error ? "text-rose-300/90" : "text-slate-400")}
                    title={row.summary}
                  >
                    {row.summary}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Frame>

        {/* 协作链路：主控拆解 → 规划器下发意图 → 单元领受并执行，全部取自真实活动 */}
        <Frame index="05" title="协作链路" note={`${squads.length} 节点`} className="flex-[3]" bodyClassName="px-2 py-1.5" scroll>
          {squads.length === 0 ? (
            <div className="flex h-full items-center justify-center font-mono text-[10px] text-slate-500">暂无协作链路</div>
          ) : (
            <ul className="flex flex-col gap-1">
              {squads.map((squad, index) => {
                const alive = isRecent(squad.last.ts, 45000);
                const rank = workerRank(squad.worker);
                const phase = nodePhase(squad.worker, squad.last, alive);
                const prevRank = index > 0 ? workerRank(squads[index - 1].worker) : rank;
                return (
                  <li key={squad.worker} className="flex flex-col">
                    {index > 0 ? (
                      <span
                        aria-hidden
                        className="pl-1 font-mono text-[9px] leading-none text-cyan-400/30"
                        style={{ paddingLeft: rank * 12 + 4 }}
                      >
                        {rank > prevRank ? "↓ 派发" : "·"}
                      </span>
                    ) : null}
                    <div className="flex min-w-0 items-center gap-1.5" style={{ paddingLeft: rank * 12 }}>
                      <span
                        className={cn(
                          "size-1.5 shrink-0 rounded-full",
                          alive ? "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]" : "bg-slate-600",
                        )}
                      />
                      <span className="w-[46px] shrink-0 truncate font-mono text-[10px] text-slate-200">
                        {workerLabel(squad.worker)}
                      </span>
                      <span className={cn("shrink-0 rounded-sm border px-1 font-mono text-[9px] leading-[14px]", phase.tone)}>
                        {phase.label}
                      </span>
                      <span className="ml-auto flex shrink-0 items-center gap-1.5 font-mono text-[9px] tabular-nums text-slate-500">
                        <span title="意图数">意 {squad.intents}</span>
                        <span title="工具调用数">具 {squad.tools}</span>
                        <span title="事件数">事 {squad.events}</span>
                      </span>
                    </div>
                    <span
                      className="mt-0.5 truncate pl-3 font-mono text-[9px] text-slate-500/90"
                      style={{ paddingLeft: rank * 12 + 12 }}
                      title={squad.last.summary}
                    >
                      {squad.last.summary || "—"}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </Frame>

        <Frame index="06" title="审批队列" note={`${snapshot.pending.length} 待处理`} className="flex-[2]" scroll>
          {snapshot.pending.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-1 font-mono text-[10px] text-slate-500">
              <ShieldCheckIcon className="size-3.5 text-emerald-400/70" />
              无拦截待审批
            </div>
          ) : (
            <ul className="flex flex-col gap-1">
              {snapshot.pending.map((item) => (
                <li key={item.id} className="flex min-w-0 items-center gap-1.5 font-mono text-[10.5px]">
                  <AlertTriangleIcon className="size-3 shrink-0 text-amber-400" />
                  <span className="shrink-0 truncate text-slate-300">{item.agent_name || "智能体"}</span>
                  <span className="min-w-0 flex-1 truncate text-slate-500" title={item.tool_name}>
                    {item.tool_name}
                  </span>
                  <span className="shrink-0 rounded-sm border border-amber-400/40 px-1 text-[9px] text-amber-300">待批</span>
                </li>
              ))}
            </ul>
          )}
        </Frame>
      </div>

      {/* 底部：校验缓冲 + 差分场 */}
      <div className="absolute inset-x-3 bottom-3 z-10 grid h-[88px] grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] gap-2.5">
        <Frame index="07" title="校验缓冲" note="VERIFY BUFFER">
          <div className="grid h-full grid-cols-3 items-center gap-2">
            {[
              { label: "失败工具", value: errors, tone: errors > 0 ? "text-rose-400" : "text-slate-300" },
              { label: "拦截请求", value: incidents, tone: incidents > 0 ? "text-amber-400" : "text-slate-300" },
              { label: "活动总量", value: snapshot.rows.length, tone: "text-cyan-300" },
            ].map((item) => (
              <div key={item.label} className="flex min-w-0 flex-col">
                <span className="truncate font-mono text-[9.5px] tracking-[0.1em] text-slate-500">{item.label}</span>
                <span className={cn("font-mono text-[18px] leading-tight tabular-nums", item.tone)}>{item.value}</span>
              </div>
            ))}
          </div>
        </Frame>

        <Frame index="08" title="差分场" note="战果分级" scroll>
          <div className="grid min-h-full grid-cols-2 content-center gap-x-2.5 gap-y-1.5">
            {(
              [
                ["critical", "严重", "bg-rose-500"],
                ["high", "高危", "bg-orange-400"],
                ["medium", "中危", "bg-amber-300"],
                ["low", "低危", "bg-sky-400"],
              ] as const
            ).map(([key, label, color]) => {
              const total = Math.max(1, severity.critical + severity.high + severity.medium + severity.low);
              const value = severity[key];
              return (
                <div key={key} className="flex items-center gap-1.5">
                  <span className="w-7 shrink-0 font-mono text-[9.5px] text-slate-500">{label}</span>
                  <div className="h-1 min-w-0 flex-1 overflow-hidden rounded-full bg-slate-800">
                    <div className={cn("h-full rounded-full", color)} style={{ width: `${(value / total) * 100}%` }} />
                  </div>
                  <span className="w-4 shrink-0 text-right font-mono text-[10px] tabular-nums text-slate-300">{value}</span>
                </div>
              );
            })}
          </div>
        </Frame>

        <div className="flex shrink-0 flex-col justify-center rounded-md border border-cyan-400/20 bg-slate-950/70 px-3 backdrop-blur-md">
          <div className="flex items-center gap-1.5 font-mono text-[9.5px] tracking-[0.18em] text-cyan-300/60">
            <RadioIcon className="size-2.5" />
            SYNC
          </div>
          <div className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-300">
            {snapshot.at ? new Date(snapshot.at).toLocaleTimeString("zh-CN", { hour12: false }) : "--:--:--"}
          </div>
          <div className="font-mono text-[10px] tabular-nums text-slate-500">{engineStats.fps.toFixed(0)} FPS</div>
        </div>
      </div>

      {/* 角标准星 */}
      <span className="pointer-events-none absolute left-2 top-2 size-3 border-l border-t border-cyan-400/45" />
      <span className="pointer-events-none absolute right-2 top-2 size-3 border-r border-t border-cyan-400/45" />
      <span className="pointer-events-none absolute bottom-2 left-2 size-3 border-l border-b border-cyan-400/45" />
      <span className="pointer-events-none absolute bottom-2 right-2 size-3 border-r border-b border-cyan-400/45" />

      {/* 空数据兜底：给出图标化提示，避免整屏只剩光环 */}
      {snapshot.tasks.length === 0 && snapshot.rows.length === 0 ? (
        <div className="pointer-events-none absolute left-1/2 top-1/2 z-10 -translate-x-1/2 -translate-y-1/2 text-center">
          <div className="mx-auto flex size-11 items-center justify-center rounded-full border border-cyan-400/25 bg-slate-950/60">
            <TargetIcon className="size-5 text-cyan-300/80" />
          </div>
          <div className="mt-2 font-mono text-[10px] tracking-[0.2em] text-slate-400">STANDBY · 等待作战目标</div>
        </div>
      ) : null}

      {/* 图例：读屏以外的三个能力角标 */}
      <div className="pointer-events-none absolute bottom-[104px] left-1/2 z-10 flex -translate-x-1/2 items-center gap-3 font-mono text-[9.5px] tracking-[0.12em] text-slate-500">
        <span className="flex items-center gap-1">
          <BoxesIcon className="size-2.5 text-cyan-400/70" />
          资产 {snapshot.stats?.assets ?? 0}
        </span>
        <span className="flex items-center gap-1">
          <BugIcon className="size-2.5 text-amber-400/70" />
          战果 {snapshot.stats?.findings_confirmed ?? 0}
        </span>
        <span className="flex items-center gap-1">
          <TargetIcon className="size-2.5 text-emerald-400/70" />
          目标 {snapshot.tasks.length}
        </span>
      </div>
    </div>
  );
}
