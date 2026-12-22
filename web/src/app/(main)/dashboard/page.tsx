"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  ClockIcon,
  NetworkIcon,
  RadioIcon,
  ShieldCheckIcon,
  TargetIcon,
  TerminalIcon,
  ZapIcon,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  PolarAngleAxis,
  PolarGrid,
  Radar,
  RadarChart,
  XAxis,
  YAxis,
} from "recharts";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardTitle } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import type {
  Activity,
  Agent,
  CommandRecord,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  LLMRecordItem,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  Tool,
  ToolStat,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// ── chart config ─────────────────────────────────────────────────────────────

const tokenTrendConfig = {
  input: { label: "输入", color: "var(--chart-1)" },
  output: { label: "输出", color: "var(--chart-2)" },
  cacheRead: { label: "缓存命中", color: "var(--chart-3)" },
} satisfies ChartConfig;

const severityConfig = {
  value: { label: "数量", color: "var(--chart-5)" },
} satisfies ChartConfig;

const trafficConfig = {
  n: { label: "请求数", color: "var(--chart-1)" },
} satisfies ChartConfig;

const toolConfig = {
  total: { label: "调用次数", color: "var(--chart-2)" },
} satisfies ChartConfig;

// ── helpers ──────────────────────────────────────────────────────────────────

function fmtRel(ts?: string | number): string {
  if (!ts) return "—";
  const ms = Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts as string));
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s 前`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m 前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h 前`;
  return `${Math.floor(h / 24)}d 前`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return String(n);
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  root_domain: "根域名",
  ip: "IP",
  subdomain: "子域名",
  app: "应用",
  service: "服务",
  endpoint: "端点",
};

const TASK_STATUS_LABELS: Record<string, string> = {
  created: "待启动",
  running: "执行中",
  paused: "已暂停",
  done: "已完成",
  failed: "失败",
  stopped: "已停止",
};

const SLICE_COLORS = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)"];

function codeFill(code: number): string {
  if (code < 300) return "var(--chart-3)";
  if (code < 400) return "var(--chart-1)";
  if (code < 500) return "var(--chart-4)";
  return "var(--chart-5)";
}

// ── sub-components ────────────────────────────────────────────────────────────

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 animate-pulse rounded-full bg-emerald-400", className)} />;
}

function KpiTile({
  icon: Icon,
  label,
  value,
  hint,
  accent,
}: {
  icon: React.ElementType;
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  accent?: string;
}) {
  return (
    <Card className="gap-0 overflow-hidden py-0">
      <div className="flex items-start justify-between p-3.5 pb-2">
        <span className="mono-label text-[9px]">{label}</span>
        <Icon className={cn("size-3.5 shrink-0", accent ?? "text-muted-foreground")} />
      </div>
      <div className="px-3.5">
        <div className="text-2xl font-semibold tabular-nums leading-none tracking-tight">{value}</div>
      </div>
      <div className="mt-2 border-t border-border/50 bg-muted/20 px-3.5 py-1.5 text-[10px] text-muted-foreground">
        {hint}
      </div>
    </Card>
  );
}

function PanelHeader({
  icon: Icon,
  title,
  extra,
}: {
  icon: React.ElementType;
  title: string;
  extra?: React.ReactNode;
}) {
  return (
    <div className="flex items-center justify-between gap-2">
      <CardTitle className="flex items-center gap-1.5 text-[11px] font-semibold tracking-wide uppercase">
        <Icon className="size-3.5 text-muted-foreground" />
        {title}
      </CardTitle>
      {extra}
    </div>
  );
}

function LegendDot({ color, label, value }: { color: string; label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center gap-1.5 text-[10px]">
      <span className="size-2 shrink-0 rounded-[2px]" style={{ background: color }} />
      <span className="min-w-0 flex-1 truncate text-muted-foreground">{label}</span>
      <span className="shrink-0 font-mono font-semibold tabular-nums">{value}</span>
    </div>
  );
}

function EmptyHint({ text }: { text: string }) {
  return (
    <div className="flex flex-1 items-center justify-center rounded-lg border border-dashed border-border/60 py-8 text-[11px] text-muted-foreground">
      {text}
    </div>
  );
}

// ── page ─────────────────────────────────────────────────────────────────────

export default function DashboardPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [convTokens, setConvTokens] = React.useState<ConvTokenSummary[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [mcpServers, setMcpServers] = React.useState<MCPServer[]>([]);
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);
  // 工具执行 / LLM 录制 已并入仪表盘，这里取最近记录与调用分布。
  const [commandStats, setCommandStats] = React.useState<ToolStat[]>([]);
  const [recentCommands, setRecentCommands] = React.useState<CommandRecord[]>([]);
  const [commandTotal, setCommandTotal] = React.useState(0);
  const [llmRecords, setLLMRecords] = React.useState<LLMRecordItem[]>([]);
  const [llmTotal, setLLMTotal] = React.useState(0);

  // 任务列表是最重的数据源，单独轮询，避免拖慢其它面板。
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    let signature = "";
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const tr = await api.tasks();
        if (!alive) return;
        const nextSignature = JSON.stringify(tr.tasks);
        if (nextSignature !== signature) {
          signature = nextSignature;
          setTasks(tr.tasks);
        }
      } catch {
        /* transient errors — next poll retries */
      } finally {
        loading = false;
      }
    };
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // 其余快数据批量拉取，一次轮询只触发一次渲染。
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [findings, stats, settings, pending, activity, conversationTokens] = await Promise.all([
          api.findings(),
          api.stats(),
          api.settings(),
          api.interceptPending(),
          api.activity(undefined, { limit: 30 }),
          api.conversationTokens(),
        ]);
        if (!alive) return;
        setFindings(findings);
        setStats(stats);
        setSettings(settings);
        setPending(pending);
        setActivity(activity.items);
        setConvTokens(conversationTokens);
      } catch {
        // 保留旧数据，下一次轮询重试。
      } finally {
        loading = false;
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // 慢轮询：流量 / 资产 / 系统静态信息 / 工具执行 / LLM 录制（15s）。
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [traf, counts, agentList, mcpList, skillList, toolList, profileList, usage, cmdStats, cmds, recs] =
          await Promise.all([
            api.traffic(0, 50),
            api.assetCounts(),
            api.agents(),
            api.mcpServers(),
            api.skills(),
            api.tools(),
            api.llmProfiles(),
            api.usageStats(365),
            api.commandStats({}),
            api.commands({ page: 0, size: 6 }),
            api.llmRecords({ page: 0, size: 6 }),
          ]);
        if (!alive) return;
        setTraffic(traf.exchanges ?? []);
        setAssetCounts(counts ?? {});
        setAgents(agentList);
        setMcpServers(mcpList);
        setSkills(skillList);
        setTools(toolList);
        setLLMProfiles(profileList);
        setUsageStats(usage);
        setCommandStats(cmdStats.stats ?? []);
        setRecentCommands(cmds.commands ?? []);
        setCommandTotal(cmds.total ?? 0);
        setLLMRecords(recs.records ?? []);
        setLLMTotal(recs.total ?? 0);
      } catch {
        /* transient errors */
      }
    };
    void load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // ── derived ───────────────────────────────────────────────────────────────

  const tasksByStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const t of tasks) m[t.status] = (m[t.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const findingsBySev = React.useMemo(() => {
    const m = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (f.severity in m) m[f.severity as keyof typeof m]++;
    }
    return m;
  }, [findings]);

  const sortedTasks = React.useMemo(
    () =>
      [...tasks]
        .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
        .slice(0, 5),
    [tasks],
  );

  const recentFindings = React.useMemo(
    () => [...findings].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 6),
    [findings],
  );

  const recentActivity = React.useMemo(
    () =>
      [...activity]
        .filter((a) => a.kind !== "usage")
        .sort((a, b) => b.seq - a.seq)
        .slice(0, 6),
    [activity],
  );

  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);

  // 资产类型：环形图数据
  const assetSlices = React.useMemo(
    () =>
      Object.entries(assetCounts)
        .filter(([, n]) => n > 0)
        .sort(([, a], [, b]) => b - a)
        .slice(0, 5)
        .map(([type, value], i) => ({
          name: ASSET_TYPE_LABELS[type] ?? type,
          value,
          fill: SLICE_COLORS[i % SLICE_COLORS.length],
        })),
    [assetCounts],
  );

  // 任务状态：环形图数据
  const taskSlices = React.useMemo(
    () =>
      Object.entries(tasksByStatus)
        .sort(([, a], [, b]) => b - a)
        .map(([status, value], i) => ({
          name: TASK_STATUS_LABELS[status] ?? status,
          value,
          fill: SLICE_COLORS[i % SLICE_COLORS.length],
        })),
    [tasksByStatus],
  );

  // 漏洞等级：雷达图数据
  const severityRadar = React.useMemo(
    () => [
      { subject: "严重", value: findingsBySev.critical },
      { subject: "高危", value: findingsBySev.high },
      { subject: "中危", value: findingsBySev.medium },
      { subject: "低危", value: findingsBySev.low },
    ],
    [findingsBySev],
  );

  // 流量状态码
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) {
      const bucket = Math.floor(e.status / 100) * 100;
      m[bucket] = (m[bucket] ?? 0) + 1;
    }
    return Object.entries(m)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, n]) => ({ code: Number(code), label: `${code}`, n }));
  }, [traffic]);

  const trafficErrors = React.useMemo(() => traffic.filter((e) => e.status >= 400).length, [traffic]);

  // 工具执行 Top 调用
  const topTools = React.useMemo(
    () =>
      [...commandStats]
        .sort((a, b) => b.total - a.total)
        .slice(0, 6)
        .map((s) => ({ tool: s.tool.length > 14 ? `${s.tool.slice(0, 13)}…` : s.tool, total: s.total })),
    [commandStats],
  );

  // ── token 统计 ────────────────────────────────────────────────────────────

  const activeProfile = llmProfiles.find((p) => p.is_default);
  const enabledTools = tools.filter((t) => t.enabled);
  const pendingCount = pending.length;
  const defaultProfileId = activeProfile ? Number(activeProfile.id) : null;

  const [tokenVersion, setTokenVersion] = React.useState<"old" | "new">("new");
  const [tokenDays, setTokenDays] = React.useState<7 | 30 | 90 | 180 | 365>(30);

  const profileIdByName = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const p of llmProfiles) m.set(p.name, Number(p.id));
    return m;
  }, [llmProfiles]);

  type Bucket = { input: number; output: number; cacheRead: number; cacheWrite: number; taskCount: number };

  const tokenByProfileOld = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    const fold = (key: number | null, inp: number, out: number, cr: number, cw: number, addTask: boolean) => {
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + inp,
        output: prev.output + out,
        cacheRead: prev.cacheRead + cr,
        cacheWrite: prev.cacheWrite + cw,
        taskCount: prev.taskCount + (addTask ? 1 : 0),
      });
    };
    for (const t of tasks) {
      fold(
        t.llm_profile_id ?? defaultProfileId,
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
        t.tokens?.cache_write_tokens ?? 0,
        true,
      );
    }
    for (const c of convTokens) {
      fold(
        c.llm_profile_id ?? defaultProfileId,
        c.input_tokens,
        c.output_tokens,
        c.cache_read_tokens,
        c.cache_write_tokens,
        false,
      );
    }
    return m;
  }, [tasks, convTokens, defaultProfileId]);

  const tokenByProfileNew = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    for (const p of usageStats?.by_profile ?? []) {
      const key = profileIdByName.get(p.profile_name) ?? defaultProfileId;
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + p.input_tokens,
        output: prev.output + p.output_tokens,
        cacheRead: prev.cacheRead + p.cache_read_tokens,
        cacheWrite: prev.cacheWrite + p.cache_write_tokens,
        taskCount: prev.taskCount,
      });
    }
    return m;
  }, [usageStats, profileIdByName, defaultProfileId]);

  const tokenByProfile = tokenVersion === "new" ? tokenByProfileNew : tokenByProfileOld;

  const displayedTokens = React.useMemo(() => {
    let input = 0;
    let output = 0;
    let cacheRead = 0;
    let cacheWrite = 0;
    let taskCount = 0;
    for (const v of tokenByProfile.values()) {
      input += v.input;
      output += v.output;
      cacheRead += v.cacheRead;
      cacheWrite += v.cacheWrite;
      taskCount += v.taskCount;
    }
    return { input, output, cacheRead, cacheWrite, taskCount };
  }, [tokenByProfile]);

  const dailyTokenDataOld = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    const fold = (date: string, inp: number, out: number, cr: number) => {
      if (date < cutoff) return;
      const prev = m.get(date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(date, { input: prev.input + inp, output: prev.output + out, cacheRead: prev.cacheRead + cr });
    };
    for (const t of tasks) {
      fold(
        t.created_at.slice(0, 10),
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
      );
    }
    for (const c of convTokens) {
      fold(c.created_at.slice(0, 10), c.input_tokens, c.output_tokens, c.cache_read_tokens);
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [tasks, convTokens, tokenDays]);

  const dailyTokenDataNew = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    for (const d of usageStats?.daily ?? []) {
      if (d.date < cutoff) continue;
      const prev = m.get(d.date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(d.date, {
        input: prev.input + d.input_tokens,
        output: prev.output + d.output_tokens,
        cacheRead: prev.cacheRead + d.cache_read_tokens,
      });
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [usageStats, tokenDays]);

  const dailyTokenData = tokenVersion === "new" ? dailyTokenDataNew : dailyTokenDataOld;
  const cacheHitPct =
    displayedTokens.input > 0 ? Math.round((displayedTokens.cacheRead / displayedTokens.input) * 100) : 0;

  function kindLabel(a: Activity): string {
    if (a.kind === "tool_use") return a.tool ?? "tool_use";
    if (a.kind === "tool_result") return "tool_result";
    return a.kind;
  }

  function workerBg(w: string): string {
    if (w === "planner") return "bg-violet-500/10 text-violet-400 border-violet-500/20";
    if (w === "mainagent") return "bg-cyan-500/10 text-cyan-400 border-cyan-500/20";
    return "bg-blue-500/10 text-blue-400 border-blue-500/20";
  }

  // ── render ────────────────────────────────────────────────────────────────

  return (
    <div className="flex flex-1 flex-col gap-3 pb-6">
      {/* ── Header ── */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <span className="mono-label">overview · live</span>
          <h1 className="font-semibold text-xl tracking-tight">全局总览</h1>
          <p className="text-muted-foreground text-xs">系统全局状态 · 5s 刷新</p>
        </div>
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-border/60 bg-background/30 px-3 py-1.5">
          <span className="flex items-center gap-1.5">
            <LiveDot />
            <span className="mono-label">streaming</span>
          </span>
          <span className="h-3 w-px bg-border" />
          <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
            agents {agents.length} · tools {enabledTools.length} · mcp {mcpServers.length} · skills {skills.length}
          </span>
        </div>
      </div>

      {/* ── KPI ── */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <KpiTile
          icon={TargetIcon}
          label="活跃任务"
          value={
            <>
              {tasksByStatus.running ?? 0}
              <span className="ml-1 font-normal text-muted-foreground text-xs">/ {tasks.length}</span>
            </>
          }
          hint={
            <span>
              完成 {tasksByStatus.done ?? 0} · 暂停 {tasksByStatus.paused ?? 0}
            </span>
          }
          accent="text-sky-400"
        />
        <KpiTile
          icon={BugIcon}
          label="确认发现"
          value={findings.length}
          hint={
            <span className="flex gap-2">
              <span className="text-rose-400">严重 {findingsBySev.critical}</span>
              <span className="text-amber-400">高危 {findingsBySev.high}</span>
            </span>
          }
          accent="text-rose-400"
        />
        <KpiTile icon={NetworkIcon} label="资产节点" value={totalAssets} hint="跨任务共享" accent="text-violet-400" />
        <KpiTile
          icon={ActivityIcon}
          label="流量交互"
          value={traffic.length}
          hint={
            settings?.traffic_capture ? (
              <span className="flex items-center gap-1.5">
                <LiveDot /> 录制中 · 异常 {trafficErrors}
              </span>
            ) : (
              <span>捕获未开启</span>
            )
          }
          accent="text-cyan-400"
        />
        <KpiTile
          icon={ZapIcon}
          label="Token 用量"
          value={fmtTokens(displayedTokens.input + displayedTokens.output)}
          hint={<span>缓存命中 {cacheHitPct}%</span>}
          accent="text-emerald-400"
        />
        <KpiTile
          icon={ShieldCheckIcon}
          label="待审批"
          value={pendingCount}
          hint={pendingCount > 0 ? <span className="text-amber-400">需要处理</span> : <span>无待审批拦截</span>}
          accent={pendingCount > 0 ? "text-amber-400" : "text-emerald-400"}
        />
      </div>

      {/* ── 趋势 + 任务状态 ── */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Card className="gap-2 p-4 lg:col-span-2">
          <PanelHeader
            icon={ZapIcon}
            title="Token 消耗趋势"
            extra={
              <div className="flex items-center gap-1.5">
                <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
                  {(
                    [
                      { v: "new", label: "新版" },
                      { v: "old", label: "旧版" },
                    ] as const
                  ).map(({ v, label }) => (
                    <button
                      type="button"
                      key={v}
                      onClick={() => setTokenVersion(v)}
                      className={cn(
                        "rounded px-2 py-0.5 font-medium text-[9px] transition-colors",
                        tokenVersion === v
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
                  {(
                    [
                      { days: 7, label: "7天" },
                      { days: 30, label: "30天" },
                      { days: 90, label: "3月" },
                    ] as const
                  ).map(({ days, label }) => (
                    <button
                      type="button"
                      key={days}
                      onClick={() => setTokenDays(days)}
                      className={cn(
                        "rounded px-2 py-0.5 font-medium text-[9px] transition-colors",
                        tokenDays === days
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            }
          />
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-muted-foreground">
            <span>
              合计{" "}
              <strong className="font-mono text-foreground text-xs tabular-nums">
                {fmtTokens(displayedTokens.input + displayedTokens.output)}
              </strong>
            </span>
            <span>入 {fmtTokens(displayedTokens.input)}</span>
            <span>出 {fmtTokens(displayedTokens.output)}</span>
            <span>缓存 {fmtTokens(displayedTokens.cacheRead)}</span>
            <span>{displayedTokens.taskCount} 个任务</span>
          </div>
          {dailyTokenData.length === 0 ? (
            <EmptyHint text="暂无 Token 数据（发起任务或对话后开始计量）" />
          ) : (
            <ChartContainer config={tokenTrendConfig} className="h-[210px] w-full">
              <AreaChart data={dailyTokenData} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                <defs>
                  <linearGradient id="fillInput" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--color-input)" stopOpacity={0.55} />
                    <stop offset="95%" stopColor="var(--color-input)" stopOpacity={0.03} />
                  </linearGradient>
                  <linearGradient id="fillOutput" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--color-output)" stopOpacity={0.5} />
                    <stop offset="95%" stopColor="var(--color-output)" stopOpacity={0.03} />
                  </linearGradient>
                  <linearGradient id="fillCache" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--color-cacheRead)" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="var(--color-cacheRead)" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="3 3" opacity={0.25} />
                <XAxis
                  dataKey="date"
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 10 }}
                  tickMargin={6}
                  interval="preserveStartEnd"
                />
                <YAxis
                  tickFormatter={(v) => fmtTokens(Number(v))}
                  tickLine={false}
                  axisLine={false}
                  tick={{ fontSize: 10 }}
                  width={40}
                />
                <ChartTooltip
                  cursor={false}
                  content={
                    <ChartTooltipContent
                      indicator="line"
                      formatter={(value, name) => (
                        <div className="flex w-full items-center justify-between gap-4">
                          <span>
                            {(tokenTrendConfig as Record<string, { label: string }>)[String(name)]?.label ??
                              String(name)}
                          </span>
                          <span className="font-mono font-semibold tabular-nums">{fmtTokens(Number(value))}</span>
                        </div>
                      )}
                    />
                  }
                />
                <Area
                  dataKey="input"
                  type="monotone"
                  stroke="var(--color-input)"
                  strokeWidth={1.6}
                  fill="url(#fillInput)"
                />
                <Area
                  dataKey="output"
                  type="monotone"
                  stroke="var(--color-output)"
                  strokeWidth={1.6}
                  fill="url(#fillOutput)"
                />
                <Area
                  dataKey="cacheRead"
                  type="monotone"
                  stroke="var(--color-cacheRead)"
                  strokeWidth={1.4}
                  strokeDasharray="4 3"
                  fill="url(#fillCache)"
                />
              </AreaChart>
            </ChartContainer>
          )}
        </Card>

        <Card className="gap-2 p-4">
          <PanelHeader
            icon={TargetIcon}
            title="任务状态"
            extra={<span className="font-mono text-[10px] text-muted-foreground tabular-nums">{tasks.length} 个</span>}
          />
          {taskSlices.length === 0 ? (
            <EmptyHint text="暂无任务" />
          ) : (
            <>
              <div className="relative">
                <ChartContainer config={{ value: { label: "任务" } }} className="mx-auto h-[168px] w-full">
                  <PieChart>
                    <Pie
                      data={taskSlices}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={52}
                      outerRadius={74}
                      paddingAngle={3}
                      strokeWidth={0}
                    >
                      {taskSlices.map((s) => (
                        <Cell key={s.name} fill={s.fill} />
                      ))}
                    </Pie>
                    <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel />} />
                  </PieChart>
                </ChartContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-semibold text-xl tabular-nums leading-none">{tasks.length}</span>
                  <span className="mono-label mt-1 text-[8px]">total</span>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 border-t border-border/50 pt-2">
                {taskSlices.map((s) => (
                  <LegendDot key={s.name} color={s.fill} label={s.name} value={s.value} />
                ))}
              </div>
            </>
          )}
        </Card>
      </div>

      {/* ── 漏洞雷达 + 资产构成 + 流量状态码 ── */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Card className="gap-2 p-4">
          <PanelHeader
            icon={BugIcon}
            title="漏洞等级雷达"
            extra={<span className="font-mono text-[10px] text-muted-foreground tabular-nums">{findings.length}</span>}
          />
          {findings.length === 0 ? (
            <EmptyHint text="暂无确认漏洞" />
          ) : (
            <ChartContainer config={severityConfig} className="mx-auto h-[190px] w-full">
              <RadarChart data={severityRadar} outerRadius="72%">
                <PolarGrid stroke="var(--border)" />
                <PolarAngleAxis dataKey="subject" tick={{ fontSize: 10 }} />
                <Radar
                  dataKey="value"
                  stroke="var(--chart-5)"
                  strokeWidth={1.6}
                  fill="var(--chart-5)"
                  fillOpacity={0.28}
                  dot
                />
              </RadarChart>
            </ChartContainer>
          )}
          <div className="grid grid-cols-4 gap-1 border-t border-border/50 pt-2 text-center">
            {[
              { label: "严重", v: findingsBySev.critical, cls: "text-rose-400" },
              { label: "高危", v: findingsBySev.high, cls: "text-red-400" },
              { label: "中危", v: findingsBySev.medium, cls: "text-amber-400" },
              { label: "低危", v: findingsBySev.low, cls: "text-muted-foreground" },
            ].map((s) => (
              <div key={s.label}>
                <div className={cn("font-mono font-semibold tabular-nums", s.cls)}>{s.v}</div>
                <div className="text-[9px] text-muted-foreground">{s.label}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card className="gap-2 p-4">
          <PanelHeader
            icon={NetworkIcon}
            title="资产构成"
            extra={<span className="font-mono text-[10px] text-muted-foreground tabular-nums">{totalAssets}</span>}
          />
          {assetSlices.length === 0 ? (
            <EmptyHint text="暂无资产数据" />
          ) : (
            <div className="flex items-center gap-2">
              <div className="relative shrink-0">
                <ChartContainer config={{ value: { label: "资产" } }} className="h-[150px] w-[150px]">
                  <PieChart>
                    <Pie
                      data={assetSlices}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={44}
                      outerRadius={64}
                      paddingAngle={2}
                      strokeWidth={0}
                    >
                      {assetSlices.map((s) => (
                        <Cell key={s.name} fill={s.fill} />
                      ))}
                    </Pie>
                    <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel />} />
                  </PieChart>
                </ChartContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-semibold text-base tabular-nums leading-none">{totalAssets}</span>
                  <span className="mono-label mt-0.5 text-[8px]">nodes</span>
                </div>
              </div>
              <div className="flex min-w-0 flex-1 flex-col gap-1.5">
                {assetSlices.map((s) => (
                  <LegendDot key={s.name} color={s.fill} label={s.name} value={s.value} />
                ))}
              </div>
            </div>
          )}
        </Card>

        <Card className="gap-2 p-4">
          <PanelHeader
            icon={ActivityIcon}
            title="流量状态码"
            extra={
              <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                {traffic.length} 次 · 异常 {trafficErrors}
              </span>
            }
          />
          {trafficByCodes.length === 0 ? (
            <EmptyHint text="暂无流量数据" />
          ) : (
            <ChartContainer config={trafficConfig} className="h-[190px] w-full">
              <BarChart data={trafficByCodes} margin={{ top: 8, right: 4, bottom: 0, left: 0 }}>
                <CartesianGrid vertical={false} strokeDasharray="3 3" opacity={0.25} />
                <XAxis dataKey="label" tickLine={false} axisLine={false} tick={{ fontSize: 10 }} tickMargin={6} />
                <YAxis tickLine={false} axisLine={false} tick={{ fontSize: 10 }} width={28} allowDecimals={false} />
                <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel />} />
                <Bar dataKey="n" radius={[4, 4, 0, 0]} maxBarSize={46}>
                  {trafficByCodes.map((c) => (
                    <Cell key={c.code} fill={codeFill(c.code)} />
                  ))}
                </Bar>
              </BarChart>
            </ChartContainer>
          )}
        </Card>
      </div>

      {/* ── 工具执行 + LLM 录制 + 系统状态 ── */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Card className="gap-2 p-4">
          <PanelHeader
            icon={TerminalIcon}
            title="工具执行"
            extra={
              <Link
                href="/function/commands"
                className="flex items-center gap-0.5 text-[10px] text-muted-foreground hover:text-foreground"
              >
                全部 {commandTotal} <ArrowUpRightIcon className="size-3" />
              </Link>
            }
          />
          {topTools.length === 0 ? (
            <EmptyHint text="暂无工具调用" />
          ) : (
            <ChartContainer config={toolConfig} className="h-[168px] w-full">
              <BarChart data={topTools} layout="vertical" margin={{ top: 2, right: 8, bottom: 2, left: 0 }}>
                <XAxis type="number" hide />
                <YAxis
                  type="category"
                  dataKey="tool"
                  tickLine={false}
                  axisLine={false}
                  width={96}
                  tick={{ fontSize: 10 }}
                />
                <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel />} />
                <Bar dataKey="total" radius={[0, 4, 4, 0]} maxBarSize={16}>
                  {topTools.map((t, i) => (
                    <Cell key={t.tool} fill={SLICE_COLORS[i % SLICE_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ChartContainer>
          )}
          <div className="space-y-1 border-t border-border/50 pt-2">
            {recentCommands.slice(0, 3).map((c) => (
              <div key={c.id} className="flex items-center gap-1.5 text-[10px]">
                <span
                  className={cn(
                    "shrink-0 rounded border px-1 font-mono text-[9px]",
                    c.is_error
                      ? "border-red-500/30 bg-red-500/10 text-red-400"
                      : "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
                  )}
                >
                  {c.is_error ? "err" : "ok"}
                </span>
                <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground">{c.tool}</span>
                <span className="shrink-0 text-[9px] text-muted-foreground tabular-nums">{fmtRel(c.created_at)}</span>
              </div>
            ))}
          </div>
        </Card>

        <Card className="gap-2 p-4">
          <PanelHeader
            icon={RadioIcon}
            title="LLM 录制"
            extra={
              <Link
                href="/function/llm-records"
                className="flex items-center gap-0.5 text-[10px] text-muted-foreground hover:text-foreground"
              >
                全部 {llmTotal} <ArrowUpRightIcon className="size-3" />
              </Link>
            }
          />
          <div className="flex items-center justify-between rounded-lg border border-border/60 bg-muted/20 px-2.5 py-1.5">
            <span className="text-[10px] text-muted-foreground">录制开关</span>
            <Badge
              variant="outline"
              className={cn(
                "text-[10px]",
                settings?.llm_record
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                  : "text-muted-foreground",
              )}
            >
              {settings?.llm_record ? "已开启" : "已关闭"}
            </Badge>
          </div>
          <div className="flex flex-col gap-1">
            {llmRecords.length === 0 ? (
              <div className="py-6 text-center text-[11px] text-muted-foreground">暂无录制记录</div>
            ) : (
              llmRecords.slice(0, 5).map((r) => (
                <div key={r.id} className="flex items-center gap-1.5 border-b border-border/40 py-1 last:border-0">
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      r.status === "ok" ? "bg-emerald-400" : "bg-red-400",
                    )}
                  />
                  <span className="min-w-0 flex-1 truncate font-mono text-[10px]">{r.model || r.profile_name}</span>
                  <span className="shrink-0 font-mono text-[9px] text-muted-foreground tabular-nums">
                    {r.latency_ms}ms
                  </span>
                  <span className="shrink-0 font-mono text-[9px] text-muted-foreground tabular-nums">
                    {fmtTokens(r.input_tokens + r.output_tokens)}
                  </span>
                </div>
              ))
            )}
          </div>
        </Card>

        <Card className="gap-2 p-4">
          <PanelHeader icon={ShieldCheckIcon} title="系统状态" />
          <div className="flex flex-col gap-1.5">
            {[
              {
                label: "LLM 配置",
                value: stats?.llm_configured ? "已配置" : "未配置",
                ok: !!stats?.llm_configured,
              },
              {
                label: "流量捕获",
                value: settings?.traffic_capture ? "开启" : "关闭",
                ok: !!settings?.traffic_capture,
              },
              {
                label: "LLM 录制",
                value: settings?.llm_record ? "开启" : "关闭",
                ok: !!settings?.llm_record,
              },
            ].map((row) => (
              <div
                key={row.label}
                className="flex items-center justify-between rounded-lg border border-border/60 bg-muted/20 px-2.5 py-1.5"
              >
                <span className="text-[10px] text-muted-foreground">{row.label}</span>
                <span
                  className={cn(
                    "flex items-center gap-1 font-mono text-[10px]",
                    row.ok ? "text-emerald-400" : "text-muted-foreground",
                  )}
                >
                  <span className={cn("size-1.5 rounded-full", row.ok ? "bg-emerald-400" : "bg-muted-foreground/50")} />
                  {row.value}
                </span>
              </div>
            ))}
            {activeProfile && (
              <div className="flex items-center justify-between rounded-lg border border-border/60 bg-muted/20 px-2.5 py-1.5">
                <span className="text-[10px] text-muted-foreground">激活模型</span>
                <span className="truncate font-mono text-[10px]">{activeProfile.model}</span>
              </div>
            )}
          </div>

          {pendingCount > 0 ? (
            <div className="mt-1">
              <div className="mb-1 font-medium text-[10px] text-amber-400">待审批 ({pendingCount})</div>
              <div className="flex flex-col gap-1">
                {pending.slice(0, 3).map((p) => (
                  <Link
                    key={p.id}
                    href="/system/intercept/approvals"
                    className="flex items-center justify-between rounded-lg border border-amber-500/20 bg-amber-500/5 px-2 py-1.5 hover:bg-amber-500/10"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-[10px] font-medium">{p.tool_name}</div>
                      <div className="truncate text-[9px] text-muted-foreground">{p.agent_name}</div>
                    </div>
                    <ArrowUpRightIcon className="size-3 shrink-0 text-amber-400" />
                  </Link>
                ))}
              </div>
            </div>
          ) : (
            <div className="flex items-center justify-center gap-1.5 rounded-lg border border-dashed border-border/60 px-3 py-2.5 text-[10px] text-muted-foreground">
              <ShieldCheckIcon className="size-3.5 text-emerald-500/60" />
              无待审批拦截
            </div>
          )}
        </Card>
      </div>

      {/* ── 活动流 | 发现 ── */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Card className="gap-2 p-4">
          <PanelHeader
            icon={ActivityIcon}
            title="活动流"
            extra={
              <Link
                href="/function/tasks"
                className="flex items-center gap-0.5 text-[10px] text-muted-foreground hover:text-foreground"
              >
                查看任务 <ArrowUpRightIcon className="size-3" />
              </Link>
            }
          />
          <div className="flex flex-wrap gap-1.5">
            {(["tool_use", "tool_result", "text", "thinking", "result"] as const).map((kind) => {
              const count = activity.filter((a) => a.kind === kind).length;
              if (count === 0) return null;
              return (
                <span
                  key={kind}
                  className="rounded border border-border/60 bg-muted/20 px-1.5 py-0.5 font-mono text-[9px] text-muted-foreground"
                >
                  {kind} <strong className="text-foreground/70">{count}</strong>
                </span>
              );
            })}
          </div>
          <div className="divide-y divide-border/50">
            {recentActivity.length === 0 ? (
              <div className="py-4 text-center text-[11px] text-muted-foreground">暂无活动记录</div>
            ) : (
              recentActivity.map((a) => (
                <div key={a.seq} className="flex gap-2.5 py-2">
                  <span
                    className={cn(
                      "shrink-0 self-start rounded border px-1.5 py-0.5 font-mono text-[9px]",
                      workerBg(a.worker),
                    )}
                  >
                    {a.worker}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-[11px]">{kindLabel(a)}</div>
                    <div className="mt-0.5 truncate text-[10px] text-muted-foreground">{a.summary}</div>
                  </div>
                  <span className="shrink-0 text-[9px] text-muted-foreground tabular-nums">{fmtRel(a.ts)}</span>
                </div>
              ))
            )}
          </div>
        </Card>

        <Card className="gap-2 p-4">
          <PanelHeader
            icon={BugIcon}
            title="最新发现"
            extra={
              <Link
                href="/function/findings"
                className="flex items-center gap-0.5 text-[10px] text-muted-foreground hover:text-foreground"
              >
                全部 <ArrowUpRightIcon className="size-3" />
              </Link>
            }
          />
          <div className="divide-y divide-border/50">
            {recentFindings.length === 0 ? (
              <div className="py-4 text-center text-[11px] text-muted-foreground">暂无发现</div>
            ) : (
              recentFindings.map((f) => (
                <div key={f.id} className="flex items-start gap-2 py-2">
                  <StatusBadge
                    domain="severity"
                    value={f.severity}
                    className="mt-0.5 shrink-0 px-1.5 py-0 text-[10px]"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-[11px]">{f.vulnclass}</span>
                      {f.task_description && (
                        <span className="truncate text-[10px] text-muted-foreground">{f.task_description}</span>
                      )}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-[10px] text-muted-foreground leading-snug">
                      {f.summary}
                    </div>
                  </div>
                  <span className="shrink-0 text-[9px] text-muted-foreground tabular-nums">{fmtRel(f.ts)}</span>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>

      {/* ── 任务表格 ── */}
      <Card className="overflow-hidden py-0">
        <div className="flex items-center justify-between border-b border-border/60 px-4 py-3">
          <div className="flex items-center gap-1.5 font-semibold text-[11px] uppercase tracking-wide">
            <ClockIcon className="size-3.5 text-muted-foreground" />
            最近任务
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[10px] text-muted-foreground">{tasks.length} 个任务</span>
            <Link
              href="/function/tasks"
              className="flex items-center gap-0.5 text-[10px] text-muted-foreground hover:text-foreground"
            >
              全部 <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>
        </div>
        <table className="w-full border-collapse text-xs">
          <thead>
            <tr className="border-b border-border/60">
              {["任务", "状态", "引擎", "目标进度", "在途", "最近活动"].map((h) => (
                <th
                  key={h}
                  className="px-4 py-2 text-left font-semibold text-[9px] text-muted-foreground uppercase tracking-widest"
                >
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sortedTasks.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-xs text-muted-foreground">
                  暂无任务
                </td>
              </tr>
            ) : (
              sortedTasks.map((t) => {
                const goalsPct = t.goals_total ? Math.round(((t.goals_met ?? 0) / t.goals_total) * 100) : null;
                return (
                  <tr
                    key={t.id}
                    className="border-b border-border/50 transition-colors last:border-0 hover:bg-muted/30"
                  >
                    <td className="max-w-xs px-4 py-3">
                      <Link href={`/function/tasks/detail?id=${t.id}`} className="group flex flex-col">
                        <span className="truncate font-medium group-hover:underline">{t.description}</span>
                        <span className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">{t.id}</span>
                      </Link>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge domain="task" value={t.status} dot className="px-1.5 py-0 text-[10px]" />
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge
                        domain="engine"
                        value={t.engine_mode ?? "idle"}
                        className="px-1.5 py-0 text-[10px]"
                      />
                    </td>
                    <td className="px-4 py-3">
                      {goalsPct !== null ? (
                        <div className="flex items-center gap-2">
                          <Progress value={goalsPct} className="h-1 w-14" />
                          <span className="tabular-nums text-muted-foreground">
                            {t.goals_met ?? 0}/{t.goals_total}
                          </span>
                        </div>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 tabular-nums">
                      {(t.in_flight ?? 0) > 0 ? (
                        <span className="font-semibold">{t.in_flight}</span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-muted-foreground tabular-nums">
                      {fmtRel(t.last_activity_unix ?? t.created_unix)}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
