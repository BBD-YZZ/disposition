"use client";

import * as React from "react";
import { PageHeader, Signal, Toolbar } from "@/components/instrument";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { sseUrl } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { LogLine } from "@/lib/types";
import { cn } from "@/lib/utils";

// Mock demo：无后端 SSE，塞几行示例日志。
const MOCK_LOGS: LogLine[] = [
  { seq: 1, ts: "2026-07-26T03:55:00Z", level: "info", tag: "engine", text: "Disposition v0.1.0 backend listening on :8787 (workers=3)" },
  { seq: 2, ts: "2026-07-26T03:55:01Z", level: "info", tag: "config", text: "LLM configured from DB: anthropic / claude-opus-4-8" },
  { seq: 3, ts: "2026-07-26T03:56:10Z", level: "info", tag: "planner", text: "task t-acme-web: 第 3 轮规划，生成意图 i-4" },
  { seq: 4, ts: "2026-07-26T03:57:00Z", level: "warn", tag: "guard", text: "block bash: 目标越界 out.evil.example 不在 scope 内" },
  { seq: 5, ts: "2026-07-26T03:57:30Z", level: "info", tag: "work#1", text: "report_finding: Default Credentials (high) 已落库" },
  { seq: 6, ts: "2026-07-26T03:58:20Z", level: "error", tag: "work#3", text: "intercept: mysqldump 命中破坏性规则，等待人工审批" },
];

const LEVEL_LABEL: Record<"all" | LogLine["level"], string> = {
  all: "全部",
  info: "信息",
  warn: "警告",
  error: "错误",
};

const levelTone: Record<LogLine["level"], string> = {
  info: "text-foreground/80",
  warn: "text-[var(--signal-warn)]",
  error: "text-[var(--signal-bad)]",
};
const levelColor: Record<LogLine["level"], string> = {
  info: "var(--signal-ok)",
  warn: "var(--signal-warn)",
  error: "var(--signal-bad)",
};

// 时间列只留「月-日 时:分:秒」，年份对运行日志没有区分度，单行也更好扫。
function fmtTime(ts: string) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export default function LogsPage() {
  const [lines, setLines] = React.useState<LogLine[]>([]);
  const [q, setQ] = React.useState("");
  const [level, setLevel] = React.useState<"all" | LogLine["level"]>("all");
  const [paused, setPaused] = React.useState(false);
  const [autoScroll, setAutoScroll] = React.useState(true);
  const [loadingHistory, setLoadingHistory] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  const bottom = React.useRef<HTMLDivElement>(null);
  const stick = React.useRef(true);
  const pausedRef = React.useRef(false);
  pausedRef.current = paused;

  // Minimum db_id seen — used as the cursor for loading older history.
  const minDbId = React.useMemo(() => {
    let min = 0;
    for (const l of lines) {
      if (l.db_id && (min === 0 || l.db_id < min)) min = l.db_id;
    }
    return min;
  }, [lines]);

  // Live tail via SSE. on connect, replays whatever is in the ring (includes
  // DB-restored history from the last 100 rows written before restart).
  React.useEffect(() => {
    if (MOCK) {
      setLines(MOCK_LOGS);
      return;
    }
    // 会话是 HttpOnly cookie，跨端口直连后端时要显式允许携带凭据。
    const es = new EventSource(sseUrl("/api/logs/stream?since=0"), { withCredentials: true });
    es.onmessage = (e) => {
      if (pausedRef.current) return;
      try {
        const l = JSON.parse(e.data) as LogLine;
        setLines((prev) => (prev.some((x) => x.seq === l.seq) ? prev : [...prev, l].slice(-3000)));
      } catch {
        /* ignore malformed frame */
      }
    };
    return () => es.close();
  }, []);

  // Mark "has more" once we have any db_id in view.
  React.useEffect(() => {
    if (minDbId > 1) setHasMore(true);
  }, [minDbId]);

  async function loadOlderHistory() {
    if (loadingHistory) return;
    setLoadingHistory(true);
    try {
      const params = minDbId > 0 ? `?before=${minDbId}&limit=200` : `?limit=200`;
      const res = await fetch(`/api/logs/history${params}`);
      if (!res.ok) return;
      const data = await res.json() as { items: LogLine[]; has_more: boolean };
      if (data.items?.length) {
        // Assign synthetic seq numbers below current minimum to keep dedup working.
        setLines((prev) => {
          const minSeq = prev.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
          const older = data.items.map((l, i) => ({
            ...l,
            seq: minSeq - data.items.length + i,
          }));
          // Prepend, dedup by db_id, cap at 5000.
          const merged = [...older, ...prev];
          const seen = new Set<number>();
          const deduped = merged.filter((l) => {
            if (!l.db_id) return true;
            if (seen.has(l.db_id)) return false;
            seen.add(l.db_id);
            return true;
          });
          return deduped.slice(-5000);
        });
      }
      setHasMore(data.has_more ?? false);
    } finally {
      setLoadingHistory(false);
    }
  }

  const filtered = React.useMemo(() => {
    const needle = q.trim().toLowerCase();
    return lines.filter(
      (l) =>
        (level === "all" || l.level === level) &&
        (!needle || l.text.toLowerCase().includes(needle) || l.tag.toLowerCase().includes(needle)),
    );
  }, [lines, q, level]);

  React.useEffect(() => {
    if (autoScroll && stick.current && !paused) bottom.current?.scrollIntoView();
  }, [filtered, paused, autoScroll]);

  const counts = React.useMemo(() => {
    let info = 0,
      warn = 0,
      error = 0;
    for (const l of lines) {
      if (l.level === "warn") warn++;
      else if (l.level === "error") error++;
      else info++;
    }
    return { info, warn, error, total: lines.length };
  }, [lines]);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <PageHeader
        index="17"
        channel="LOGS / STREAM"
        title="运行日志"
        subtitle="后端实时日志流(planner / worker / 数据库 / 流量 …)"
        meta={
          <>
            <Signal tone={paused ? "warn" : "ok"} label={paused ? "已暂停" : "实时"} pulse={!paused} />
            <span className="tech text-[12px] text-muted-foreground tabular-nums">共 {counts.total} 行</span>
          </>
        }
      />

      <Toolbar className="gap-2">
        <Input
          placeholder="过滤(文本 / 模块)…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-8 max-w-xs"
        />
        <div className="flex gap-1">
          {(["all", "info", "warn", "error"] as const).map((lv) => (
            <Button
              key={lv}
              size="sm"
              variant={level === lv ? "default" : "outline"}
              className="h-8 gap-1.5 tabular-nums"
              onClick={() => setLevel(lv)}
            >
              {LEVEL_LABEL[lv]}
              <span className="text-[11px] opacity-70">{lv === "all" ? counts.total : counts[lv]}</span>
            </Button>
          ))}
        </div>
        <Button
          size="sm"
          variant={paused ? "default" : "outline"}
          className="h-8"
          onClick={() => setPaused((p) => !p)}
        >
          {paused ? "恢复接收" : "暂停接收"}
        </Button>
        <Button
          size="sm"
          variant={autoScroll ? "default" : "outline"}
          className="h-8"
          onClick={() => {
            const next = !autoScroll;
            if (next) stick.current = true;
            setAutoScroll(next);
          }}
        >
          {autoScroll ? "跟随滚动" : "停止跟随"}
        </Button>
        <Button size="sm" variant="outline" className="h-8" onClick={() => setLines([])}>
          清空日志
        </Button>
        <span className="tech ml-auto text-[12px] text-muted-foreground tabular-nums">
          {counts.total} 行 · <span style={{ color: "var(--signal-warn)" }}>{counts.warn} 警告</span> ·{" "}
          <span style={{ color: "var(--signal-bad)" }}>{counts.error} 错误</span>
        </span>
      </Toolbar>

      <div
        onScroll={(e) => {
          const el = e.currentTarget;
          stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
        className="tech h-[calc(100vh-16rem)] overflow-auto border border-border/65 text-[13px] leading-relaxed"
      >
        {/* 列头吸顶：长日志滚起来也能记住「时间 / 模块 / 内容」哪一列是哪一列。 */}
        <div className="sticky top-0 z-10 flex items-stretch gap-3 border-border/60 border-b bg-background/95 px-3 py-1 text-[11px] text-muted-foreground backdrop-blur">
          <span className="w-[2px] shrink-0" />
          <span className="w-[6.5rem] shrink-0">时间</span>
          <span className="w-[5.25rem] shrink-0">模块</span>
          <span className="min-w-0 flex-1">内容</span>
        </div>
        {paused && (
          <div className="border-[var(--signal-warn)]/40 bg-[var(--signal-warn)]/10 border-b px-3 py-1 text-[12px] text-[var(--signal-warn)]">
            已暂停接收，流在后台继续；点「恢复接收」后补上期间产生的日志。
          </div>
        )}
        {hasMore && (
          <div className="flex justify-center border-border/40 border-b py-2">
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-xs"
              disabled={loadingHistory}
              onClick={loadOlderHistory}
            >
              {loadingHistory ? "加载中…" : "加载历史"}
            </Button>
          </div>
        )}
        {filtered.length === 0 ? (
          <p className="py-10 text-center text-[13px] text-muted-foreground">暂无日志。</p>
        ) : (
          <div className="divide-y divide-border/40">
            {filtered.map((l) => {
              const body =
                l.tag && l.text.startsWith("[" + l.tag + "]")
                  ? l.text.slice(l.tag.length + 2).trimStart()
                  : l.text;
              return (
                <div
                  key={l.seq}
                  className="flex items-stretch gap-3 px-3 py-1 transition-colors hover:bg-foreground/[0.035]"
                >
                  <span className="w-[2px] shrink-0" style={{ background: levelColor[l.level] }} />
                  <span className="w-[6.5rem] shrink-0 whitespace-nowrap tabular-nums text-muted-foreground">
                    {fmtTime(l.ts)}
                  </span>
                  <span className="w-[5.25rem] shrink-0 truncate text-[12px] text-muted-foreground/80">
                    {l.tag || "—"}
                  </span>
                  <span className={cn("min-w-0 flex-1 whitespace-pre-wrap break-words", levelTone[l.level])}>
                    {body}
                  </span>
                </div>
              );
            })}
          </div>
        )}
        <div ref={bottom} />
      </div>
    </div>
  );
}
