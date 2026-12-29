"use client";

import * as React from "react";
import Link from "next/link";
import { RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Deck, DeckCell, DeckGrid, PageHeader, Signal } from "@/components/instrument";
import { api } from "@/lib/api";
import type { ObservabilityMetrics, ObservabilityRun } from "@/lib/types";

function fmtTokens(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(Math.round(n));
}

function fmtMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  return `${(ms / 60_000).toFixed(1)}m`;
}

function fmtPct(v: number): string {
  if (!Number.isFinite(v)) return "—";
  return `${(v * 100).toFixed(1)}%`;
}

function fmtTime(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts || "—";
  return d.toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

const MODE_LABEL: Record<string, string> = {
  plan_execute: "计划执行",
  supervisor: "专家协作",
};

const TASK_STATUS_LABEL: Record<string, string> = {
  created: "已创建",
  queued: "排队中",
  running: "执行中",
  paused: "已暂停",
  done: "已完成",
  failed: "失败",
  timeout: "超时",
};

const PLAN_STATUS_LABEL: Record<string, string> = {
  running: "执行中",
  completed: "已完成",
  failed: "失败",
  stopped: "已停止",
  interrupted: "已中断",
};

function RunRow({ run }: { run: ObservabilityRun }) {
  const status = run.plan_status ? PLAN_STATUS_LABEL[run.plan_status] ?? run.plan_status : TASK_STATUS_LABEL[run.task_status] ?? run.task_status;
  const subagents = run.subagents_total > 0 ? `${run.subagents_completed}/${run.subagents_total}` : "—";
  const avgMs = run.subagents_total > 0 ? fmtMs(run.avg_subagent_ms) : "—";
  return (
    <tr className="border-b border-border/40 last:border-0 hover:bg-foreground/[0.02]">
      <td className="px-3 py-2 align-top">
        <Link href={`/chat/?c=${run.conversation_id}`} className="line-clamp-2 text-[13px] hover:underline">
          {run.title}
        </Link>
        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          <span className="font-mono">#{run.conversation_id}</span>
          {run.task_id > 0 && (
            <Link href={`/function/tasks/detail?id=${run.task_id}`} className="font-mono hover:underline">
              任务 #{run.task_id}
            </Link>
          )}
          <span>{fmtTime(run.updated_at)}</span>
        </div>
      </td>
      <td className="px-3 py-2 align-top text-[12px]">{MODE_LABEL[run.mode] ?? run.mode}</td>
      <td className="px-3 py-2 align-top">
        <span
          className="text-[12px]"
          style={{
            color:
              run.plan_status === "failed" || run.task_status === "failed"
                ? "var(--signal-bad)"
                : run.plan_status === "completed" || run.task_status === "done"
                  ? "var(--signal-ok)"
                  : "var(--text)",
          }}
        >
          {status}
        </span>
        {run.plan_error && <div className="mt-0.5 line-clamp-2 text-[11px] text-[var(--signal-warn)]">{run.plan_error}</div>}
      </td>
      <td className="px-3 py-2 align-top text-right font-mono text-[12px] tabular-nums">
        <div>{fmtTokens(run.tokens.effective_tokens)}</div>
        <div className="text-[10px] text-muted-foreground">
          入 {fmtTokens(run.tokens.input_tokens)} / 出 {fmtTokens(run.tokens.output_tokens)}
        </div>
        <div className="text-[10px] text-muted-foreground">缓存 {fmtTokens(run.tokens.cache_read_tokens)}</div>
      </td>
      <td className="px-3 py-2 align-top text-right font-mono text-[12px] tabular-nums">
        <div>{run.findings}</div>
        <div className="text-[10px] text-muted-foreground">
          {run.findings > 0 ? `每发现 ${fmtTokens(run.tokens_per_finding)}` : "无有效发现"}
        </div>
      </td>
      <td className="px-3 py-2 align-top text-right font-mono text-[12px] tabular-nums">
        {run.steps_total > 0 ? (
          <>
            <div>
              {run.steps_done}/{run.steps_total}
            </div>
            <div className="text-[10px] text-muted-foreground">
              复盘 {run.replans}
              {run.max_replans > 0 ? `/${run.max_replans}` : ""}
            </div>
          </>
        ) : (
          <>
            <div>复盘 {run.replans}</div>
            <div className="text-[10px] text-muted-foreground">—</div>
          </>
        )}
      </td>
      <td className="px-3 py-2 align-top text-right font-mono text-[12px] tabular-nums">
        <div>{subagents}</div>
        <div className="text-[10px] text-muted-foreground">
          {avgMs}
          {run.subagents_failed > 0 ? ` · 失败 ${run.subagents_failed}` : ""}
        </div>
      </td>
      <td className="px-3 py-2 align-top text-right font-mono text-[12px] tabular-nums">
        <div>{run.evidence_files}</div>
        <div className="text-[10px] text-muted-foreground">快照 {run.context_snapshots}</div>
      </td>
    </tr>
  );
}

export default function ObservabilityPage() {
  const [data, setData] = React.useState<ObservabilityMetrics | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.observabilityMetrics());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 15_000);
    return () => window.clearInterval(timer);
  }, [load]);

  const s = data?.summary;
  const daily = React.useMemo(() => {
    const map = new Map<string, { date: string; effective: number; input: number; output: number }>();
    for (const d of data?.usage_daily ?? []) {
      const cur = map.get(d.date) ?? { date: d.date, effective: 0, input: 0, output: 0 };
      cur.input += d.input_tokens;
      cur.output += d.output_tokens;
      cur.effective += Math.max(0, d.input_tokens - d.cache_read_tokens) + d.output_tokens;
      map.set(d.date, cur);
    }
    return [...map.values()].sort((a, b) => a.date.localeCompare(b.date));
  }, [data]);
  const maxDaily = Math.max(1, ...daily.map((d) => d.effective));

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        index="09"
        channel="OBSERVABILITY / COST"
        title="观测成本"
        subtitle="编排运行质量与模型 Token 成本：run 级用量、有效发现成本、复盘与子代理效率"
        meta={
          <>
            <Signal tone={error ? "bad" : "ok"} label={error ? "指标读取失败" : "实时聚合"} pulse={false} />
            {data && (
              <span className="tech text-[12px] text-muted-foreground">更新于 {fmtTime(data.generated_at)}</span>
            )}
          </>
        }
        actions={
          <Button size="sm" variant="secondary" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
            刷新
          </Button>
        }
      />

      {error && <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">{error}</div>}

      <DeckGrid cols={4}>
        <DeckCell
          label="编排运行"
          value={s?.runs_total ?? 0}
          unit="轮"
          hint={s ? `计划 ${s.plan_runs} / 协作 ${s.supervisor_runs}` : "—"}
          tone="primary"
        />
        <DeckCell
          label="有效 Token"
          value={fmtTokens(s?.effective_tokens ?? 0)}
          hint={s ? `入 ${fmtTokens(s.input_tokens)} · 出 ${fmtTokens(s.output_tokens)} · 缓存 ${fmtTokens(s.cache_read_tokens)}` : "—"}
        />
        <DeckCell label="有效发现" value={s?.findings_total ?? 0} unit="条" hint="绑定任务下已登记的漏洞" />
        <DeckCell
          label="每发现成本"
          value={s && s.findings_total > 0 ? fmtTokens(s.tokens_per_finding) : "—"}
          unit={s && s.findings_total > 0 ? "token/条" : undefined}
          hint={s && s.findings_total > 0 ? "有效 Token ÷ 有效发现" : "暂无有效发现"}
        />
        <DeckCell label="复盘总轮次" value={s?.replans_total ?? 0} unit="轮" hint="计划执行的 Replanner 决策次数" />
        <DeckCell
          label="子代理成功率"
          value={s && s.subagents_completed + s.subagents_failed > 0 ? fmtPct(s.subagent_success_rate) : "—"}
          hint={s ? `完成 ${s.subagents_completed} / 失败 ${s.subagents_failed} / 总计 ${s.subagents_total}` : "—"}
        />
        <DeckCell label="平均子代理耗时" value={s && s.subagents_completed > 0 ? fmtMs(s.avg_subagent_ms) : "—"} hint="按已完成子角色加权平均" />
        <DeckCell
          label="证据文件"
          value={s?.evidence_files ?? 0}
          unit="个"
          hint={s ? `上下文快照 ${s.context_snapshots} 次` : "—"}
        />
      </DeckGrid>

      <Deck index="02" title="编排运行明细" hint={`最近 ${data?.runs.length ?? 0} 轮 · 计划执行 / 专家协作`}>
        {!data || data.runs.length === 0 ? (
          <p className="border border-border/65 py-10 text-center text-[13px] text-muted-foreground">（暂无编排运行记录）</p>
        ) : (
          <div className="overflow-x-auto border border-border/65">
            <table className="w-full min-w-[980px] border-collapse text-left">
              <thead>
                <tr className="border-b border-border/60 bg-foreground/[0.02] text-[11px] tracking-[0.08em] text-muted-foreground uppercase">
                  <th className="px-3 py-2 font-normal">会话 / 任务</th>
                  <th className="px-3 py-2 font-normal">模式</th>
                  <th className="px-3 py-2 font-normal">状态</th>
                  <th className="px-3 py-2 text-right font-normal">有效 Token</th>
                  <th className="px-3 py-2 text-right font-normal">发现 / 成本</th>
                  <th className="px-3 py-2 text-right font-normal">步骤 / 复盘</th>
                  <th className="px-3 py-2 text-right font-normal">子代理</th>
                  <th className="px-3 py-2 text-right font-normal">证据 / 快照</th>
                </tr>
              </thead>
              <tbody>
                {data.runs.map((r) => (
                  <RunRow key={r.conversation_id} run={r} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Deck>

      <Deck index="03" title="模型配置用量" hint="全局 llm_usage 账本（包含单兵、编排与后台任务）">
        {!data || data.usage_by_profile.length === 0 ? (
          <p className="border border-border/65 py-8 text-center text-[13px] text-muted-foreground">（暂无模型用量记录）</p>
        ) : (
          <div className="overflow-x-auto border border-border/65">
            <table className="w-full min-w-[760px] border-collapse text-left">
              <thead>
                <tr className="border-b border-border/60 bg-foreground/[0.02] text-[11px] tracking-[0.08em] text-muted-foreground uppercase">
                  <th className="px-3 py-2 font-normal">模型配置</th>
                  <th className="px-3 py-2 text-right font-normal">调用</th>
                  <th className="px-3 py-2 text-right font-normal">任务数</th>
                  <th className="px-3 py-2 text-right font-normal">输入</th>
                  <th className="px-3 py-2 text-right font-normal">输出</th>
                  <th className="px-3 py-2 text-right font-normal">缓存读</th>
                  <th className="px-3 py-2 text-right font-normal">缓存写</th>
                </tr>
              </thead>
              <tbody>
                {data.usage_by_profile.map((p) => (
                  <tr key={p.profile_name || "(unknown)"} className="border-b border-border/40 last:border-0">
                    <td className="px-3 py-2 text-[13px]">{p.profile_name || "（未知/环境配置）"}</td>
                    <td className="px-3 py-2 text-right font-mono text-[12px] tabular-nums">{p.calls}</td>
                    <td className="px-3 py-2 text-right font-mono text-[12px] tabular-nums">{p.tasks}</td>
                    <td className="px-3 py-2 text-right font-mono text-[12px] tabular-nums">{fmtTokens(p.input_tokens)}</td>
                    <td className="px-3 py-2 text-right font-mono text-[12px] tabular-nums">{fmtTokens(p.output_tokens)}</td>
                    <td className="px-3 py-2 text-right font-mono text-[12px] tabular-nums">{fmtTokens(p.cache_read_tokens)}</td>
                    <td className="px-3 py-2 text-right font-mono text-[12px] tabular-nums">{fmtTokens(p.cache_write_tokens)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Deck>

      <Deck index="04" title="近 30 天 Token 趋势" hint="按 UTC 日期聚合有效 Token（input - cache_read + output）">
        {daily.length === 0 ? (
          <p className="border border-border/65 py-8 text-center text-[13px] text-muted-foreground">（暂无趋势数据）</p>
        ) : (
          <div className="flex h-40 items-end gap-1.5 overflow-x-auto border border-border/65 px-3 pt-4 pb-2">
            {daily.map((d) => (
              <div key={d.date} className="flex min-w-[18px] flex-1 flex-col items-center gap-1" title={`${d.date} · 有效 ${d.effective}`}>
                <div
                  className="w-full rounded-t bg-primary/70"
                  style={{ height: `${Math.max(2, Math.round((d.effective / maxDaily) * 110))}px` }}
                />
                <span className="rotate-45 font-mono text-[9px] text-muted-foreground">{d.date.slice(5)}</span>
              </div>
            ))}
          </div>
        )}
      </Deck>
    </div>
  );
}
