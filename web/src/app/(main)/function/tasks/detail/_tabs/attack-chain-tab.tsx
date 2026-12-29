"use client";

import * as React from "react";
import { ArrowDownIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import { api } from "@/lib/api";
import type { AttackChainNode, AttackChainReport } from "@/lib/types";

const PHASE_STYLE: Record<string, { color: string; bg: string }> = {
  recon: { color: "var(--signal-trace)", bg: "bg-sky-500/10" },
  enumeration: { color: "var(--primary)", bg: "bg-primary/10" },
  exploit: { color: "var(--signal-warn)", bg: "bg-amber-500/10" },
  impact: { color: "var(--signal-bad)", bg: "bg-rose-500/10" },
  finding: { color: "var(--signal-ok)", bg: "bg-emerald-500/10" },
  other: { color: "var(--muted-foreground)", bg: "bg-muted/40" },
};

function phaseStyle(phase: string) {
  return PHASE_STYLE[phase] ?? PHASE_STYLE.other;
}

function fmtTime(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function NodeCard({ node, index }: { node: AttackChainNode; index: number }) {
  const st = phaseStyle(node.phase);
  const failed = node.status === "failed";
  const unverified = node.status === "unverified" || node.evidence_verified === false;
  return (
    <div className="relative flex gap-3">
      {/* 左侧链路线 */}
      <div className="flex w-6 shrink-0 flex-col items-center">
        <div
          className="flex size-6 shrink-0 items-center justify-center rounded-full border text-[11px] font-mono"
          style={{ borderColor: st.color, color: st.color }}
        >
          {index + 1}
        </div>
        <div className="my-1 w-px flex-1 bg-border/70" />
      </div>
      <div className={cn("mb-3 min-w-0 flex-1 rounded-md border border-border/60 px-3 py-2", st.bg)}>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className="px-1.5 py-0 text-[11px] font-normal" style={{ color: st.color, borderColor: st.color }}>
            {node.phase_label}
          </Badge>
          <span className="min-w-0 flex-1 truncate text-[13px] font-medium">{node.title}</span>
          <span
            className="shrink-0 text-[11px]"
            style={{ color: failed ? "var(--signal-bad)" : unverified ? "var(--signal-warn)" : "var(--signal-ok)" }}
          >
            {failed ? "执行失败" : unverified ? "证据未核对" : "已核对"}
          </span>
        </div>
        {node.summary && <div className="mt-1 line-clamp-2 break-words text-[12px] text-muted-foreground">{node.summary}</div>}
        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
          <span className="font-mono">{node.tool}</span>
          {node.worker && <span>执行方：{node.worker}</span>}
          <span>{fmtTime(node.at)}</span>
          {node.finding_id ? <span className="font-mono">漏洞 #{node.finding_id}</span> : null}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-muted-foreground/80">
          <span className="font-mono">tool_call_id: {node.tool_use_id}</span>
          {node.tool_use_id && !unverified && (
            <span className="inline-flex items-center gap-0.5" title="节点来自真实工具调用记录">
              <ShieldCheckIcon className="size-3" />真实调用
            </span>
          )}
          {unverified && <span className="text-[var(--signal-warn)]">证据引用无法解析到真实记录</span>}
        </div>
        {node.evidence && (
          <details className="mt-1.5">
            <summary className="cursor-pointer text-[11px] text-muted-foreground hover:text-foreground">查看证据片段</summary>
            <pre className="mt-1 max-h-44 overflow-auto whitespace-pre-wrap break-all rounded bg-background/70 p-2 text-[11px] text-muted-foreground">
              {node.evidence}
            </pre>
          </details>
        )}
      </div>
    </div>
  );
}

export function AttackChainTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<AttackChainReport | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [promoting, setPromoting] = React.useState(false);
  const [promoteNote, setPromoteNote] = React.useState("");
  const [promoteErr, setPromoteErr] = React.useState("");

  const promote = React.useCallback(async () => {
    setPromoting(true);
    setPromoteErr("");
    setPromoteNote("");
    try {
      const r = await api.promoteAttackChain(taskId);
      setPromoteNote(
        `已沉淀到项目黑板「${r.project_key}」：新建 ${r.created} · 更新 ${r.updated} · 未变化 ${r.unchanged}（漏洞 ${r.findings} 条，共 ${r.facts.length} 条事实）`,
      );
    } catch (e) {
      setPromoteErr((e as Error).message);
    } finally {
      setPromoting(false);
    }
  }, [taskId]);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setReport(await api.attackChain(taskId));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  return (
    <Card className="overflow-hidden py-0">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
        <div>
          <span className="tech text-[10px] tracking-[0.24em] text-muted-foreground">ATTACK CHAIN</span>
          <div className="mt-0.5 flex items-center gap-2">
            <h3 className="text-sm font-semibold tracking-tight">攻击链路</h3>
            {report && (
              <span className="text-xs text-muted-foreground">
                {report.summary.total_nodes} 节点 · 已核对 {report.summary.verified_nodes} · 漏洞 {report.summary.findings_total}
                {(report.summary.unverified_nodes ?? 0) > 0 && ` · 未核对 ${report.summary.unverified_nodes}`}
              </span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          <Button
            size="sm"
            variant="outline"
            onClick={() => void promote()}
            disabled={loading || promoting || !report || (report.nodes.length === 0 && report.findings.length === 0)}
            title="把本任务还原出的攻击链节点与真实漏洞幂等沉淀到项目事实黑板（跨会话复用）"
          >
            {promoting ? "沉淀中…" : "沉淀到黑板"}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
            刷新
          </Button>
        </div>
      </div>
      <CardContent className="p-4">
        {promoteNote && (
          <div className="mb-3 rounded-md border border-[var(--signal-ok)]/40 bg-[var(--signal-ok)]/5 px-3 py-2 text-[12px]">
            {promoteNote}
          </div>
        )}
        {promoteErr && (
          <div className="mb-3 rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">
            沉淀失败：{promoteErr}
          </div>
        )}
        {error && (
          <div className="mb-3 rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">{error}</div>
        )}
        {!report && !error && (
          <div className="py-12 text-center text-[13px] text-muted-foreground">{loading ? "正在从真实工具调用还原攻击链…" : "暂无数据"}</div>
        )}
        {report && (
          <>
            <div className="mb-4 rounded-md border border-border/60 bg-muted/20 px-3 py-2">
              <div className="text-[13px] leading-relaxed">{report.summary.narrative}</div>
              {report.summary.phase_sequence.length > 0 && (
                <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                  {report.summary.phase_sequence.map((p, i) => (
                    <React.Fragment key={p + i}>
                      {i > 0 && <span>→</span>}
                      <Badge variant="secondary" className="px-1.5 py-0 text-[11px] font-normal">
                        {p}
                      </Badge>
                    </React.Fragment>
                  ))}
                </div>
              )}
              <div className="mt-1.5 text-[11px] text-muted-foreground">
                链路节点均从真实工具调用（tool_use_id + tool_result）还原，未执行的计划或模型口头结论不会进入链路。
              </div>
            </div>

            {report.nodes.length === 0 ? (
              <div className="rounded-md border border-dashed border-border/70 px-4 py-10 text-center text-[13px] text-muted-foreground">
                当前任务探索流里还没有可还原的工具调用（例如任务尚未运行或仅输出了文本结论）。
              </div>
            ) : (
              <div>
                {report.nodes.map((n, i) => (
                  <React.Fragment key={n.id}>
                    <NodeCard node={n} index={i} />
                    {i < report.nodes.length - 1 && (
                      <div className="-mt-3 mb-1 ml-[11px] flex items-center gap-1 text-[10px] text-muted-foreground/70">
                        <ArrowDownIcon className="size-3" />
                        <span>下一步</span>
                      </div>
                    )}
                  </React.Fragment>
                ))}
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
