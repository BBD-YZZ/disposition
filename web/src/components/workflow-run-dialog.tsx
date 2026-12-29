"use client";

import * as React from "react";
import { CheckIcon, RefreshCwIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { WorkflowNodeRun, WorkflowRun, WorkflowSummary } from "@/lib/types";
import {
  WORKFLOW_NODE_META,
  WORKFLOW_NODE_RUN_STATUS,
  WORKFLOW_RUN_STATUS,
  fmtWorkflowMs,
  fmtWorkflowTime,
  workflowErrorMessage,
} from "@/components/workflow-ui";

function fmtTokenCount(n?: number): string {
  const v = n ?? 0;
  if (v >= 1_000_000) return (v / 1_000_000).toFixed(2) + "M";
  if (v >= 1000) return (v / 1000).toFixed(1) + "k";
  return String(v);
}

function fmtCost(cost: number | undefined, currency?: string): string {
  return `${currency || "USD"} ${(cost ?? 0).toFixed(4)}`;
}

function StatusChip({ status }: { status: WorkflowRun["status"] }) {
  const meta = WORKFLOW_RUN_STATUS[status] ?? { label: status, color: "var(--muted-foreground)" };
  return (
    <span
      className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[12px] font-medium"
      style={{ color: meta.color, background: "color-mix(in srgb, " + meta.color + " 12%, transparent)" }}
    >
      <span className="size-1.5 rounded-full" style={{ background: meta.color }} />
      {meta.label}
    </span>
  );
}

function NodeRunRow({ run, currency }: { run: WorkflowNodeRun; currency?: string }) {
  const meta = WORKFLOW_NODE_META[run.type] ?? { label: run.type, color: "var(--muted-foreground)", hint: "" };
  const status = WORKFLOW_NODE_RUN_STATUS[run.status] ?? { label: run.status, color: "var(--muted-foreground)" };
  const hasUsage = !!(run.input_tokens || run.output_tokens || run.cache_read_tokens || run.cache_write_tokens || run.cost_usd);
  return (
    <div className="flex gap-2 border-b border-border/40 py-1.5 last:border-0">
      <span className="mt-1.5 size-1.5 shrink-0 rounded-full" style={{ background: status.color }} />
      <div className="min-w-0 flex-1 space-y-0.5">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]">
          <span className="font-medium">{run.label || run.node_id}</span>
          <span className="rounded px-1 text-[11px]" style={{ color: meta.color, background: "color-mix(in srgb, " + meta.color + " 12%, transparent)" }}>
            {meta.label}
          </span>
          <span style={{ color: status.color }}>{status.label}</span>
          <span className="font-mono text-[11px] text-muted-foreground">
            {run.node_id} · {fmtWorkflowMs(run.duration_ms)}
          </span>
        </div>
        {hasUsage && (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-muted-foreground">
            <span>tokens 输入 {fmtTokenCount(run.input_tokens)} / 输出 {fmtTokenCount(run.output_tokens)}</span>
            {run.cache_read_tokens ? <span>缓存读 {fmtTokenCount(run.cache_read_tokens)}</span> : null}
            {run.cost_usd ? <span>费用 {fmtCost(run.cost_usd, currency)}</span> : null}
          </div>
        )}
        {run.error && <div className="whitespace-pre-wrap break-words text-[12px] text-[var(--signal-bad)]">{run.error}</div>}
        {run.output && (
          <div
            className="line-clamp-3 whitespace-pre-wrap break-words text-[12px] text-muted-foreground"
            title={run.output}
          >
            {run.output}
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * 工作流运行记录弹窗：查看运行历史、节点结果、输出变量，并处理 HITL 人工审批与取消运行。
 * 由列表页「运行 / 记录」打开；运行中每 1.5 秒自动刷新。
 */
export function WorkflowRunDialog({
  workflow,
  open,
  onOpenChange,
  initialRunId,
}: {
  workflow: WorkflowSummary | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialRunId?: string | null;
}) {
  const [runs, setRuns] = React.useState<WorkflowRun[]>([]);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [selected, setSelected] = React.useState<WorkflowRun | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [comment, setComment] = React.useState("");
  const [deciding, setDeciding] = React.useState(false);
  const [cancelling, setCancelling] = React.useState(false);
  const [manualTick, setManualTick] = React.useState(0);

  // 打开弹窗时重置选择与输入；指定了本轮新启动的 runID 时优先选中它。
  React.useEffect(() => {
    if (!open) return;
    setComment("");
    setError("");
    setSelected(null);
    setSelectedId(initialRunId?.trim() ? initialRunId.trim() : null);
    setManualTick((v) => v + 1);
  }, [open, initialRunId, workflow?.id]);

  // 轮询运行列表。
  React.useEffect(() => {
    if (!open || !workflow) return;
    let alive = true;
    const refresh = async () => {
      try {
        const list = await api.workflowRuns(workflow.id, 30);
        if (!alive) return;
        setRuns(list);
        setError("");
        setSelectedId((cur) => cur ?? list[0]?.id ?? null);
      } catch (e) {
        if (alive) setError("加载运行记录失败：" + workflowErrorMessage(e));
      } finally {
        if (alive) setLoading(false);
      }
    };
    setLoading(true);
    void refresh();
    const timer = window.setInterval(() => void refresh(), 1800);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [open, workflow, manualTick]);

  // 轮询当前选中运行的详情（含 HITL 待审批状态）。
  React.useEffect(() => {
    if (!open || !selectedId) {
      setSelected(null);
      return;
    }
    let alive = true;
    const fetchOne = async () => {
      try {
        const r = await api.workflowRun(selectedId);
        if (alive) setSelected(r);
      } catch {
        /* 可选刷新失败忽略，列表轮询会兜底 */
      }
    };
    void fetchOne();
    const timer = window.setInterval(() => void fetchOne(), 1500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [open, selectedId, manualTick]);

  React.useEffect(() => {
    setComment("");
  }, [selectedId]);

  async function refreshNow() {
    if (!workflow) return;
    try {
      const [list, one] = await Promise.all([
        api.workflowRuns(workflow.id, 30),
        selectedId ? api.workflowRun(selectedId).catch(() => null) : Promise.resolve(null),
      ]);
      setRuns(list);
      if (one) setSelected(one);
      else if (!selectedId && list[0]) setSelectedId(list[0].id);
    } catch (e) {
      toast.error("刷新失败：" + workflowErrorMessage(e));
    }
  }

  async function decide(approved: boolean) {
    if (!selected || !workflow || deciding) return;
    if (!approved && !comment.trim()) {
      // 允许不填原因拒绝；空原因后端会用「人工审批拒绝」。
    }
    setDeciding(true);
    try {
      await api.decideWorkflowHitl(selected.id, approved, comment.trim());
      toast.success(approved ? "已批准，工作流继续执行" : "已拒绝，工作流终止");
      setComment("");
      const [one, list] = await Promise.all([
        api.workflowRun(selected.id).catch(() => null),
        api.workflowRuns(workflow.id, 30).catch(() => runs),
      ]);
      if (one) setSelected(one);
      setRuns(list);
    } catch (e) {
      toast.error("审批提交失败：" + workflowErrorMessage(e));
    } finally {
      setDeciding(false);
    }
  }

  async function cancelRun() {
    if (!selected || !workflow || cancelling) return;
    setCancelling(true);
    try {
      await api.cancelWorkflowRun(selected.id);
      toast.success("已提交取消请求");
      const [one, list] = await Promise.all([
        api.workflowRun(selected.id).catch(() => null),
        api.workflowRuns(workflow.id, 30).catch(() => runs),
      ]);
      if (one) setSelected(one);
      setRuns(list);
    } catch (e) {
      toast.error("取消失败：" + workflowErrorMessage(e));
    } finally {
      setCancelling(false);
    }
  }

  const messageOf = (run: WorkflowRun): string => {
    const m = run.inputs?.message;
    return typeof m === "string" ? m : "";
  };
  const outputs = selected ? Object.entries(selected.outputs ?? {}) : [];
  const hitl = selected?.status === "awaiting_hitl" ? selected.pending_hitl : null;
  const cancellable = selected && (selected.status === "running" || selected.status === "awaiting_hitl");

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>运行记录{workflow ? ` · ${workflow.name}` : ""}</DialogTitle>
          <DialogDescription>
            查看运行状态、节点结果与输出变量；运行到「人工审批（HITL）」节点会暂停，可在本窗口或全局审批中心批准或拒绝。运行中自动刷新。
          </DialogDescription>
        </DialogHeader>

        {error && (
          <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">{error}</div>
        )}

        <div className="max-h-[68vh] space-y-4 overflow-y-auto pr-1">
          {selected ? (
            <div className="space-y-3 rounded-lg border border-border/70 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <StatusChip status={selected.status} />
                <span className="font-mono text-[12px] text-muted-foreground">{selected.id}</span>
                <span className="text-[12px] text-muted-foreground">v{selected.workflow_version}</span>
                <span className="ml-auto text-[12px] text-muted-foreground">
                  开始 {fmtWorkflowTime(selected.started_at)}
                  {selected.finished_at ? ` · 结束 ${fmtWorkflowTime(selected.finished_at)}` : ""}
                </span>
              </div>
              {messageOf(selected) && (
                <div className="rounded bg-foreground/[0.03] px-2.5 py-1.5 text-[12.5px]">
                  <span className="text-muted-foreground">运行输入：</span>
                  <span className="whitespace-pre-wrap break-words">{messageOf(selected)}</span>
                </div>
              )}
              {selected.error && (
                <div className="whitespace-pre-wrap break-words rounded bg-[var(--signal-bad)]/10 px-2.5 py-1.5 text-[12.5px] text-[var(--signal-bad)]">
                  {selected.error}
                </div>
              )}
              {selected.metrics && (
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded bg-foreground/[0.03] px-2.5 py-1.5 text-[12px] text-muted-foreground">
                  <span>
                    耗时 <span className="font-medium text-foreground">{fmtWorkflowMs(selected.metrics.duration_ms)}</span>
                  </span>
                  <span>
                    节点 {selected.metrics.executed_nodes}/{selected.metrics.total_nodes}
                    {selected.metrics.skipped_nodes ? ` · 跳过 ${selected.metrics.skipped_nodes}` : ""}
                  </span>
                  <span>
                    工具 {selected.metrics.tool_calls} · Agent {selected.metrics.agent_calls} · LLM {selected.metrics.llm_calls}
                  </span>
                  <span>
                    tokens 输入 {fmtTokenCount(selected.metrics.input_tokens)} / 输出 {fmtTokenCount(selected.metrics.output_tokens)}
                    {selected.metrics.cache_read_tokens ? ` / 缓存读 ${fmtTokenCount(selected.metrics.cache_read_tokens)}` : ""}
                  </span>
                  <span>
                    费用{" "}
                    {selected.metrics.priced
                      ? fmtCost(selected.metrics.cost_usd, selected.metrics.currency)
                      : selected.metrics.total_tokens > 0
                        ? "未配置单价"
                        : fmtCost(0, selected.metrics.currency)}
                  </span>
                  {selected.metrics.unpriced_models?.length ? (
                    <span className="text-[var(--signal-warn)]">
                      缺单价模型：{selected.metrics.unpriced_models.join("、")}
                    </span>
                  ) : null}
                </div>
              )}

              {hitl && (
                <div
                  className="space-y-2 rounded-md border border-[var(--signal-warn)]/50 p-3"
                  style={{ background: "color-mix(in srgb, var(--signal-warn) 8%, transparent)" }}
                >
                  <div className="flex flex-wrap items-center gap-2 text-[13px] font-medium text-[var(--signal-warn)]">
                    <span>等待人工审批</span>
                    {hitl.pending_id ? (
                      <span className="font-mono text-[12px] font-normal text-muted-foreground">审批单 #{hitl.pending_id}</span>
                    ) : null}
                    <span className="text-[12px] font-normal text-muted-foreground">
                      节点：{hitl.label || hitl.node_id} · 审批人：{hitl.reviewer || "human"}
                    </span>
                  </div>
                  <div className="whitespace-pre-wrap break-words rounded bg-background/60 px-2.5 py-2 text-[12.5px]">{hitl.prompt}</div>
                  <p className="text-[11.5px] leading-relaxed text-muted-foreground">
                    该审批已同步到全局审批中心，在「系统 → 拦截审批」页面处理同样会唤醒本次运行。
                  </p>
                  <Textarea
                    rows={2}
                    placeholder="审批备注（可选；拒绝时会作为拒绝原因）"
                    value={comment}
                    onChange={(e) => setComment(e.target.value)}
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <Button size="sm" onClick={() => void decide(true)} disabled={deciding}>
                      <CheckIcon className="size-3.5" />
                      批准继续
                    </Button>
                    <Button size="sm" variant="destructive" onClick={() => void decide(false)} disabled={deciding}>
                      <XIcon className="size-3.5" />
                      拒绝并终止
                    </Button>
                  </div>
                </div>
              )}

              {selected.node_runs?.length > 0 ? (
                <div>
                  <div className="mb-1 text-[12px] tracking-[0.08em] text-muted-foreground uppercase">节点执行</div>
                  <div className="rounded border border-border/60 px-2.5">
                    {selected.node_runs.map((nr, idx) => (
                      <NodeRunRow key={`${nr.node_id}-${idx}`} run={nr} currency={selected.metrics?.currency} />
                    ))}
                  </div>
                </div>
              ) : (
                <p className="text-[12px] text-muted-foreground">（尚未产生节点执行记录）</p>
              )}

              <div>
                <div className="mb-1 text-[12px] tracking-[0.08em] text-muted-foreground uppercase">输出变量</div>
                {outputs.length === 0 ? (
                  <p className="text-[12px] text-muted-foreground">（暂无输出变量）</p>
                ) : (
                  <div className="space-y-1.5">
                    {outputs.map(([k, v]) => (
                      <div key={k} className="rounded border border-border/60 px-2.5 py-1.5">
                        <div className="font-mono text-[12px] text-muted-foreground">{k}</div>
                        <div className="max-h-40 overflow-y-auto whitespace-pre-wrap break-words text-[12.5px]">
                          {typeof v === "string" ? v : JSON.stringify(v, null, 2)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {cancellable && (
                <div className="flex justify-end">
                  <Button size="sm" variant="outline" onClick={() => void cancelRun()} disabled={cancelling}>
                    <XIcon className="size-3.5" />
                    取消运行
                  </Button>
                </div>
              )}
            </div>
          ) : (
            <p className="rounded border border-border/60 py-8 text-center text-[13px] text-muted-foreground">
              {loading ? "加载运行记录…" : "还没有运行记录。关闭后点击「运行」发起一次执行。"}
            </p>
          )}

          <div>
            <div className="mb-1 text-[12px] tracking-[0.08em] text-muted-foreground uppercase">
              最近运行（{runs.length}）
            </div>
            {runs.length === 0 ? (
              <p className="text-[12px] text-muted-foreground">（暂无运行记录）</p>
            ) : (
              <div className="border border-border/60">
                <div className="divide-y divide-border/50">
                  {runs.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      onClick={() => setSelectedId(r.id)}
                      className={`flex w-full flex-wrap items-center gap-2 px-3 py-1.5 text-left text-[12.5px] transition-colors hover:bg-foreground/[0.03] ${
                        selected?.id === r.id ? "bg-foreground/[0.05]" : ""
                      }`}
                    >
                      <StatusChip status={r.status} />
                      <span className="min-w-0 flex-1 truncate text-muted-foreground">
                        {messageOf(r) || "（无输入说明）"}
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground">{r.id.slice(0, 12)}</span>
                      <span className="text-[11px] text-muted-foreground">{fmtWorkflowTime(r.started_at)}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        <DialogFooter>
          <Button size="sm" variant="outline" onClick={() => void refreshNow()}>
            <RefreshCwIcon className="size-3.5" />
            刷新
          </Button>
          <Button size="sm" variant="secondary" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
