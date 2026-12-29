"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { CoinsIcon, HistoryIcon, PencilIcon, PlayIcon, PlusIcon, RefreshCwIcon, Trash2Icon, Workflow as WorkflowIcon } from "lucide-react";
import { toast } from "sonner";

import { Deck, PageHeader, Signal } from "@/components/instrument";
import { WorkflowRunDialog } from "@/components/workflow-run-dialog";
import {
  WORKFLOW_RUN_STATUS,
  blankWorkflowGraph,
  fmtWorkflowTime,
  workflowErrorMessage,
} from "@/components/workflow-ui";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { LLMPricingConfig, WorkflowSummary } from "@/lib/types";

const ROW_COLS = "grid grid-cols-[minmax(0,1.6fr)_56px_minmax(0,1fr)_84px_auto] items-center gap-3";

// 新建工作流：要么输入一句目标生成草稿（规则模板：起始 → [人工确认] → Agent → 输出），要么从空白模板创建。
function CreateWorkflowDialog({ onCreated }: { onCreated: (wf: WorkflowSummary) => void }) {
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [prompt, setPrompt] = React.useState("");
  const [busy, setBusy] = React.useState<"draft" | "blank" | null>(null);

  async function createFromDraft() {
    if (!prompt.trim() || busy) return;
    setBusy("draft");
    try {
      const draft = await api.draftWorkflow(prompt.trim());
      const wf = await api.createWorkflow({
        name: name.trim() || draft.name,
        description: prompt.trim(),
        graph: draft.graph,
      });
      toast.success(`已生成草稿工作流「${wf.name}」`);
      setOpen(false);
      setName("");
      setPrompt("");
      onCreated(wf);
    } catch (e) {
      toast.error("创建失败：" + workflowErrorMessage(e));
    } finally {
      setBusy(null);
    }
  }

  async function createBlank() {
    if (!name.trim() || busy) return;
    setBusy("blank");
    try {
      const wf = await api.createWorkflow({
        name: name.trim(),
        description: "",
        graph: blankWorkflowGraph(),
      });
      toast.success(`已创建空白工作流「${wf.name}」`);
      setOpen(false);
      setName("");
      setPrompt("");
      onCreated(wf);
    } catch (e) {
      toast.error("创建失败：" + workflowErrorMessage(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm">
          <PlusIcon className="size-3.5" />
          新建工作流
        </Button>
      </DialogTrigger>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>新建工作流</DialogTitle>
          <DialogDescription>
            固定剧本由节点图组成（开始 / Agent / 工具 / 条件 / 人工审批 / 输出）。
            可以填一句目标自动生成草稿，也可以从空白模板（开始 → Agent → 输出）开始，再在画布中调整。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-1">
          <div className="grid gap-1.5">
            <Label htmlFor="wf-new-name">名称（留空则用草稿默认名）</Label>
            <Input
              id="wf-new-name"
              placeholder="如：Redis 未授权探测剧本"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="wf-new-prompt">目标描述（自然语言草稿）</Label>
            <Textarea
              id="wf-new-prompt"
              rows={4}
              placeholder="例如：对目标执行端口探测并汇总服务指纹；若结果包含漏洞关键字则输出报告"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
            />
            <span className="text-[12px] text-muted-foreground">
              此处草稿按规则模板生成：命中「执行/写入/利用」等高风险词会插入人工确认节点，命中「如果/判断/是否」会插入条件分支。进入编辑器后还可用「自然语言草稿 → AI 智能生成」让模型生成。
            </span>
          </div>
        </div>
        <DialogFooter className="flex-wrap gap-2">
          <Button variant="outline" onClick={() => void createBlank()} disabled={!name.trim() || busy !== null}>
            {busy === "blank" ? "创建中…" : "空白创建"}
          </Button>
          <Button onClick={() => void createFromDraft()} disabled={!prompt.trim() || busy !== null}>
            {busy === "draft" ? "生成草稿中…" : "从自然语言生成草稿"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 运行输入弹窗：输入本轮 message（作为 {{inputs.message}} 提供给 start 节点及各节点模板）。
function StartRunDialog({
  workflow,
  open,
  onOpenChange,
  onStarted,
}: {
  workflow: WorkflowSummary | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onStarted: (wf: WorkflowSummary, runId: string) => void;
}) {
  const [message, setMessage] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (open) {
      setMessage("");
      setBusy(false);
    }
  }, [open, workflow?.id]);

  async function start() {
    if (!workflow || busy) return;
    setBusy(true);
    try {
      const r = await api.startWorkflowRun(workflow.id, { message: message.trim() });
      toast.success("已发起工作流运行");
      onStarted(workflow, r.run_id);
      onOpenChange(false);
    } catch (e) {
      toast.error("运行失败：" + workflowErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>运行工作流{workflow ? ` · ${workflow.name}` : ""}</DialogTitle>
          <DialogDescription>
            输入本轮运行目标，会作为 <code className="font-mono">{"{{inputs.message}}"}</code> 传给开始节点与各节点模板。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-1.5 py-1">
          <Label htmlFor="wf-run-message">运行输入</Label>
          <Textarea
            id="wf-run-message"
            rows={4}
            placeholder="例如：检查 192.168.80.128:6379 是否可连接并回传证据"
            value={message}
            onChange={(e) => setMessage(e.target.value)}
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={() => void start()} disabled={busy || !workflow}>
            <PlayIcon className="size-3.5" />
            {busy ? "提交中…" : "开始运行"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function WorkflowsPage() {
  const router = useRouter();
  const [workflows, setWorkflows] = React.useState<WorkflowSummary[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [togglingId, setTogglingId] = React.useState<number | null>(null);
  const [runTarget, setRunTarget] = React.useState<WorkflowSummary | null>(null);
  const [runDialog, setRunDialog] = React.useState<{ workflow: WorkflowSummary; initialRunId: string | null } | null>(null);
  const [pricingOpen, setPricingOpen] = React.useState(false);
  const [pricingText, setPricingText] = React.useState("");
  const [pricingBusy, setPricingBusy] = React.useState(false);

  async function openPricing() {
    setPricingOpen(true);
    setPricingBusy(true);
    try {
      const cfg = await api.llmPricing();
      setPricingText(JSON.stringify(cfg, null, 2));
    } catch (e) {
      toast.error("加载计费单价失败：" + workflowErrorMessage(e));
    } finally {
      setPricingBusy(false);
    }
  }

  async function savePricing() {
    let parsed: LLMPricingConfig;
    try {
      parsed = JSON.parse(pricingText) as LLMPricingConfig;
    } catch {
      toast.error("计费单价 JSON 格式错误");
      return;
    }
    if (!parsed || typeof parsed !== "object" || typeof parsed.models !== "object" || Array.isArray(parsed.models)) {
      toast.error("需要形如 {\"currency\":\"USD\",\"models\":{\"模型名\":{...}}} 的 JSON");
      return;
    }
    setPricingBusy(true);
    try {
      const saved = await api.saveLLMPricing(parsed);
      setPricingText(JSON.stringify(saved, null, 2));
      toast.success("计费单价已保存");
    } catch (e) {
      toast.error("保存失败：" + workflowErrorMessage(e));
    } finally {
      setPricingBusy(false);
    }
  }

  const load = React.useCallback(async (manual = false) => {
    if (manual) setLoading(true);
    try {
      const list = await api.workflows();
      setWorkflows(list);
      setError("");
    } catch (e) {
      setError("加载工作流失败：" + workflowErrorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load(true);
  }, [load]);

  async function toggle(wf: WorkflowSummary, enabled: boolean) {
    setTogglingId(wf.id);
    try {
      await api.toggleWorkflow(wf.id, enabled);
      setWorkflows((prev) => prev.map((w) => (w.id === wf.id ? { ...w, enabled } : w)));
      toast.success(enabled ? `已启用「${wf.name}」` : `已停用「${wf.name}」`);
    } catch (e) {
      toast.error("切换失败：" + workflowErrorMessage(e));
      void load();
    } finally {
      setTogglingId(null);
    }
  }

  async function remove(wf: WorkflowSummary) {
    try {
      await api.deleteWorkflow(wf.id);
      toast.success(`已删除工作流「${wf.name}」`);
      setWorkflows((prev) => prev.filter((w) => w.id !== wf.id));
    } catch (e) {
      toast.error("删除失败：" + workflowErrorMessage(e));
    }
  }

  const enabledCount = workflows.filter((w) => w.enabled).length;

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        title="流程编排"
        subtitle="可复用的「固定剧本」：用节点图编排 Agent、内置/自定义/MCP 工具、条件分支与人工审批（同步全局审批中心与通知），支持定时与事件触发器。"
        meta={
          <>
            <Signal tone={error ? "bad" : "ok"} label={error ? "加载失败" : "工作流引擎就绪"} pulse={false} />
            <span className="tech text-[12px] text-muted-foreground">
              {workflows.length} 个工作流 · {enabledCount} 个启用
            </span>
          </>
        }
        actions={
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => void openPricing()}>
              <CoinsIcon className="size-3.5" />
              计费单价
            </Button>
            <Button size="sm" variant="secondary" onClick={() => void load(true)} disabled={loading}>
              <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
              刷新
            </Button>
            <CreateWorkflowDialog onCreated={(wf) => router.push(`/function/workflows/editor?id=${wf.id}`)} />
          </div>
        }
      />

      {error && (
        <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">{error}</div>
      )}

      <Deck title="工作流列表" hint="编辑节点图、发起运行或查看运行记录与 HITL 审批">
        {workflows.length === 0 ? (
          <div className="flex flex-col items-center gap-3 rounded border border-border/65 py-12 text-center">
            <WorkflowIcon className="size-8 text-muted-foreground/60" />
            <p className="text-[13px] text-muted-foreground">
              还没有工作流。点击右上角「新建工作流」，输入一句目标即可生成草稿（起始 → Agent → 输出）。
            </p>
            <p className="text-[12px] text-muted-foreground/80">
              运行记录与人工审批（HITL）会按工作流留存；单兵作战与对话编排不受影响。
            </p>
          </div>
        ) : (
          <div className="border border-border/65">
            <div
              className={`${ROW_COLS} border-b border-border/60 bg-foreground/[0.02] px-3.5 py-1.5 text-[11px] tracking-[0.12em] text-muted-foreground uppercase`}
            >
              <span>工作流</span>
              <span className="text-right">版本</span>
              <span>最近运行</span>
              <span className="text-center">启用</span>
              <span className="text-right">操作</span>
            </div>
            <div className="divide-y divide-border/50">
              {workflows.map((wf) => {
                const lastMeta = wf.last_run_status ? WORKFLOW_RUN_STATUS[wf.last_run_status as keyof typeof WORKFLOW_RUN_STATUS] : null;
                const nodes = wf.graph?.nodes?.length ?? 0;
                const edges = wf.graph?.edges?.length ?? 0;
                return (
                  <div key={wf.id} className={`${ROW_COLS} px-3.5 py-2.5 text-[13px] transition-colors hover:bg-foreground/[0.02]`}>
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex min-w-0 flex-wrap items-center gap-2">
                        <WorkflowIcon className="size-3.5 shrink-0 text-muted-foreground" />
                        <Link
                          href={`/function/workflows/editor?id=${wf.id}`}
                          className="truncate font-medium hover:underline"
                        >
                          {wf.name}
                        </Link>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {nodes} 节点 · {edges} 连线
                        </span>
                        {!wf.enabled && (
                          <span className="rounded bg-[var(--signal-warn)]/12 px-1.5 py-0 text-[11px] text-[var(--signal-warn)]">
                            已停用
                          </span>
                        )}
                      </div>
                      <p className="truncate text-[12px] text-muted-foreground">{wf.description || "（无描述）"}</p>
                    </div>
                    <span className="text-right font-mono text-[12px] text-muted-foreground">v{wf.version}</span>
                    <div className="min-w-0 text-[12px]">
                      {lastMeta ? (
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span className="size-1.5 shrink-0 rounded-full" style={{ background: lastMeta.color }} />
                          <span style={{ color: lastMeta.color }}>{lastMeta.label}</span>
                          <span className="truncate text-muted-foreground">{fmtWorkflowTime(wf.last_run_started_at)}</span>
                        </div>
                      ) : (
                        <span className="text-muted-foreground">尚未运行</span>
                      )}
                    </div>
                    <div className="flex justify-center">
                      <Switch
                        aria-label={`启用或停用工作流 ${wf.name}`}
                        checked={wf.enabled}
                        disabled={togglingId === wf.id}
                        onCheckedChange={(v) => void toggle(wf, v)}
                      />
                    </div>
                    <div className="flex items-center justify-end gap-1">
                      <Button size="sm" variant="ghost" asChild>
                        <Link href={`/function/workflows/editor?id=${wf.id}`}>
                          <PencilIcon className="size-3.5" />
                          编辑
                        </Link>
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => setRunTarget(wf)}>
                        <PlayIcon className="size-3.5" />
                        运行
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setRunDialog({ workflow: wf, initialRunId: wf.last_run_id ?? null })}
                      >
                        <HistoryIcon className="size-3.5" />
                        记录
                      </Button>
                      <AlertDialog>
                        <AlertDialogTrigger asChild>
                          <Button size="sm" variant="ghost" className="text-muted-foreground hover:text-[var(--signal-bad)]">
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        </AlertDialogTrigger>
                        <AlertDialogContent>
                          <AlertDialogHeader>
                            <AlertDialogTitle>删除工作流「{wf.name}」？</AlertDialogTitle>
                            <AlertDialogDescription>
                              将一并删除它的所有运行记录（含人工审批历史）。此操作不可撤销。
                            </AlertDialogDescription>
                          </AlertDialogHeader>
                          <AlertDialogFooter>
                            <AlertDialogCancel>取消</AlertDialogCancel>
                            <AlertDialogAction onClick={() => void remove(wf)}>删除</AlertDialogAction>
                          </AlertDialogFooter>
                        </AlertDialogContent>
                      </AlertDialog>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </Deck>

      <StartRunDialog
        workflow={runTarget}
        open={runTarget !== null}
        onOpenChange={(o) => {
          if (!o) setRunTarget(null);
        }}
        onStarted={(wf, runId) => {
          setRunTarget(null);
          setRunDialog({ workflow: wf, initialRunId: runId });
          void load();
        }}
      />

      <WorkflowRunDialog
        workflow={runDialog?.workflow ?? null}
        open={runDialog !== null}
        initialRunId={runDialog?.initialRunId ?? null}
        onOpenChange={(o) => {
          if (!o) {
            setRunDialog(null);
            void load();
          }
        }}
      />

      <Dialog open={pricingOpen} onOpenChange={setPricingOpen}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <CoinsIcon className="size-4" />
              LLM 计费单价
            </DialogTitle>
            <DialogDescription>
              配置各模型每百万 token 的单价，用于计算工作流运行的估算费用（未配置的模型只统计 token，不计入费用）。
              模型名不区分大小写，可用 <code className="font-mono">"*"</code> 作为兜底单价。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Textarea
              rows={12}
              className="font-mono text-[12px]"
              value={pricingText}
              onChange={(e) => setPricingText(e.target.value)}
              placeholder={
                '{\n  "currency": "USD",\n  "models": {\n    "gpt-4o": {"input_per_million": 2.5, "output_per_million": 10, "cache_read_per_million": 1.25, "cache_write_per_million": 0}\n  }\n}'
              }
            />
            <p className="text-[11.5px] leading-relaxed text-muted-foreground">
              字段：currency（默认 USD）、models.&lt;模型名&gt;.input_per_million / output_per_million / cache_read_per_million / cache_write_per_million。
            </p>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setPricingOpen(false)} disabled={pricingBusy}>
              关闭
            </Button>
            <Button onClick={() => void savePricing()} disabled={pricingBusy || !pricingText.trim()}>
              {pricingBusy ? "保存中…" : "保存单价"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
