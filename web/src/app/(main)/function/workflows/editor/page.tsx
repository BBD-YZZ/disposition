"use client";

import * as React from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  ArrowLeftIcon,
  Bot,
  CheckCircle2Icon,
  Clock,
  FileText,
  Flag,
  GitBranch,
  PencilIcon,
  Play,
  PlusIcon,
  RefreshCwIcon,
  ShieldAlert,
  SparklesIcon,
  Trash2Icon,
  WandSparklesIcon,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader, Signal } from "@/components/instrument";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  Agent,
  WorkflowDraft,
  WorkflowDryRunResult,
  WorkflowEdge,
  WorkflowGraph,
  WorkflowNode,
  WorkflowNodeType,
  WorkflowSummary,
  WorkflowToolOption,
  WorkflowTrigger,
  WorkflowTriggerInput,
} from "@/lib/types";
import {
  WORKFLOW_NODE_META,
  WORKFLOW_NODE_TYPES,
  autoLayoutGraph,
  defaultNodeConfig,
  nextConditionBranch,
  fmtWorkflowTime,
  workflowErrorMessage,
  workflowNodeLabel,
} from "@/components/workflow-ui";

// 画布节点固定尺寸（连线端口坐标依赖它）。
const NODE_W = 212;
const NODE_H = 68;

const NODE_ICONS: Record<WorkflowNodeType, React.ElementType> = {
  start: Play,
  agent: Bot,
  tool: Wrench,
  condition: GitBranch,
  hitl: ShieldAlert,
  output: FileText,
  end: Flag,
};

const BUILTIN_TOOLS = ["Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "Sleep"];

function withEdgeIds(g: WorkflowGraph | null | undefined): WorkflowGraph {
  const nodes = (g?.nodes ?? []).map((n) => ({
    ...n,
    label: n.label ?? "",
    position: n.position ?? { x: 80, y: 160 },
    config: n.config ?? {},
  }));
  const edges = (g?.edges ?? []).map((e, i) => ({ ...e, id: e.id || `e${i + 1}`, label: e.label ?? "", config: e.config ?? {} }));
  return { nodes, edges, config: g?.config ?? {} };
}

function ConfigField({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1">
      <span className="text-[12px] font-medium">{label}</span>
      {children}
      {hint && <span className="text-[11.5px] leading-relaxed text-muted-foreground">{hint}</span>}
    </div>
  );
}

// 节点配置弹窗：按节点类型展示对应字段；保存时把数值字段归一化为数字并清理空值。
function NodeConfigDialog({
  node,
  agents,
  onClose,
  onSave,
  onDelete,
}: {
  node: WorkflowNode | null;
  agents: Agent[];
  onClose: () => void;
  onSave: (node: WorkflowNode) => void;
  onDelete: (id: string) => void;
}) {
  const [label, setLabel] = React.useState("");
  const [cfg, setCfg] = React.useState<Record<string, unknown>>({});
  const [toolOpts, setToolOpts] = React.useState<WorkflowToolOption[]>([]);
  const [toolOptsLoading, setToolOptsLoading] = React.useState(false);
  const [toolOptsError, setToolOptsError] = React.useState("");

  React.useEffect(() => {
    if (!node) return;
    setLabel(node.label ?? "");
    setCfg({ ...(node.config ?? {}) });
  }, [node]);

  const toolAgentKey = node?.type === "tool" ? String(cfg.agent_key ?? "").trim() || "auto" : "";

  // 工具节点的工具清单来自后端统一装配（内置 + 领域 + 自定义 + 可见 MCP），与运行时保持一致。
  React.useEffect(() => {
    if (!node || node.type !== "tool") return;
    let alive = true;
    setToolOptsLoading(true);
    setToolOptsError("");
    api
      .workflowToolOptions(toolAgentKey)
      .then((list) => {
        if (alive) setToolOpts(list);
      })
      .catch((e) => {
        if (!alive) return;
        setToolOpts([]);
        setToolOptsError(workflowErrorMessage(e));
      })
      .finally(() => {
        if (alive) setToolOptsLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [node, toolAgentKey]);

  if (!node) return null;
  const meta = WORKFLOW_NODE_META[node.type] ?? { label: node.type, color: "var(--muted-foreground)", hint: "" };
  const set = (k: string, v: unknown) => setCfg((prev) => ({ ...prev, [k]: v }));
  const sb = (cfg.source_binding ?? {}) as { from?: string; field?: string };
  const str = (v: unknown) => (v === undefined || v === null ? "" : String(v));

  const selectedTool = str(cfg.tool_name) || "Bash";
  const optionGroups: { source: string; items: WorkflowToolOption[] }[] =
    toolOpts.length > 0
      ? toolOpts.reduce<{ source: string; items: WorkflowToolOption[] }[]>((acc, opt) => {
          const g = acc.find((x) => x.source === opt.source);
          if (g) g.items.push(opt);
          else acc.push({ source: opt.source, items: [opt] });
          return acc;
        }, [])
      : [{ source: "内置", items: BUILTIN_TOOLS.map((name) => ({ name, description: "", source: "内置" })) }];
  if (selectedTool && !optionGroups.some((g) => g.items.some((o) => o.name === selectedTool))) {
    optionGroups.unshift({ source: "当前已选", items: [{ name: selectedTool, description: "", source: "" }] });
  }
  const selectedToolDesc = toolOpts.find((o) => o.name === selectedTool)?.description ?? "";

  function save() {
    const nextConfig: Record<string, unknown> = { ...cfg };
    const numericKeys =
      node!.type === "agent" ? ["max_turns", "timeout_seconds"] : node!.type === "tool" ? ["timeout_seconds"] : [];
    for (const key of numericKeys) {
      const s = str(nextConfig[key]).trim();
      if (s === "") {
        delete nextConfig[key];
        continue;
      }
      const n = Number(s);
      if (!Number.isFinite(n) || n <= 0) {
        toast.error(`${key} 必须是正整数`);
        return;
      }
      nextConfig[key] = n;
    }
    if (node!.type === "tool") {
      const raw = str(nextConfig.arguments).trim();
      if (raw) {
        try {
          JSON.parse(raw);
        } catch {
          toast.error("工具参数不是合法 JSON（模板请放在引号内，如 {\"command\":\"echo {{inputs.message}}\"}）");
          return;
        }
      }
    }
    if (node!.type === "output") {
      if (typeof nextConfig.static_value === "string" && !nextConfig.static_value.trim()) delete nextConfig.static_value;
      if (nextConfig.source_binding) {
        const from = str(sb.from).trim();
        const field = str(sb.field).trim();
        if (!from && !field) delete nextConfig.source_binding;
        else nextConfig.source_binding = { from, field };
      }
    }
    onSave({ ...node!, label: label.trim(), config: nextConfig });
  }

  return (
    <Dialog
      open
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
    >
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {meta.label} 节点 · {workflowNodeLabel(node)}
          </DialogTitle>
          <DialogDescription>
            {meta.hint} · 节点 ID <span className="font-mono">{node.id}</span>
          </DialogDescription>
        </DialogHeader>

        <div className="max-h-[60vh] space-y-3 overflow-y-auto pr-1 py-1">
          <ConfigField label="节点标签">
            <Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="展示在画布与运行记录中的名称" />
          </ConfigField>

          {node.type !== "start" && (
            <ConfigField
              label="多上游汇聚策略"
              hint="仅当该节点有多个上游同时激活时生效：all_merge 拼接各分支输出；last_by_canvas 取画布顺序最后一个；first_non_empty 取第一个非空输出。"
            >
              <select
                className="h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-[13px]"
                value={str(cfg.join_strategy) || "all_merge"}
                onChange={(e) => set("join_strategy", e.target.value)}
              >
                <option value="all_merge">all_merge（默认，拼接各分支输出）</option>
                <option value="last_by_canvas">last_by_canvas（取画布最后一个上游）</option>
                <option value="first_non_empty">first_non_empty（取第一个非空上游）</option>
              </select>
            </ConfigField>
          )}

          {node.type === "start" && (
            <p className="rounded bg-foreground/[0.03] px-2.5 py-2 text-[12.5px] text-muted-foreground">
              工作流入口：运行输入 message 会作为 <code className="font-mono">{"{{inputs.message}}"}</code> 提供给后续节点，
              起始节点的输出也等于该输入。
            </p>
          )}

          {node.type === "agent" && (
            <>
              <ConfigField label="智能体" hint="沿用该智能体的系统提示与工具装配；节点在独立会话目录中运行。">
                <select
                  className="h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-[13px]"
                  value={str(cfg.agent_key) || "auto"}
                  onChange={(e) => set("agent_key", e.target.value)}
                >
                  <option value="auto">auto（默认智能体）</option>
                  {agents
                    .filter((a) => a.key !== "auto")
                    .map((a) => (
                      <option key={a.key} value={a.key}>
                        {a.name}（{a.key}）
                      </option>
                    ))}
                </select>
              </ConfigField>
              <ConfigField
                label="节点指令"
                hint="支持模板变量：{{inputs.message}}、{{previous.output}}、{{outputs.变量名}}、{{节点ID.output}}。上游输出会自动附在指令前。"
              >
                <Textarea rows={4} value={str(cfg.instruction)} onChange={(e) => set("instruction", e.target.value)} />
              </ConfigField>
              <div className="grid grid-cols-2 gap-3">
                <ConfigField label="输出变量名" hint="结果写入 outputs.<名称>">
                  <Input value={str(cfg.output_key)} onChange={(e) => set("output_key", e.target.value)} placeholder="agent_result" />
                </ConfigField>
                <ConfigField label="最大轮次 / 超时（秒）">
                  <div className="grid grid-cols-2 gap-2">
                    <Input
                      type="number"
                      min={1}
                      value={str(cfg.max_turns)}
                      onChange={(e) => set("max_turns", e.target.value)}
                      placeholder="20"
                    />
                    <Input
                      type="number"
                      min={1}
                      value={str(cfg.timeout_seconds)}
                      onChange={(e) => set("timeout_seconds", e.target.value)}
                      placeholder="300"
                    />
                  </div>
                </ConfigField>
              </div>
            </>
          )}

          {node.type === "tool" && (
            <>
              <ConfigField
                label="选用智能体（决定可用工具范围）"
                hint="工具清单按该智能体的内置工具绑定、自定义工具与可见 MCP 服务器装配，与 Agent 运行时一致。"
              >
                <select
                  className="h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-[13px]"
                  value={toolAgentKey}
                  onChange={(e) => set("agent_key", e.target.value)}
                >
                  <option value="auto">auto（默认智能体）</option>
                  {agents
                    .filter((a) => a.key !== "auto")
                    .map((a) => (
                      <option key={a.key} value={a.key}>
                        {a.name}（{a.key}）
                      </option>
                    ))}
                </select>
              </ConfigField>
              <ConfigField
                label="工具"
                hint={
                  toolOptsError
                    ? `工具清单加载失败（${toolOptsError}），已回退内置工具列表。`
                    : toolOptsLoading
                      ? "正在加载该智能体可用工具…"
                      : "支持内置 / 自定义 / 领域 / MCP 工具；执行前会经过平台拦截规则（与 Agent 工具调用同一套规则）。"
                }
              >
                <select
                  className="h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-[13px]"
                  value={selectedTool}
                  onChange={(e) => set("tool_name", e.target.value)}
                >
                  {optionGroups.map((g) => (
                    <optgroup key={g.source} label={g.source}>
                      {g.items.map((t) => (
                        <option key={t.name} value={t.name} title={t.description}>
                          {t.name}
                        </option>
                      ))}
                    </optgroup>
                  ))}
                </select>
                {selectedToolDesc && (
                  <span className="text-[11.5px] leading-relaxed text-muted-foreground">{selectedToolDesc}</span>
                )}
              </ConfigField>
              <ConfigField
                label="工具参数（JSON）"
                hint={'模板必须放在 JSON 字符串引号内，例如 {"command":"echo {{inputs.message}}"}；运行时会自动替换模板。'}
              >
                <Textarea
                  rows={3}
                  className="font-mono text-[12.5px]"
                  value={str(cfg.arguments)}
                  onChange={(e) => set("arguments", e.target.value)}
                />
              </ConfigField>
              <div className="grid grid-cols-2 gap-3">
                <ConfigField label="输出变量名（可选）">
                  <Input value={str(cfg.output_key)} onChange={(e) => set("output_key", e.target.value)} placeholder="tool_result" />
                </ConfigField>
                <ConfigField label="超时（秒）">
                  <Input
                    type="number"
                    min={1}
                    value={str(cfg.timeout_seconds)}
                    onChange={(e) => set("timeout_seconds", e.target.value)}
                    placeholder="120"
                  />
                </ConfigField>
              </div>
            </>
          )}

          {node.type === "condition" && (
            <ConfigField
              label="条件表达式"
              hint="支持 == != > >= < <= contains matches 以及 && / ||；操作数可写 {{outputs.agent_result}} 或 {{inputs.message}}。出边在连线时自动标记 是/否。"
            >
              <Textarea
                rows={2}
                className="font-mono text-[12.5px]"
                value={str(cfg.expression)}
                onChange={(e) => set("expression", e.target.value)}
                placeholder={'{{outputs.agent_result}} != ""'}
              />
            </ConfigField>
          )}

          {node.type === "hitl" && (
            <>
              <ConfigField label="审批提示词" hint="运行到该节点会暂停并展示这段文字，等待人工批准或拒绝；支持模板变量。">
                <Textarea rows={3} value={str(cfg.prompt)} onChange={(e) => set("prompt", e.target.value)} />
              </ConfigField>
              <ConfigField label="审批人">
                <Input value={str(cfg.reviewer)} onChange={(e) => set("reviewer", e.target.value)} placeholder="human" />
              </ConfigField>
            </>
          )}

          {node.type === "output" && (
            <>
              <ConfigField label="输出变量名" hint="写入本次运行结果的 outputs.<名称>，在运行记录中展示。">
                <Input value={str(cfg.output_key)} onChange={(e) => set("output_key", e.target.value)} placeholder="result" />
              </ConfigField>
              <ConfigField label="静态值（可选）" hint="填写后优先使用该静态值（支持模板）；留空则走下方绑定或取上一步输出。">
                <Textarea rows={2} value={str(cfg.static_value)} onChange={(e) => set("static_value", e.target.value)} />
              </ConfigField>
              <ConfigField
                label="绑定来源 source_binding（可选）"
                hint="from 可填 previous / inputs / outputs / 节点 ID；field 填字段名（如 agent_result）。都留空时默认取 {{previous.output}}。"
              >
                <div className="grid grid-cols-2 gap-2">
                  <Input
                    placeholder="from：outputs"
                    value={str(sb.from)}
                    onChange={(e) => set("source_binding", { ...sb, from: e.target.value })}
                  />
                  <Input
                    placeholder="field：agent_result"
                    value={str(sb.field)}
                    onChange={(e) => set("source_binding", { ...sb, field: e.target.value })}
                  />
                </div>
              </ConfigField>
            </>
          )}

          {node.type === "end" && (
            <p className="rounded bg-foreground/[0.03] px-2.5 py-2 text-[12.5px] text-muted-foreground">
              结束节点是路径终点（不能有出边）；输出取上游节点的结果。
            </p>
          )}
        </div>

        <DialogFooter className="justify-between gap-2 sm:justify-between">
          <Button
            variant="ghost"
            className="text-[var(--signal-bad)] hover:text-[var(--signal-bad)]"
            onClick={() => onDelete(node.id)}
          >
            <Trash2Icon className="size-3.5" />
            删除节点
          </Button>
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={onClose}>
              取消
            </Button>
            <Button onClick={save}>
              <CheckCircle2Icon className="size-3.5" />
              保存节点
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function fmtTriggerInterval(sec: number): string {
  if (sec <= 0) return "";
  if (sec % 3600 === 0) return `每 ${sec / 3600} 小时`;
  if (sec % 60 === 0) return `每 ${sec / 60} 分钟`;
  return `每 ${sec} 秒`;
}

// 工作流触发器管理弹窗：定时 / 发现漏洞 / 新建任务绑定到当前工作流，由调度器自动发起运行。
function WorkflowTriggersDialog({
  wfId,
  open,
  onOpenChange,
}: {
  wfId: number;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const [list, setList] = React.useState<WorkflowTrigger[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [formOpen, setFormOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<WorkflowTrigger | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [form, setForm] = React.useState({
    enabled: true,
    intervalSec: "",
    intervalMessage: "",
    onFinding: false,
    findingMessage: "",
    onTaskCreate: false,
    taskCreateMessage: "",
  });

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const rows = await api.workflowTriggers(wfId);
      setList(rows);
      setError("");
    } catch (e) {
      setError("加载触发器失败：" + workflowErrorMessage(e));
    } finally {
      setLoading(false);
    }
  }, [wfId]);

  React.useEffect(() => {
    if (!open) return;
    setFormOpen(false);
    setEditing(null);
    void load();
  }, [open, load]);

  function setF(patch: Partial<typeof form>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function openAdd() {
    setEditing(null);
    setForm({ enabled: true, intervalSec: "", intervalMessage: "", onFinding: false, findingMessage: "", onTaskCreate: false, taskCreateMessage: "" });
    setFormOpen(true);
  }

  function openEdit(tr: WorkflowTrigger) {
    setEditing(tr);
    setForm({
      enabled: tr.enabled,
      intervalSec: tr.interval_sec > 0 ? String(tr.interval_sec) : "",
      intervalMessage: tr.interval_message || "",
      onFinding: tr.on_finding,
      findingMessage: tr.finding_message || "",
      onTaskCreate: tr.on_task_create,
      taskCreateMessage: tr.task_create_message || "",
    });
    setFormOpen(true);
  }

  async function save() {
    const raw = form.intervalSec.trim();
    const sec = raw ? Number(raw) : 0;
    if (!Number.isFinite(sec) || sec < 0 || !Number.isInteger(sec)) {
      toast.error("定时间隔必须是非负整数（秒）；填 0 表示关闭定时触发");
      return;
    }
    if (sec > 0 && sec < 5) {
      toast.error("定时间隔不能小于 5 秒");
      return;
    }
    if (sec === 0 && !form.onFinding && !form.onTaskCreate) {
      toast.error("至少选择一种触发条件（定时 / 发现漏洞 / 新建任务）");
      return;
    }
    const payload: WorkflowTriggerInput = {
      enabled: form.enabled,
      interval_sec: sec,
      interval_message: form.intervalMessage.trim(),
      on_finding: form.onFinding,
      finding_message: form.findingMessage.trim(),
      on_task_create: form.onTaskCreate,
      task_create_message: form.taskCreateMessage.trim(),
    };
    setSaving(true);
    try {
      if (editing) await api.updateWorkflowTrigger(wfId, editing.id, payload);
      else await api.createWorkflowTrigger(wfId, payload);
      toast.success(editing ? "触发器已更新" : "触发器已创建");
      setFormOpen(false);
      setEditing(null);
      await load();
    } catch (e) {
      toast.error("保存触发器失败：" + workflowErrorMessage(e));
    } finally {
      setSaving(false);
    }
  }

  async function remove(tr: WorkflowTrigger) {
    try {
      await api.deleteWorkflowTrigger(wfId, tr.id);
      toast.success("触发器已删除");
      await load();
    } catch (e) {
      toast.error("删除触发器失败：" + workflowErrorMessage(e));
    }
  }

  function summary(tr: WorkflowTrigger): string {
    const parts: string[] = [];
    if (tr.interval_sec > 0) parts.push(fmtTriggerInterval(tr.interval_sec));
    if (tr.on_finding) parts.push("发现漏洞");
    if (tr.on_task_create) parts.push("新建任务");
    return parts.join(" · ");
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>工作流触发器</DialogTitle>
          <DialogDescription>
            把定时、发现漏洞或新建任务绑定到当前工作流，由调度器自动发起运行；已有运行中或待审批的运行时自动跳过本次触发，避免堆积。
          </DialogDescription>
        </DialogHeader>

        {error && (
          <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">{error}</div>
        )}

        <div className="max-h-[62vh] space-y-3 overflow-y-auto pr-1">
          {formOpen ? (
            <div className="space-y-3 rounded-md border border-border/70 p-3">
              <div className="flex items-center justify-between">
                <span className="text-[13px] font-medium">{editing ? `编辑触发器 #${editing.id}` : "新建触发器"}</span>
                <div className="flex items-center gap-1.5">
                  <Switch aria-label="启用触发器" checked={form.enabled} onCheckedChange={(v) => setF({ enabled: v })} />
                  <span className="text-[12px] text-muted-foreground">{form.enabled ? "已启用" : "已停用"}</span>
                </div>
              </div>

              <div className="grid gap-2 rounded border border-border/60 p-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <Clock className="size-3.5 text-[var(--signal-trace)]" />
                  <span className="text-[12.5px] font-medium">定时触发</span>
                  <span className="text-[11.5px] text-muted-foreground">定时间隔（秒），会按该间隔仅在没有进行中运行时触发；填 0 或留空表示关闭</span>
                </div>
                <div className="grid grid-cols-[160px_minmax(0,1fr)] gap-2">
                  <Input
                    type="number"
                    min={0}
                    placeholder="如 300"
                    value={form.intervalSec}
                    onChange={(e) => setF({ intervalSec: e.target.value })}
                  />
                  <Input
                    placeholder="定时触发时的任务说明（留空使用默认文案）"
                    value={form.intervalMessage}
                    onChange={(e) => setF({ intervalMessage: e.target.value })}
                  />
                </div>
              </div>

              <div className="grid gap-2 rounded border border-border/60 p-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="checkbox"
                    className="size-3.5 accent-[var(--primary)]"
                    checked={form.onFinding}
                    onChange={(e) => setF({ onFinding: e.target.checked })}
                    aria-label="发现漏洞时触发"
                  />
                  <span className="text-[12.5px] font-medium">发现新漏洞时触发</span>
                  <span className="text-[11.5px] text-muted-foreground">按漏洞编号水位增量触发，不会重复触发历史漏洞</span>
                </div>
                <Input
                  placeholder="漏洞触发时的任务说明（留空自动附带漏洞信息）"
                  value={form.findingMessage}
                  onChange={(e) => setF({ findingMessage: e.target.value })}
                />
              </div>

              <div className="grid gap-2 rounded border border-border/60 p-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="checkbox"
                    className="size-3.5 accent-[var(--primary)]"
                    checked={form.onTaskCreate}
                    onChange={(e) => setF({ onTaskCreate: e.target.checked })}
                    aria-label="新建任务时触发"
                  />
                  <span className="text-[12.5px] font-medium">新建任务时触发</span>
                  <span className="text-[11.5px] text-muted-foreground">任意新任务创建后按任务号水位增量触发</span>
                </div>
                <Input
                  placeholder="任务创建触发时的任务说明（留空自动附带任务信息）"
                  value={form.taskCreateMessage}
                  onChange={(e) => setF({ taskCreateMessage: e.target.value })}
                />
              </div>

              <div className="flex justify-end gap-2">
                <Button
                  variant="outline"
                  onClick={() => {
                    setFormOpen(false);
                    setEditing(null);
                  }}
                >
                  取消
                </Button>
                <Button onClick={() => void save()} disabled={saving}>
                  <CheckCircle2Icon className="size-3.5" />
                  {saving ? "保存中…" : "保存触发器"}
                </Button>
              </div>
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between">
                <span className="text-[12px] text-muted-foreground">
                  {loading ? "加载中…" : `共 ${list.length} 个触发器`}
                </span>
                <Button size="sm" variant="outline" onClick={openAdd}>
                  <PlusIcon className="size-3.5" />
                  新建触发器
                </Button>
              </div>
              {list.length === 0 ? (
                <p className="rounded border border-border/60 py-8 text-center text-[13px] text-muted-foreground">
                  {loading ? "正在加载触发器…" : "还没有触发器。点击「新建触发器」把定时或事件绑定到该工作流。"}
                </p>
              ) : (
                <div className="divide-y divide-border/50 border border-border/60">
                  {list.map((tr) => (
                    <div key={tr.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-[12.5px]">
                      <Signal tone={tr.enabled ? "ok" : "trace"} label={tr.enabled ? "启用" : "停用"} pulse={false} />
                      <span className="font-mono text-[11.5px] text-muted-foreground">#{tr.id}</span>
                      <span className="min-w-0 flex-1">{summary(tr)}</span>
                      <span className="text-[11px] text-muted-foreground">
                        {tr.last_fire ? `上次触发 ${fmtWorkflowTime(tr.last_fire)}` : "尚未触发"}
                      </span>
                      <Button size="sm" variant="ghost" className="h-6 px-2 text-[12px]" onClick={() => openEdit(tr)}>
                        <PencilIcon className="size-3" />
                        编辑
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 px-2 text-[12px] text-[var(--signal-bad)] hover:text-[var(--signal-bad)]"
                        onClick={() => void remove(tr)}
                      >
                        <Trash2Icon className="size-3" />
                        删除
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>

        <DialogFooter>
          <Button size="sm" variant="secondary" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function WorkflowEditorInner() {
  const sp = useSearchParams();
  const id = Number(sp.get("id") || 0);

  const [wf, setWf] = React.useState<WorkflowSummary | null>(null);
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [enabled, setEnabled] = React.useState(true);
  const [graph, setGraph] = React.useState<WorkflowGraph>({ nodes: [], edges: [], config: {} });
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [dirty, setDirty] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [validating, setValidating] = React.useState(false);
  const [validationError, setValidationError] = React.useState("");
  const [validatedOk, setValidatedOk] = React.useState(false);

  const [selectedNodeId, setSelectedNodeId] = React.useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = React.useState<string | null>(null);
  const [editingNode, setEditingNode] = React.useState<WorkflowNode | null>(null);
  const [linkingFrom, setLinkingFrom] = React.useState<string | null>(null);
  const [drag, setDrag] = React.useState<{ id: string; startX: number; startY: number; origX: number; origY: number } | null>(null);

  const [draftOpen, setDraftOpen] = React.useState(false);
  const [draftPrompt, setDraftPrompt] = React.useState("");
  const [draftBusy, setDraftBusy] = React.useState(false);
  const [draftResult, setDraftResult] = React.useState<WorkflowDraft | null>(null);
  const [dryRunOpen, setDryRunOpen] = React.useState(false);
  const [dryRunMessage, setDryRunMessage] = React.useState("试运行输入");
  const [dryRunBusy, setDryRunBusy] = React.useState(false);
  const [dryRunResult, setDryRunResult] = React.useState<WorkflowDryRunResult | null>(null);
  const [triggersOpen, setTriggersOpen] = React.useState(false);

  // 加载工作流
  React.useEffect(() => {
    if (!id || id <= 0) {
      setLoading(false);
      setLoadError("缺少有效的工作流 id，请从流程编排列表进入。");
      return;
    }
    let alive = true;
    setLoading(true);
    api
      .workflow(id)
      .then((w) => {
        if (!alive) return;
        setWf(w);
        setName(w.name);
        setDescription(w.description || "");
        setEnabled(w.enabled);
        setGraph(withEdgeIds(w.graph));
        setDirty(false);
        setLoadError("");
        setValidationError("");
        setValidatedOk(false);
      })
      .catch((e) => {
        if (alive) setLoadError("加载工作流失败：" + workflowErrorMessage(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [id]);

  React.useEffect(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => setAgents([]));
  }, []);

  // 拖动节点
  React.useEffect(() => {
    if (!drag) return;
    const onMove = (ev: MouseEvent) => {
      const dx = ev.clientX - drag.startX;
      const dy = ev.clientY - drag.startY;
      setGraph((prev) => ({
        ...prev,
        nodes: prev.nodes.map((n) =>
          n.id === drag.id
            ? { ...n, position: { x: Math.max(0, Math.round(drag.origX + dx)), y: Math.max(0, Math.round(drag.origY + dy)) } }
            : n,
        ),
      }));
      setDirty(true);
    };
    const onUp = () => setDrag(null);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [drag]);

  // Esc 取消连线
  React.useEffect(() => {
    if (!linkingFrom) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setLinkingFrom(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [linkingFrom]);

  function markDirty(next: WorkflowGraph) {
    setGraph(next);
    setDirty(true);
    setValidatedOk(false);
  }

  function addNode(type: WorkflowNodeType) {
    let idx = graph.nodes.length + 1;
    while (graph.nodes.some((n) => n.id === `${type}_${idx}`)) idx++;
    const nodeId = `${type}_${idx}`;
    const col = graph.nodes.length % 4;
    const row = Math.floor(graph.nodes.length / 4);
    const node: WorkflowNode = {
      id: nodeId,
      type,
      label: WORKFLOW_NODE_META[type].label,
      position: { x: 120 + col * 250, y: 110 + row * 150 },
      config: defaultNodeConfig(type),
    };
    markDirty({ ...graph, nodes: [...graph.nodes, node] });
    setSelectedNodeId(nodeId);
    setSelectedEdgeId(null);
    setEditingNode(node);
  }

  function deleteNode(nodeId: string) {
    markDirty({
      ...graph,
      nodes: graph.nodes.filter((n) => n.id !== nodeId),
      edges: graph.edges.filter((e) => e.source !== nodeId && e.target !== nodeId),
    });
    if (selectedNodeId === nodeId) setSelectedNodeId(null);
    if (linkingFrom === nodeId) setLinkingFrom(null);
    setEditingNode(null);
    setSelectedEdgeId((cur) => {
      const edge = graph.edges.find((e) => e.id === cur);
      return edge && (edge.source === nodeId || edge.target === nodeId) ? null : cur;
    });
  }

  function deleteEdge(edgeId: string) {
    markDirty({ ...graph, edges: graph.edges.filter((e) => e.id !== edgeId) });
    setSelectedEdgeId(null);
  }

  function saveNode(next: WorkflowNode) {
    markDirty({ ...graph, nodes: graph.nodes.map((n) => (n.id === next.id ? next : n)) });
    setEditingNode(null);
  }

  function completeLink(targetId: string) {
    if (!linkingFrom || !targetId) return;
    if (linkingFrom === targetId) {
      toast.error("不能连接到自身");
      setLinkingFrom(null);
      return;
    }
    if (graph.edges.some((e) => e.source === linkingFrom && e.target === targetId)) {
      toast.error("这两个节点之间已有连线");
      setLinkingFrom(null);
      return;
    }
    const sourceNode = graph.nodes.find((n) => n.id === linkingFrom);
    if (!sourceNode) {
      setLinkingFrom(null);
      return;
    }
    let label = "";
    let config: Record<string, unknown> = {};
    if (sourceNode.type === "condition") {
      const branch = nextConditionBranch(graph.edges, linkingFrom);
      if (!branch) {
        toast.error("条件节点最多两条出边（是 / 否）");
        setLinkingFrom(null);
        return;
      }
      label = branch.label;
      config = { branch: branch.branch };
    }
    const edge: WorkflowEdge = {
      id: `e_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
      source: linkingFrom,
      target: targetId,
      label,
      config,
    };
    markDirty({ ...graph, edges: [...graph.edges, edge] });
    setLinkingFrom(null);
  }

  async function validateGraph(showToast = true): Promise<boolean> {
    setValidating(true);
    try {
      const r = await api.validateWorkflow(graph);
      if (r.valid) {
        setValidationError("");
        setValidatedOk(true);
        if (showToast) toast.success("工作流图校验通过");
        return true;
      }
      const msg = r.error || "工作流图校验失败";
      setValidationError(msg);
      setValidatedOk(false);
      if (showToast) toast.error(msg);
      return false;
    } catch (e) {
      const msg = "校验请求失败：" + workflowErrorMessage(e);
      setValidationError(msg);
      if (showToast) toast.error(msg);
      return false;
    } finally {
      setValidating(false);
    }
  }

  async function save() {
    if (!wf || saving) return;
    if (!name.trim()) {
      toast.error("工作流名称不能为空");
      return;
    }
    setSaving(true);
    try {
      const updated = await api.updateWorkflow(wf.id, {
        name: name.trim(),
        description: description.trim(),
        enabled,
        graph,
      });
      setWf(updated);
      setEnabled(updated.enabled);
      setDirty(false);
      setValidationError("");
      setValidatedOk(true);
      toast.success(`已保存，版本 v${updated.version}`);
    } catch (e) {
      const msg = workflowErrorMessage(e);
      setValidationError(msg);
      toast.error("保存失败：" + msg);
    } finally {
      setSaving(false);
    }
  }

  async function generateDraft(useLLM: boolean) {
    if (!draftPrompt.trim() || draftBusy) return;
    setDraftBusy(true);
    try {
      const d = await api.draftWorkflow(draftPrompt.trim(), useLLM);
      setDraftResult(d);
      if (d.generator === "llm") toast.success("AI 已生成工作流草稿");
      else if (d.generator === "rule_fallback") toast.warning("AI 生成失败，已回退规则草稿");
    } catch (e) {
      toast.error("生成草稿失败：" + workflowErrorMessage(e));
    } finally {
      setDraftBusy(false);
    }
  }

  async function runDryRun() {
    if (dryRunBusy) return;
    setDryRunBusy(true);
    setDryRunResult(null);
    try {
      const r = await api.dryRunWorkflow(graph, { message: dryRunMessage });
      setDryRunResult(r);
      if (r.status === "completed") toast.success("试运行通过");
      else toast.warning("试运行未通过：" + (r.error || r.status));
    } catch (e) {
      toast.error("试运行失败：" + workflowErrorMessage(e));
    } finally {
      setDryRunBusy(false);
    }
  }

  function applyDraft() {
    if (!draftResult) return;
    markDirty(withEdgeIds(draftResult.graph));
    if (!name.trim()) setName(draftResult.name);
    setDraftOpen(false);
    setDraftResult(null);
    setDraftPrompt("");
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setLinkingFrom(null);
    setEditingNode(null);
    toast.success("已应用草稿到画布，请检查后保存");
  }

  const canvasW = Math.max(1120, ...graph.nodes.map((n) => n.position.x + NODE_W + 260));
  const canvasH = Math.max(560, ...graph.nodes.map((n) => n.position.y + NODE_H + 180));
  const linkingNode = linkingFrom ? graph.nodes.find((n) => n.id === linkingFrom) : null;

  if (loading) {
    return (
      <div className="flex flex-1 flex-col gap-4">
        <PageHeader title="编辑工作流" subtitle="加载中…" />
        <p className="py-12 text-center text-[13px] text-muted-foreground">正在加载工作流定义…</p>
      </div>
    );
  }

  if (loadError || !wf) {
    return (
      <div className="flex flex-1 flex-col gap-4">
        <PageHeader title="编辑工作流" subtitle="无法打开该工作流" />
        <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[13px] text-[var(--signal-bad)]">
          {loadError || "工作流不存在"}
        </div>
        <div>
          <Button variant="outline" asChild>
            <Link href="/function/workflows">
              <ArrowLeftIcon className="size-3.5" />
              返回流程编排
            </Link>
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4">
      <PageHeader
        title={name || "编辑工作流"}
        subtitle={description || "固定剧本画布：添加节点、连线、配置变量与人工审批，校验后保存并运行。"}
        meta={
          <>
            <Signal tone={validationError ? "bad" : validatedOk ? "ok" : dirty ? "warn" : "ok"} label={
              validationError ? "校验未通过" : validatedOk ? "校验通过" : dirty ? "有未保存修改" : "已同步"
            } pulse={false} />
            <span className="tech text-[12px] text-muted-foreground">
              v{wf.version} · {graph.nodes.length} 节点 · {graph.edges.length} 连线
            </span>
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="ghost" asChild>
              <Link href="/function/workflows">
                <ArrowLeftIcon className="size-3.5" />
                返回列表
              </Link>
            </Button>
            <Button size="sm" variant="outline" onClick={() => markDirty(autoLayoutGraph(graph))}>
              <RefreshCwIcon className="size-3.5" />
              自动排布
            </Button>
            <Button size="sm" variant="outline" onClick={() => void validateGraph(true)} disabled={validating}>
              <ShieldAlert className="size-3.5" />
              {validating ? "校验中…" : "校验"}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setDryRunResult(null);
                setDryRunOpen(true);
              }}
            >
              <Play className="size-3.5" />
              试运行
            </Button>
            <Button size="sm" variant="outline" onClick={() => setTriggersOpen(true)}>
              <Clock className="size-3.5" />
              触发器
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setDraftResult(null);
                setDraftOpen(true);
              }}
            >
              <WandSparklesIcon className="size-3.5" />
              自然语言草稿
            </Button>
            <Button size="sm" onClick={() => void save()} disabled={saving}>
              <SparklesIcon className="size-3.5" />
              {saving ? "保存中…" : "保存"}
            </Button>
          </div>
        }
      />

      {validationError && (
        <div className="whitespace-pre-wrap rounded-md border border-[var(--signal-bad)]/40 bg-[var(--signal-bad)]/5 px-3 py-2 text-[12.5px] text-[var(--signal-bad)]">
          {validationError}
        </div>
      )}

      {/* 基本信息 */}
      <div className="flex flex-wrap items-center gap-2 rounded-md border border-border/65 p-2.5">
        <Input
          aria-label="工作流名称"
          className="h-8 w-60 text-[13px]"
          value={name}
          placeholder="工作流名称"
          onChange={(e) => {
            setName(e.target.value);
            setDirty(true);
          }}
        />
        <Input
          aria-label="工作流描述"
          className="h-8 min-w-[240px] flex-1 text-[13px]"
          value={description}
          placeholder="一句话描述这个工作流的用途"
          onChange={(e) => {
            setDescription(e.target.value);
            setDirty(true);
          }}
        />
        <div className="flex items-center gap-1.5 pl-1">
          <Switch
            aria-label="启用工作流"
            checked={enabled}
            onCheckedChange={(v) => {
              setEnabled(v);
              setDirty(true);
            }}
          />
          <span className="text-[12px] text-muted-foreground">{enabled ? "已启用" : "已停用"}</span>
        </div>
      </div>

      <div className="flex min-h-0 flex-1 gap-3">
        {/* 节点调色板 */}
        <div className="w-[164px] shrink-0 space-y-1.5 self-start rounded-lg border border-border/65 p-2">
          <div className="px-1 text-[11px] tracking-[0.1em] text-muted-foreground uppercase">节点类型</div>
          {WORKFLOW_NODE_TYPES.map((meta) => {
            const Icon = NODE_ICONS[meta.type];
            return (
              <button
                key={meta.type}
                type="button"
                title={meta.hint}
                onClick={() => addNode(meta.type)}
                className="flex w-full items-center gap-2 rounded-md border border-border/60 px-2 py-1.5 text-left text-[12.5px] transition-colors hover:bg-foreground/[0.04]"
              >
                <Icon className="size-3.5 shrink-0" style={{ color: meta.color }} />
                <span className="flex-1 truncate">{meta.label}</span>
                <PlusIcon className="size-3 shrink-0 text-muted-foreground" />
              </button>
            );
          })}
          <p className="px-1 pt-1 text-[11px] leading-relaxed text-muted-foreground">
            点击类型添加节点到画布，再拖动调整位置。
          </p>
        </div>

        {/* 画布 */}
        <div className="min-w-0 flex-1 space-y-2">
          {(linkingNode || selectedEdgeId) && (
            <div
              className="flex flex-wrap items-center gap-2 rounded-md border border-[var(--signal-warn)]/40 px-3 py-1.5 text-[12.5px]"
              style={{ background: "color-mix(in srgb, var(--signal-warn) 8%, transparent)" }}
            >
              {linkingNode ? (
                <>
                  <span className="text-[var(--signal-warn)]">
                    正在从「{workflowNodeLabel(linkingNode)}」连线：点击目标节点的输入端口或节点卡片完成，按 Esc 取消。
                  </span>
                  <Button size="sm" variant="ghost" className="h-6 px-2 text-[12px]" onClick={() => setLinkingFrom(null)}>
                    取消连线
                  </Button>
                </>
              ) : (
                <>
                  <span className="text-[var(--signal-warn)]">已选中连线，可删除后重新连接。</span>
                  <Button
                    size="sm"
                    variant="destructive"
                    className="h-6 px-2 text-[12px]"
                    onClick={() => selectedEdgeId && deleteEdge(selectedEdgeId)}
                  >
                    删除连线
                  </Button>
                  <Button size="sm" variant="ghost" className="h-6 px-2 text-[12px]" onClick={() => setSelectedEdgeId(null)}>
                    取消选择
                  </Button>
                </>
              )}
            </div>
          )}

          <div
            className="relative h-[calc(100vh-370px)] min-h-[480px] overflow-auto rounded-lg border border-border/65 bg-background"
            style={{
              backgroundImage:
                "linear-gradient(to right, color-mix(in srgb, var(--foreground) 7%, transparent) 1px, transparent 1px), linear-gradient(to bottom, color-mix(in srgb, var(--foreground) 7%, transparent) 1px, transparent 1px)",
              backgroundSize: "24px 24px",
            }}
            onMouseDown={(e) => {
              if (e.target === e.currentTarget) {
                setSelectedNodeId(null);
                setSelectedEdgeId(null);
                setLinkingFrom(null);
              }
            }}
          >
            <div className="relative" style={{ width: canvasW, height: canvasH }}>
              {/* 连线层 */}
              <svg className="pointer-events-none absolute inset-0" width={canvasW} height={canvasH} aria-hidden>
                {graph.edges.map((e) => {
                  const s = graph.nodes.find((n) => n.id === e.source);
                  const t = graph.nodes.find((n) => n.id === e.target);
                  if (!s || !t) return null;
                  const x1 = s.position.x + NODE_W;
                  const y1 = s.position.y + NODE_H / 2;
                  const x2 = t.position.x;
                  const y2 = t.position.y + NODE_H / 2;
                  const dx = Math.max(44, Math.abs(x2 - x1) / 2);
                  const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
                  const branch = String(e.config?.branch ?? "");
                  const selected = selectedEdgeId === e.id;
                  const color =
                    s.type === "condition"
                      ? branch === "false" || e.label === "否"
                        ? "var(--signal-bad)"
                        : "var(--signal-ok)"
                      : "var(--muted-foreground)";
                  return (
                    <g key={e.id}>
                      <path
                        d={d}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={16}
                        style={{ pointerEvents: "stroke", cursor: "pointer" }}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          setSelectedEdgeId(e.id ?? null);
                          setSelectedNodeId(null);
                        }}
                      />
                      <path
                        d={d}
                        fill="none"
                        stroke={selected ? "var(--primary)" : color}
                        strokeOpacity={selected ? 1 : 0.72}
                        strokeWidth={selected ? 2.4 : 1.7}
                        strokeDasharray={s.type === "condition" && e.label === "否" ? "6 4" : undefined}
                      />
                      {/* 箭头 */}
                      <polygon
                        points={`${x2 - 7},${y2 - 4} ${x2},${y2} ${x2 - 7},${y2 + 4}`}
                        fill={selected ? "var(--primary)" : color}
                        opacity={selected ? 1 : 0.8}
                      />
                    </g>
                  );
                })}
              </svg>

              {/* 连线标签与选中删除 */}
              {graph.edges.map((e) => {
                const s = graph.nodes.find((n) => n.id === e.source);
                const t = graph.nodes.find((n) => n.id === e.target);
                if (!s || !t) return null;
                const mx = (s.position.x + NODE_W + t.position.x) / 2;
                const my = (s.position.y + t.position.y) / 2 + NODE_H / 2;
                if (!e.label) return null;
                const color =
                  s.type === "condition" && (e.label === "否" || String(e.config?.branch ?? "") === "false")
                    ? "var(--signal-bad)"
                    : "var(--signal-ok)";
                return (
                  <span
                    key={`lbl-${e.id}`}
                    className="absolute z-20 -translate-x-1/2 -translate-y-1/2 rounded border bg-background px-1.5 text-[11px]"
                    style={{ left: mx, top: my, color, borderColor: color }}
                  >
                    {e.label}
                  </span>
                );
              })}

              {/* 节点 */}
              {graph.nodes.map((node) => {
                const meta = WORKFLOW_NODE_META[node.type] ?? { label: node.type, color: "var(--muted-foreground)", hint: "" };
                const Icon = NODE_ICONS[node.type] ?? Bot;
                const selected = selectedNodeId === node.id;
                const isTarget = Boolean(linkingFrom) && linkingFrom !== node.id;
                return (
                  <div
                    key={node.id}
                    data-node-id={node.id}
                    onMouseDown={(e) => {
                      if ((e.target as HTMLElement).closest("[data-port],button")) return;
                      e.preventDefault();
                      setSelectedNodeId(node.id);
                      setSelectedEdgeId(null);
                      setDrag({ id: node.id, startX: e.clientX, startY: e.clientY, origX: node.position.x, origY: node.position.y });
                    }}
                    onClick={(e) => {
                      e.stopPropagation();
                      if (linkingFrom) completeLink(node.id);
                      else {
                        setSelectedNodeId(node.id);
                        setSelectedEdgeId(null);
                      }
                    }}
                    onDoubleClick={(e) => {
                      e.stopPropagation();
                      setEditingNode(node);
                    }}
                    className={`group absolute z-10 flex cursor-grab flex-col justify-center rounded-md border bg-card px-3 shadow-sm transition-shadow select-none ${
                      selected ? "ring-2 ring-primary/60" : ""
                    } ${isTarget ? "hover:ring-2 hover:ring-[var(--signal-warn)]/70" : ""}`}
                    style={{ left: node.position.x, top: node.position.y, width: NODE_W, height: NODE_H, borderLeft: `3px solid ${meta.color}` }}
                  >
                    <div className="flex min-w-0 items-center gap-1.5">
                      <Icon className="size-3.5 shrink-0" style={{ color: meta.color }} />
                      <span className="truncate text-[12.5px] font-medium">{workflowNodeLabel(node)}</span>
                    </div>
                    <div className="mt-0.5 flex min-w-0 items-center gap-1.5 text-[11px] text-muted-foreground">
                      <span className="shrink-0" style={{ color: meta.color }}>
                        {meta.label}
                      </span>
                      <span className="truncate font-mono">{node.id}</span>
                    </div>
                    <div className="absolute top-1 right-1 flex items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100">
                      <button
                        type="button"
                        title="编辑节点配置"
                        className="rounded p-0.5 text-muted-foreground hover:bg-foreground/[0.06] hover:text-foreground"
                        onClick={(e) => {
                          e.stopPropagation();
                          setEditingNode(node);
                        }}
                      >
                        <PencilIcon className="size-3" />
                      </button>
                      <button
                        type="button"
                        title="删除节点"
                        className="rounded p-0.5 text-muted-foreground hover:bg-foreground/[0.06] hover:text-[var(--signal-bad)]"
                        onClick={(e) => {
                          e.stopPropagation();
                          deleteNode(node.id);
                        }}
                      >
                        <Trash2Icon className="size-3" />
                      </button>
                    </div>
                    {node.type !== "start" && (
                      <button
                        type="button"
                        data-port="in"
                        title={linkingFrom ? "点击完成连线" : "输入端口"}
                        onClick={(e) => {
                          e.stopPropagation();
                          if (linkingFrom) completeLink(node.id);
                        }}
                        className="absolute top-1/2 -left-[7px] z-20 size-3.5 -translate-y-1/2 rounded-full border-2 bg-background"
                        style={{ borderColor: linkingFrom ? meta.color : "var(--border)" }}
                      />
                    )}
                    {node.type !== "output" && node.type !== "end" && (
                      <button
                        type="button"
                        data-port="out"
                        title="点击后选择目标节点完成连线"
                        onClick={(e) => {
                          e.stopPropagation();
                          setLinkingFrom(linkingFrom === node.id ? null : node.id);
                          setSelectedNodeId(node.id);
                          setSelectedEdgeId(null);
                        }}
                        className="absolute top-1/2 -right-[7px] z-20 size-3.5 -translate-y-1/2 rounded-full border-2 border-background"
                        style={{ background: linkingFrom === node.id ? "var(--signal-warn)" : meta.color }}
                      />
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          <p className="text-[12px] leading-relaxed text-muted-foreground">
            操作：点击左侧节点类型添加 → 拖动节点调整位置 → 点击节点右侧圆点再点击目标节点完成连线（条件节点自动标记 是/否）→
            双击节点编辑配置 → 点击连线可选中并删除。输出 / 结束节点是终点，不能再连出边。
          </p>
        </div>
      </div>

      <NodeConfigDialog
        node={editingNode}
        agents={agents}
        onClose={() => setEditingNode(null)}
        onSave={saveNode}
        onDelete={deleteNode}
      />

      {wf && <WorkflowTriggersDialog wfId={wf.id} open={triggersOpen} onOpenChange={setTriggersOpen} />}

      {/* 自然语言草稿 */}
      <Dialog open={dryRunOpen} onOpenChange={setDryRunOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>试运行（不执行真实 Agent / 工具）</DialogTitle>
            <DialogDescription>
              按当前画布模拟运行：真实计算模板、条件分支与输出变量；Agent 与工具节点只返回占位输出，人工审批自动通过，不产生任何真实调用或运行记录。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <Label className="text-xs">试运行输入 message</Label>
              <Input
                value={dryRunMessage}
                onChange={(e) => setDryRunMessage(e.target.value)}
                placeholder="会作为 {{inputs.message}} 传入流程"
              />
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" onClick={() => void runDryRun()} disabled={dryRunBusy}>
                <Play className="size-3.5" />
                {dryRunBusy ? "试运行中…" : "开始试运行"}
              </Button>
            </div>
            {dryRunResult && (
              <div className="max-h-[48vh] space-y-3 overflow-y-auto rounded-md border border-border/70 p-3 text-[12.5px]">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{dryRunResult.status === "completed" ? "试运行通过" : "试运行未通过"}</span>
                  <span className="text-[12px] text-muted-foreground">
                    执行 {dryRunResult.executed.length} · 跳过 {dryRunResult.skipped.length}
                  </span>
                  {dryRunResult.error && <span className="text-[var(--signal-bad)]">{dryRunResult.error}</span>}
                </div>
                <div className="space-y-1.5">
                  {dryRunResult.node_runs.map((nr) => (
                    <div key={nr.node_id} className="rounded border border-border/50 p-2">
                      <div className="flex flex-wrap items-center gap-2 text-[12px]">
                        <span className="font-medium">{nr.label || nr.node_id}</span>
                        <span className="text-muted-foreground">
                          {WORKFLOW_NODE_META[nr.type]?.label ?? nr.type} · {nr.status}
                        </span>
                        <span className="font-mono text-[11px] text-muted-foreground">{nr.node_id}</span>
                      </div>
                      {nr.error && (
                        <div className="mt-1 whitespace-pre-wrap break-words text-[12px] text-[var(--signal-bad)]">{nr.error}</div>
                      )}
                      {nr.output && (
                        <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-muted/30 p-1.5 text-[11.5px] text-muted-foreground">
                          {nr.output}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
                <div>
                  <div className="mb-1 font-medium">输出变量</div>
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-muted/30 p-1.5 text-[11.5px] text-muted-foreground">
                    {JSON.stringify(dryRunResult.outputs, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDryRunOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={draftOpen} onOpenChange={setDraftOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>自然语言生成草稿</DialogTitle>
            <DialogDescription>
              输入一句目标：可由 AI 按模型智能生成节点图（失败自动回退规则草稿），也可直接用规则模板生成。替换当前画布前不会保存，可先查看生成说明。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-2 py-1">
            <Label htmlFor="wf-draft-prompt">目标描述</Label>
            <Textarea
              id="wf-draft-prompt"
              rows={3}
              placeholder="例如：对目标执行端口探测并汇总服务指纹；若结果包含漏洞关键字则输出报告"
              value={draftPrompt}
              onChange={(e) => setDraftPrompt(e.target.value)}
            />
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => void generateDraft(true)}
                disabled={!draftPrompt.trim() || draftBusy}
              >
                <SparklesIcon className="size-3.5" />
                {draftBusy ? "生成中…" : "AI 智能生成"}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => void generateDraft(false)}
                disabled={!draftPrompt.trim() || draftBusy}
              >
                <WandSparklesIcon className="size-3.5" />
                规则草稿
              </Button>
            </div>
            {draftResult && (
              <div className="space-y-2 rounded-md border border-border/70 p-3">
                <div className="flex flex-wrap items-center gap-2 text-[13px]">
                  <span className="font-medium">{draftResult.name}</span>
                  <span
                    className="rounded px-1.5 py-0.5 text-[11px]"
                    style={{
                      color:
                        draftResult.generator === "llm"
                          ? "var(--signal-ok)"
                          : draftResult.generator === "rule_fallback"
                            ? "var(--signal-warn)"
                            : "var(--muted-foreground)",
                      background:
                        draftResult.generator === "llm"
                          ? "color-mix(in srgb, var(--signal-ok) 12%, transparent)"
                          : draftResult.generator === "rule_fallback"
                            ? "color-mix(in srgb, var(--signal-warn) 12%, transparent)"
                            : "color-mix(in srgb, var(--muted-foreground) 12%, transparent)",
                    }}
                  >
                    {draftResult.generator === "llm"
                      ? "AI 生成"
                      : draftResult.generator === "rule_fallback"
                        ? "AI 失败 · 已回退规则草稿"
                        : "规则草稿"}
                  </span>
                  <span className="text-[12px] text-muted-foreground">
                    {draftResult.graph.nodes.length} 节点 · {draftResult.graph.edges.length} 连线
                  </span>
                </div>
                <ul className="list-disc space-y-1 pl-4 text-[12px] leading-relaxed text-muted-foreground">
                  {draftResult.notes.map((n, i) => (
                    <li key={i}>{n}</li>
                  ))}
                </ul>
                {draftResult.audit && (
                  <div className="space-y-1.5 rounded border border-border/60 bg-muted/20 p-2 text-[12px] leading-relaxed">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">草稿审计</span>
                      {draftResult.audit.high_risk ? (
                        <span
                          className="rounded px-1.5 py-0.5 text-[11px] text-[var(--signal-warn)]"
                          style={{ background: "color-mix(in srgb, var(--signal-warn) 12%, transparent)" }}
                        >
                          高风险
                        </span>
                      ) : null}
                      {draftResult.audit.needs_hitl ? (
                        <span
                          className="rounded px-1.5 py-0.5 text-[11px] text-[var(--signal-ok)]"
                          style={{ background: "color-mix(in srgb, var(--signal-ok) 12%, transparent)" }}
                        >
                          含人工审批
                        </span>
                      ) : null}
                    </div>
                    {draftResult.audit.risk_warnings?.length ? (
                      <div className="text-[var(--signal-warn)]">
                        <div className="font-medium">风险提示</div>
                        <ul className="list-disc space-y-0.5 pl-4">
                          {draftResult.audit.risk_warnings.map((n, i) => (
                            <li key={i}>{n}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {draftResult.audit.missing_fields?.length ? (
                      <div className="text-muted-foreground">
                        <div className="font-medium text-foreground">缺失能力</div>
                        <ul className="list-disc space-y-0.5 pl-4">
                          {draftResult.audit.missing_fields.map((n, i) => (
                            <li key={i}>{n}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {draftResult.audit.repaired?.length ? (
                      <div className="text-muted-foreground">
                        <div className="font-medium text-foreground">自动修复</div>
                        <ul className="list-disc space-y-0.5 pl-4">
                          {draftResult.audit.repaired.map((n, i) => (
                            <li key={i}>{n}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {draftResult.audit.assumptions?.length ? (
                      <div className="text-muted-foreground">
                        <div className="font-medium text-foreground">默认假设</div>
                        <ul className="list-disc space-y-0.5 pl-4">
                          {draftResult.audit.assumptions.map((n, i) => (
                            <li key={i}>{n}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                  </div>
                )}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDraftOpen(false)}>
              取消
            </Button>
            <Button onClick={applyDraft} disabled={!draftResult}>
              替换当前画布
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default function WorkflowEditorPage() {
  return (
    <React.Suspense fallback={null}>
      <WorkflowEditorInner />
    </React.Suspense>
  );
}
