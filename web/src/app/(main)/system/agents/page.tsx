"use client";

import * as React from "react";
import { toast } from "sonner";
import { Bot, PlusIcon, Trash2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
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
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { AgentEditor } from "@/components/agent-editor";
import { Deck, DeckCell, DeckGrid, PageHeader, Signal } from "@/components/instrument";
import { api } from "@/lib/api";
import type { Agent, OrchestrationRole } from "@/lib/types";

// 行栅格：名称/描述列自适应，三个绑定计数列与删除列定宽，保证所有行竖向对齐。
const AGENT_ROW_COLS = "grid grid-cols-[minmax(0,1fr)_64px_64px_64px_36px] items-center gap-2";

// AgentRow is one roster line: clicking it opens the agent's editor, custom
// (non-builtin) agents get a delete action.
function AgentRow({
  agent,
  onOpen,
  onDeleted,
}: {
  agent: Agent;
  onOpen: () => void;
  onDeleted: () => void;
}) {
  async function del() {
    try {
      await api.deleteAgent(agent.key);
      toast.success(`已删除 Agent「${agent.name}」`);
      onDeleted();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }
  return (
    <div className={`group ${AGENT_ROW_COLS} transition-colors hover:bg-foreground/[0.03]`}>
      <button type="button" onClick={onOpen} className="flex min-w-0 flex-col gap-1 py-2.5 pl-3.5 text-left">
        <span className="flex min-w-0 flex-wrap items-center gap-2">
          <Bot className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate text-[13px] font-medium">{agent.name}</span>
          <span className="tech truncate text-[12px] text-muted-foreground">{agent.key}</span>
          {agent.builtin ? (
            <Badge variant="secondary" className="px-1.5 py-0 text-[12px]">
              内置
            </Badge>
          ) : (
            <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
              自定义
            </Badge>
          )}
          {!agent.enabled && (
            <Badge variant="outline" className="px-1.5 py-0 text-[12px] text-destructive">
              已停用
            </Badge>
          )}
        </span>
        <span className="truncate text-[12.5px] text-muted-foreground">{agent.description || "（无描述）"}</span>
      </button>
      <span className="readout text-right text-[13px]" title="该 agent 可见的 MCP 服务器绑定数，不是调用次数">
        {agent.mcp_count ?? 0}
      </span>
      <span className="readout text-right text-[13px]" title="该 agent 可见的 Skill 绑定数，不是调用次数">
        {agent.skill_count ?? 0}
      </span>
      <span className="readout text-right text-[13px]" title="该 agent 绑定的工具数">
        {agent.tool_count ?? 0}
      </span>
      <div className="flex items-center justify-center">
        {!agent.builtin && (
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground/70 opacity-0 transition-opacity hover:text-destructive group-hover:opacity-100"
              >
                <Trash2Icon className="size-3.5" />
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>删除 Agent「{agent.name}」？</AlertDialogTitle>
                <AlertDialogDescription>
                  将一并删除它的提示词、变量、可见性与工具绑定。此操作不可撤销。
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>取消</AlertDialogCancel>
                <AlertDialogAction onClick={del}>删除</AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        )}
      </div>
    </div>
  );
}

function CreateAgentDialog({ onCreated }: { onCreated: (key: string) => void }) {
  const [open, setOpen] = React.useState(false);
  const [key, setKey] = React.useState("");
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function create() {
    setBusy(true);
    try {
      const a = await api.createAgent(key.trim(), name.trim(), description.trim());
      toast.success(`已创建 Agent「${a.name}」`);
      setOpen(false);
      setKey("");
      setName("");
      setDescription("");
      onCreated(a.key);
    } catch (e) {
      toast.error("创建失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const keyOk = /^[a-z][a-z0-9_]*$/.test(key.trim());
  const canCreate = keyOk && name.trim().length > 0 && !busy;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm">
          <PlusIcon /> 新建 Agent
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>新建自定义 Agent</DialogTitle>
          <DialogDescription>
            创建一个会话型助手。key 用于内部标识，创建后不可更改；名称与描述用于识别。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-1.5">
            <Label htmlFor="agent-key">Key</Label>
            <Input
              id="agent-key"
              placeholder="如 research_helper"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              className="font-mono"
            />
            {key.length > 0 && !keyOk && (
              <span className="text-destructive text-xs">小写字母开头，仅含小写字母/数字/下划线</span>
            )}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-name">名称</Label>
            <Input
              id="agent-name"
              placeholder="如 研究助手"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-desc">描述</Label>
            <Textarea
              id="agent-desc"
              placeholder="一句话说明这个 Agent 是干什么的"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button onClick={create} disabled={!canCreate}>
            创建
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 专家协作角色：内置角色只读展示，自定义角色可新增/修改/删除（提示词、工具白名单、轮次上限）。
function OrchestrationRolesDeck() {
  const [roles, setRoles] = React.useState<OrchestrationRole[]>([]);
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [editingBuiltin, setEditingBuiltin] = React.useState(false);
  const [form, setForm] = React.useState({
    key: "",
    label: "",
    description: "",
    prompt: "",
    allowed_tools: "",
    denied_tools: "",
    max_turns: 0,
    enabled: true,
  });

  const load = React.useCallback(() => {
    api.orchestrationRoles().then(setRoles).catch(() => setRoles([]));
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  function openNew() {
    setEditingBuiltin(false);
    setForm({ key: "", label: "", description: "", prompt: "", allowed_tools: "", denied_tools: "", max_turns: 0, enabled: true });
    setOpen(true);
  }

  function openEdit(r: OrchestrationRole) {
    setEditingBuiltin(r.builtin);
    setForm({
      key: r.key,
      label: r.label,
      description: r.description,
      prompt: r.prompt,
      allowed_tools: (r.allowed_tools ?? []).join(", "),
      denied_tools: (r.denied_tools ?? []).join(", "),
      max_turns: r.max_turns ?? 0,
      enabled: r.enabled,
    });
    setOpen(true);
  }

  async function save() {
    if (!form.key.trim() || !form.label.trim() || !form.prompt.trim()) {
      toast.error("角色 key、名称与提示词不能为空");
      return;
    }
    setSaving(true);
    try {
      await api.saveOrchestrationRole({
        key: form.key.trim(),
        label: form.label.trim(),
        description: form.description.trim(),
        prompt: form.prompt.trim(),
        allowed_tools: form.allowed_tools
          .split(/[,，\n]/)
          .map((s) => s.trim())
          .filter(Boolean),
        denied_tools: form.denied_tools
          .split(/[,，\n]/)
          .map((s) => s.trim())
          .filter(Boolean),
        max_turns: Number(form.max_turns) || 0,
        enabled: form.enabled,
      });
      toast.success(`已保存专家角色「${form.label.trim()}」`);
      setOpen(false);
      load();
      // 保存后主导航的角色/智能体缓存可能需要刷新，下一次对话即生效。
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function remove(r: OrchestrationRole) {
    if (r.builtin) return;
    try {
      await api.deleteOrchestrationRole(r.key);
      toast.success(`已删除专家角色「${r.label || r.key}」`);
      load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  return (
    <Deck
      index="03"
      title="专家协作角色"
      hint={`${roles.length} 个 · 供「专家协作」主管派发`}
      actions={
        <Button size="sm" variant="secondary" onClick={openNew}>
          <PlusIcon className="size-3.5" />
          新增角色
        </Button>
      }
    >
      {roles.length === 0 ? (
        <p className="border border-border/65 py-8 text-center text-[13px] text-muted-foreground">（暂无专家角色）</p>
      ) : (
        <div className="border border-border/65">
          <div className="grid grid-cols-[minmax(0,1.2fr)_minmax(0,1.6fr)_minmax(0,1fr)_72px_72px_48px] items-center gap-2 border-b border-border/60 bg-foreground/[0.02] px-3.5 py-1.5 text-[11px] tracking-[0.12em] text-muted-foreground uppercase">
            <span>角色</span>
            <span>说明</span>
            <span>工具策略</span>
            <span className="text-right">轮次上限</span>
            <span className="text-right">状态</span>
            <span />
          </div>
          <div className="divide-y divide-border/50">
            {roles.map((r) => (
              <div key={r.key} className="grid grid-cols-[minmax(0,1.2fr)_minmax(0,1.6fr)_minmax(0,1fr)_72px_72px_48px] items-center gap-2 px-3.5 py-2 text-[13px]">
                <span className="flex min-w-0 items-center gap-1.5">
                  <span className="truncate font-medium">{r.label || r.key}</span>
                  <span className="shrink-0 font-mono text-[11px] text-muted-foreground">{r.key}</span>
                  {r.builtin && <Badge variant="outline" className="shrink-0 px-1 py-0 text-[10px]">内置</Badge>}
                </span>
                <span className="truncate text-[12px] text-muted-foreground">{r.description || "—"}</span>
                <span
                  className="truncate font-mono text-[11px] text-muted-foreground"
                  title={`允许：${(r.allowed_tools ?? []).join(", ") || "不限"}\n禁止：${(r.denied_tools ?? []).join(", ") || "无"}`}
                >
                  {(r.allowed_tools ?? []).length ? `允许 ${r.allowed_tools.join(", ")}` : "允许不限"}
                  {(r.denied_tools ?? []).length ? ` · 禁止 ${(r.denied_tools ?? []).join(", ")}` : ""}
                </span>
                <span className="text-right font-mono text-[12px] text-muted-foreground">{r.max_turns > 0 ? r.max_turns : "跟随"}</span>
                <span className="text-right text-[12px]" style={{ color: r.enabled ? "var(--signal-ok)" : "var(--signal-warn)" }}>
                  {r.enabled ? "启用" : "停用"}
                </span>
                <span className="flex items-center justify-end gap-1">
                  <button
                    type="button"
                    className="rounded px-1.5 py-0.5 text-[11px] text-muted-foreground hover:text-foreground"
                    onClick={() => openEdit(r)}
                  >
                    {r.builtin ? "查看" : "编辑"}
                  </button>
                  {!r.builtin && (
                    <button
                      type="button"
                      className="rounded px-1 py-0.5 text-muted-foreground hover:text-[var(--signal-bad)]"
                      aria-label={`删除 ${r.key}`}
                      onClick={() => void remove(r)}
                    >
                      <Trash2Icon className="size-3.5" />
                    </button>
                  )}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{editingBuiltin ? "查看内置角色" : form.key ? `编辑角色 ${form.key}` : "新增专家角色"}</DialogTitle>
            <DialogDescription>自定义角色只影响「专家协作」模式；单兵作战与计划执行不受影响。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="orch-role-key">角色 key</Label>
                <Input
                  id="orch-role-key"
                  value={form.key}
                  disabled={editingBuiltin || !!form.key}
                  placeholder="例如 osint"
                  onChange={(e) => setForm({ ...form, key: e.target.value.toLowerCase() })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="orch-role-label">显示名称</Label>
                <Input
                  id="orch-role-label"
                  value={form.label}
                  disabled={editingBuiltin}
                  placeholder="例如 情报"
                  onChange={(e) => setForm({ ...form, label: e.target.value })}
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="orch-role-desc">一句话说明</Label>
              <Input
                id="orch-role-desc"
                value={form.description}
                disabled={editingBuiltin}
                placeholder="供主管在角色列表中识别该角色擅长什么"
                onChange={(e) => setForm({ ...form, description: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="orch-role-prompt">角色提示词</Label>
              <Textarea
                id="orch-role-prompt"
                className="min-h-28"
                value={form.prompt}
                disabled={editingBuiltin}
                placeholder="定义该子角色的职责边界、工具使用与输出要求"
                onChange={(e) => setForm({ ...form, prompt: e.target.value })}
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="orch-role-tools">工具白名单（逗号分隔，空=不限）</Label>
                <Input
                  id="orch-role-tools"
                  value={form.allowed_tools}
                  disabled={editingBuiltin}
                  placeholder="Read, Grep, report_*"
                  onChange={(e) => setForm({ ...form, allowed_tools: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="orch-role-turns">轮次上限（0=跟随会话）</Label>
                <Input
                  id="orch-role-turns"
                  type="number"
                  min={0}
                  max={500}
                  value={form.max_turns}
                  disabled={editingBuiltin}
                  onChange={(e) => setForm({ ...form, max_turns: Number(e.target.value) || 0 })}
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="orch-role-denied-tools">工具黑名单（逗号分隔，优先剔除；空=不额外禁止）</Label>
              <Input
                id="orch-role-denied-tools"
                value={form.denied_tools}
                disabled={editingBuiltin}
                placeholder="Write, Edit, update_finding_report"
                onChange={(e) => setForm({ ...form, denied_tools: e.target.value })}
              />
            </div>
            <label className="flex items-center gap-2 text-[13px] text-muted-foreground">
              <input
                type="checkbox"
                checked={form.enabled}
                disabled={editingBuiltin}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
              />
              启用该角色（启用后主管可在下一轮专家协作中派发）
            </label>
          </div>
          <DialogFooter>
            {!editingBuiltin && (
              <Button onClick={() => void save()} disabled={saving}>
                {saving ? "保存中…" : "保存角色"}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Deck>
  );
}

export default function AgentsPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [editKey, setEditKey] = React.useState<string | null>(null);

  const reload = React.useCallback(() => {
    api.agents().then(setAgents).catch(() => setAgents([]));
  }, []);
  React.useEffect(() => {
    reload();
  }, [reload]);

  const editing = agents.find((a) => a.key === editKey) ?? null;
  const builtin = agents.filter((a) => a.builtin).length;
  const disabled = agents.filter((a) => !a.enabled).length;

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        index="08"
        channel="AGENTS / ROSTER"
        title="智能体库"
        subtitle="内置 Agent 的提示词与配置，以及自定义会话 Agent 的创建与管理"
        meta={
          <>
            <Signal tone="ok" label="智能体库在线" pulse={false} />
            <span className="tech text-[12px] text-muted-foreground">共 {agents.length} 个</span>
          </>
        }
        actions={
          <CreateAgentDialog
            onCreated={(key) => {
              reload();
              setEditKey(key);
            }}
          />
        }
      />

      <DeckGrid cols={4}>
        <DeckCell label="总数" value={agents.length} unit="个" hint="全部 Agent" tone="primary" />
        <DeckCell label="内置" value={builtin} unit="个" hint="内置，提示词可改" />
        <DeckCell label="自定义" value={agents.length - builtin} unit="个" hint="自定义会话助手" />
        <DeckCell
          label="已停用"
          value={disabled}
          unit="个"
          hint={disabled ? "存在停用项" : "全部启用"}
        />
      </DeckGrid>

      <Deck index="02" title="智能体清单" hint={`${agents.length} 个`}>
        {agents.length === 0 ? (
          <p className="border border-border/65 py-10 text-center text-[13px] text-muted-foreground">（暂无 Agent）</p>
        ) : (
          <div className="border border-border/65">
            <div
              className={`${AGENT_ROW_COLS} border-b border-border/60 bg-foreground/[0.02] px-3.5 py-1.5 text-[11px] tracking-[0.12em] text-muted-foreground uppercase`}
            >
              <span>智能体</span>
              <span className="text-right">MCP</span>
              <span className="text-right">技能</span>
              <span className="text-right">工具</span>
              <span />
            </div>
            <div className="divide-y divide-border/50">
              {agents.map((a) => (
                <AgentRow key={a.key} agent={a} onOpen={() => setEditKey(a.key)} onDeleted={reload} />
              ))}
            </div>
          </div>
        )}
      </Deck>

      <OrchestrationRolesDeck />

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditKey(null)}>
        <SheetContent
          side="right"
          className="flex flex-col gap-0 p-0 data-[side=right]:w-[45vw] data-[side=right]:sm:max-w-[45vw]"
        >
          {editing && (
            <>
              <SheetHeader className="px-4">
                <SheetTitle className="flex items-center gap-2">
                  {editing.name}
                  <span className="text-muted-foreground font-mono text-xs">{editing.key}</span>
                  {!editing.builtin && (
                    <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
                      自定义
                    </Badge>
                  )}
                </SheetTitle>
                <SheetDescription>{editing.description || "提示词、配置、可见资源与工具绑定"}</SheetDescription>
              </SheetHeader>
              <AgentEditor agentKey={editing.key} onSaved={reload} />
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
