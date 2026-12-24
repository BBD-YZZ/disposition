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
import type { Agent } from "@/lib/types";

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
    <div className="group relative flex items-stretch transition-colors hover:bg-foreground/[0.03]">
      <button type="button" onClick={onOpen} className="flex min-w-0 flex-1 flex-col gap-1 py-2.5 pl-3.5 text-left">
        <span className="flex flex-wrap items-center gap-2">
          <Bot className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="text-[13px] font-medium">{agent.name}</span>
          <span className="tech text-[12px] text-muted-foreground">{agent.key}</span>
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
        <span className="line-clamp-1 text-[12.5px] text-muted-foreground">{agent.description || "（无描述）"}</span>
      </button>
      <div className="hidden shrink-0 items-center gap-4 pr-3 md:flex">
        <span className="flex items-baseline gap-1.5" title="该 agent 可见的 MCP 服务器绑定数，不是调用次数">
          <span className="text-[12px] text-muted-foreground">MCP</span>
          <span className="readout text-[13px]">{agent.mcp_count ?? 0}</span>
        </span>
        <span className="flex items-baseline gap-1.5" title="该 agent 可见的 Skill 绑定数，不是调用次数">
          <span className="text-[12px] text-muted-foreground">技能</span>
          <span className="readout text-[13px]">{agent.skill_count ?? 0}</span>
        </span>
        <span className="flex items-baseline gap-1.5">
          <span className="text-[12px] text-muted-foreground">工具</span>
          <span className="readout text-[13px]">{agent.tool_count ?? 0}</span>
        </span>
      </div>
      <div className="flex w-10 shrink-0 items-center justify-center">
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
          <div className="divide-y divide-border/50 border border-border/65">
            {agents.map((a) => (
              <AgentRow key={a.key} agent={a} onOpen={() => setEditKey(a.key)} onDeleted={reload} />
            ))}
          </div>
        )}
      </Deck>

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
