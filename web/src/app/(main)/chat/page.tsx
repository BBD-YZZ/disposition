"use client";

import * as React from "react";

import {
  ArrowUpIcon,
  Bot,
  ChevronDownIcon,
  ChevronRightIcon,
  ChevronUpIcon,
  ClockIcon,
  ListChecksIcon,
  Loader2Icon,
  MoreHorizontalIcon,
  PaperclipIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlusIcon,
  Square,
  Trash2Icon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { MentionTextarea } from "@/components/mention-textarea";
import { SideQuestionButton, SideQuestionWorkspace } from "@/components/side-question-workspace";
import { TodoPopover } from "@/components/todo-popover";
import { ApprovalExecutionFocus, useApprovalFocus, useApprovalHistory } from "@/components/approval-execution-focus";
import { PageHeader, PanelHead, RailRow, SectionBand, Signal, Toolbar } from "@/components/instrument";
import { Transcript } from "@/components/transcript";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { useTaskRunWindowDialog } from "@/components/task-run-window";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { useSideQuestions } from "@/hooks/use-side-questions";
import { BattleScreen } from "./_components/battle-screen";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import { fireIgnition } from "@/lib/ignition";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { isBtwCommand } from "@/lib/side-questions";
import type { Activity, Agent, ChatAttachment, Conversation, LLMProfile, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

// matchTaskByTitle 用会话标题与任务名做弱匹配：只有唯一命中才认为是同一个事项，
// 避免「新对话」这类默认标题把大屏误绑到别的任务上。
function matchTaskByTitle(tasks: Task[], title: string): string | null {
  const t = title.trim();
  if (t.length < 4 || t === "新对话") return null;
  const hits = tasks.filter((task) => {
    const name = (task.name || task.description || "").trim();
    if (name.length < 4) return false;
    return name === t || name.includes(t) || t.includes(name);
  });
  return hits.length === 1 ? hits[0].id : null;
}


function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// fmtTokens renders a compact token count (1234 → 1.2k, 2_000_000 → 2M).
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k`;
  return String(n);
}

// fmtDuration renders an elapsed milliseconds span compactly (90s → 1m30s).
function fmtDuration(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h${String(m % 60).padStart(2, "0")}m`;
}

// HISTORY_PAGE is how many steps one history page loads: the latest page on open,
// then one more page each time the user scrolls to the top. Kept modest so a long
// thread stays snappy (only ~a page of rows is in the DOM until you scroll up).
const HISTORY_PAGE = 200;
const CONVERSATION_LIST_PAGE = 100;

// Which agent groups the user has collapsed in the left rail. Persisted so the
// rail looks the same after a reload; unknown keys are harmless (a deleted agent
// simply never renders a group again).
const COLLAPSED_AGENTS_KEY = "disposition.chat.collapsed-agents";

function conversationIsPinned(conversation: Conversation): boolean {
  return conversation.pinned ?? Boolean(conversation.pinned_at);
}

// AgentGroup is one collapsible section of the left rail: all unpinned
// conversations of a single agent, newest activity first.
interface AgentGroup {
  key: string;
  name: string;
  conversations: Conversation[];
  runningCount: number;
}

// groupByAgent buckets conversations by agent, preserving the incoming order
// both inside a group and across groups. The server already sorts by updated_at
// DESC, so first-appearance order == most-recently-active group first.
function groupByAgent(conversations: Conversation[], agentByKey: Map<string, Agent>): AgentGroup[] {
  const groups = new Map<string, AgentGroup>();
  for (const conversation of conversations) {
    let group = groups.get(conversation.agent_key);
    if (!group) {
      group = {
        key: conversation.agent_key,
        name: agentByKey.get(conversation.agent_key)?.name || conversation.agent_key,
        conversations: [],
        runningCount: 0,
      };
      groups.set(conversation.agent_key, group);
    }
    group.conversations.push(conversation);
    if (conversation.running) group.runningCount++;
  }
  return [...groups.values()];
}

// LiveBadge is the small pulsing "实时" chip reused from the task's main-agent
// console — shown while a turn is streaming.
function LiveBadge() {
  return (
    <span
      className="inline-flex shrink-0 items-center gap-1.5 border border-border/50 px-1.5 py-0.5"
      style={{ borderColor: "var(--panel-line)" }}
    >
      <span className="size-1 animate-pulse" style={{ background: "var(--signal-trace)" }} />
      <span className="tech text-[12px]" style={{ color: "var(--signal-trace)" }}>
        实时
      </span>
    </span>
  );
}

// Composer is the shared bottom input (textarea grows to a cap, Enter sends,
// Shift+Enter newlines) — the same affordance across DraftChat and ChatView.
function Composer({
  value,
  onChange,
  onSend,
  disabled,
  placeholder,
  leftSlot,
  running,
  onStop,
  stopDisabled,
  attachments,
  onPickFiles,
  onRemoveAttachment,
  uploading,
  allowBtw,
  onSchedule,
  compact,
}: {
  value: string;
  onChange: (v: string) => void;
  onSend: () => void;
  disabled: boolean;
  placeholder: string;
  leftSlot?: React.ReactNode;
  running?: boolean;
  onStop?: () => void;
  stopDisabled?: boolean;
  onSchedule?: () => void;
  compact?: boolean;
  // 方式1 文件上传:传了 onPickFiles 才显示回形针按钮 + 附件 chip 预览。
  attachments?: ChatAttachment[];
  onPickFiles?: (files: File[]) => void;
  onRemoveAttachment?: (path: string) => void;
  uploading?: boolean;
  allowBtw?: boolean;
}) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const atts = attachments ?? [];
  // 发送键位由系统设置决定（localStorage），默认 Enter 发送。
  const sendMode = useChatSendMode();
  function onKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!shouldSubmitOnKey(e, sendMode)) return;
    e.preventDefault();
    onSend();
  }
  return (
    <div className="px-2 pb-2 pt-1.5">
      {atts.length > 0 && (
        <div className="mb-1.5 flex flex-wrap gap-1.5">
          {atts.map((a) => (
            <div
              key={a.path}
              className="flex items-center gap-1.5 border border-border/50 bg-transparent px-2 py-1 text-xs"
              title={a.path}
            >
              <PaperclipIcon className="size-3 shrink-0 text-primary" />
              <span className="max-w-[160px] truncate">{a.name}</span>
              <span className="tech text-[12px] text-muted-foreground">{fmtBytes(a.size)}</span>
              {onRemoveAttachment && (
                <button
                  type="button"
                  className="ml-0.5 text-muted-foreground hover:text-foreground"
                  onClick={() => onRemoveAttachment(a.path)}
                  title="移除"
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      {onPickFiles && (
        <input
          ref={fileInputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => {
            // FileList 与 input 元素活绑定:必须先快照成数组,再清空 value,
            // 否则异步的 onPickFiles(比如草稿态要先建会话)恢复执行时会拿到空列表。
            const picked = Array.from(e.target.files ?? []);
            e.target.value = ""; // allow re-picking the same file
            if (picked.length > 0) onPickFiles(picked);
          }}
        />
      )}

      {/* 指令坞：单行输入，左侧两个下拉，右侧动作，整行占满 */}
      <div className="flex items-end gap-1.5 rounded-lg border border-border/60 bg-background/50 px-2 py-1.5 transition-colors focus-within:border-primary/45">
        {leftSlot ? <div className="flex shrink-0 items-center gap-1.5 self-center">{leftSlot}</div> : null}
        <MentionTextarea
          className={cn(
            "max-h-24 min-w-0 flex-1 resize-none border-0 bg-transparent px-1 py-1.5 text-[13px] leading-relaxed shadow-none focus-visible:ring-0",
            compact ? "min-h-8" : "min-h-9",
          )}
          rows={1}
          placeholder={placeholder}
          value={value}
          disabled={disabled && !(running && allowBtw)}
          onValueChange={onChange}
          onKeyDown={onKeyDown}
        />
        <div className="flex shrink-0 items-center gap-1 self-center">
          {onSchedule && (
            <Button
              size="sm"
              variant="ghost"
              className="rounded-md text-muted-foreground"
              onClick={onSchedule}
              title="定时任务（排期 / 暂停 / 禁止）"
            >
              <ClockIcon data-icon="inline-start" />
              定时任务
            </Button>
          )}
          {onPickFiles && (
            <Button
              size="sm"
              variant="ghost"
              className="rounded-md text-muted-foreground"
              onClick={() => fileInputRef.current?.click()}
              disabled={disabled || uploading}
              title="上传附件"
            >
              {uploading ? (
                <Loader2Icon data-icon="inline-start" className="animate-spin" />
              ) : (
                <PaperclipIcon data-icon="inline-start" />
              )}
              上传附件
            </Button>
          )}
          {running && allowBtw && isBtwCommand(value) && (
            <Button size="sm" className="rounded-md" onClick={onSend} aria-label="发送旁路问题" title="发送旁路问题">
              <ArrowUpIcon data-icon="inline-start" />
              旁路提问
            </Button>
          )}
          {running ? (
            // while a run is in flight the send button becomes a stop button —
            // aborts just this session (the trigger queue keeps going).
            <Button
              size="sm"
              variant="destructive"
              className="rounded-md"
              onClick={onStop}
              disabled={stopDisabled}
              title="停止本次运行"
            >
              <Square data-icon="inline-start" className="fill-current" />
              停止
            </Button>
          ) : (
            <Button
              size="sm"
              className="rounded-md"
              onClick={onSend}
              disabled={disabled || (!value.trim() && atts.length === 0)}
              title="发送消息"
              aria-label="发送消息"
            >
              <ArrowUpIcon data-icon="inline-start" />
              发送消息
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}

// LLMProfileRow shows the active LLM config below the composer and lets the user
// switch it via a Popover. `selected` is the profile id or null for default.
function LLMProfileRow({
  profiles,
  selected,
  onChange,
  disabled,
  rightSlot,
}: {
  profiles: LLMProfile[];
  selected: number | null;
  onChange: (id: number | null) => void;
  disabled?: boolean;
  rightSlot?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const activeDefault = profiles.find((p) => p.is_default);
  const current = selected != null ? profiles.find((p) => Number(p.id) === selected) : null;
  const label = current ? current.name : `默认${activeDefault ? `（${activeDefault.name}）` : ""}`;

  return (
    <div className="flex min-w-0 shrink-0 items-center gap-1.5 border-t border-border/40 px-1 py-1.5">
      <ZapIcon className="text-muted-foreground/50 size-3 shrink-0" />
      <span className="tech truncate text-[12px] text-muted-foreground/70" title={label}>
        {label}
      </span>
      <Popover open={open} onOpenChange={disabled ? undefined : setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button"
            disabled={disabled}
            className="tech flex shrink-0 items-center gap-0.5 text-[12px] text-primary hover:underline disabled:pointer-events-none disabled:opacity-40"
          >
            更换
            <ChevronDownIcon className="size-3" />
          </button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-64 p-1">
          <p className="text-muted-foreground px-2 py-1 text-[12.5px] font-medium">选择 LLM 配置</p>
          {/* default option */}
          <button
            type="button"
            onClick={() => {
              onChange(null);
              setOpen(false);
            }}
            className={cn(
              "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
              selected == null && "bg-accent",
            )}
          >
            <span className="text-sm">默认{activeDefault ? `（${activeDefault.name}）` : ""}</span>
            {activeDefault && (
              <span className="text-muted-foreground text-[12.5px]">
                {activeDefault.format} · {activeDefault.model}
              </span>
            )}
          </button>
          {profiles.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                onChange(Number(p.id));
                setOpen(false);
              }}
              className={cn(
                "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
                selected === Number(p.id) && "bg-accent",
              )}
            >
              <span className="text-sm">{p.name}</span>
              <span className="text-muted-foreground text-[12.5px]">
                {p.format} · {p.model}
              </span>
            </button>
          ))}
        </PopoverContent>
      </Popover>
      {rightSlot}
    </div>
  );
}

// ModelSelect 是指令坞里的「模型」下拉：选默认配置或指定 LLM 档案。
function ModelSelect({
  profiles,
  selected,
  onChange,
  disabled,
}: {
  profiles: LLMProfile[];
  selected: number | null;
  onChange: (id: number | null) => void;
  disabled?: boolean;
}) {
  const activeDefault = profiles.find((p) => p.is_default);
  return (
    <Select
      value={selected == null ? "default" : String(selected)}
      onValueChange={(value) => onChange(value === "default" ? null : Number(value))}
      disabled={disabled}
    >
      <SelectTrigger
        size="sm"
        className="h-7 max-w-[190px] gap-1 rounded-md border-border/50 bg-transparent px-2 text-[12px]"
        aria-label="选择模型配置"
      >
        <ZapIcon className="size-3 shrink-0 text-muted-foreground/60" />
        <SelectValue placeholder="默认模型" />
      </SelectTrigger>
      <SelectContent align="start">
        <SelectItem value="default">默认{activeDefault ? `（${activeDefault.name}）` : ""}</SelectItem>
        {profiles.map((p) => (
          <SelectItem key={p.id} value={String(p.id)}>
            {p.name}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

// DraftChat is the default right-pane view: a fresh chat (agent picker in the
// header, centered empty state, composer) with NO conversation created yet. The
// conversation is created lazily on the first send (ChatGPT-style), then the
// parent switches to the real ChatView.
function DraftChat({
  agents,
  profiles,
  onStarted,
  collapsed,
}: {
  agents: Agent[];
  profiles: LLMProfile[];
  onStarted: (c: Conversation, pending?: { input?: string; attachments?: ChatAttachment[] }) => void;
  collapsed?: boolean;
}) {
  const [agentKey, setAgentKey] = React.useState("");
  const [llmProfileId, setLlmProfileId] = React.useState<number | null>(null);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);

  // default the agent to Auto once agents load.
  React.useEffect(() => {
    if (!agentKey && agents.some((a) => a.key === "auto")) setAgentKey("auto");
  }, [agentKey, agents]);

  const agent = agents.find((a) => a.key === agentKey);
  const windowDialog = useTaskRunWindowDialog();

  async function send() {
    const msg = input.trim();
    if (windowDialog.intercept(msg, () => setInput(""))) return;
    if (!msg || !agentKey || sending) return;
    setSending(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      await api.sendConversationMessage(c.id, msg);
      fireIgnition({ subtitle: "TARGET ACQUIRED · 对话任务已下发" });
      onStarted(c);
    } catch (e) {
      toast.error("发送失败：" + (e as Error).message);
      setSending(false);
    }
  }

  // Attachments need a conversation to own the uploads dir (sessions/conv-<id>/),
  // and a draft has none yet — so picking a file CREATES the conversation, uploads
  // into it, then hands off to ChatView carrying the typed text + attachments (the
  // user sends from there). Mirrors the task main-agent console's upload, adapted to
  // the ChatGPT-style lazy-create flow.
  async function pickFiles(files: File[]) {
    if (files.length === 0 || !agentKey || uploading || sending) return;
    setUploading(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      const r = await api.chatUpload("session", `conv-${c.id}`, files);
      onStarted(c, { input, attachments: r.attachments });
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
      setUploading(false);
    }
  }

  const agentPicker = (
    <Select value={agentKey} onValueChange={setAgentKey}>
      <SelectTrigger
        size="sm"
        className="h-7 w-[124px] gap-1 rounded-md border-border/50 bg-transparent px-2 text-[12px]"
        aria-label="选择智能体"
      >
        <Bot className="size-3 shrink-0 text-muted-foreground/60" />
        <SelectValue placeholder="选择智能体…" />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          {agents.map((a) => (
            <SelectItem key={a.key} value={a.key}>
              <span className="flex items-center gap-2">
                <Bot className="size-3.5" />
                {a.name}
                {!a.builtin && (
                  <Badge variant="outline" className="px-1 py-0 text-[12px]">
                    自定义
                  </Badge>
                )}
              </span>
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );

  return (
    <>
      {/* empty / landing state fills the panel */}
      <div
        className={cn(
          "flex min-h-0 flex-1 flex-col items-center justify-center gap-1 px-4 text-center",
          collapsed && "hidden",
        )}
      >
        <div className="flex items-center gap-2">
          <Bot className="text-primary size-4" />
          <span className="text-[12.5px] font-medium">开始和「{agent?.name ?? "Agent"}」对话</span>
        </div>
        {agent?.description && (
          <p className="line-clamp-1 max-w-md text-[12px] text-muted-foreground">{agent.description}</p>
        )}
      </div>

      {windowDialog.dialog}
      <Composer
        value={input}
        onChange={setInput}
        onSend={send}
        disabled={sending || uploading || !agentKey}
        placeholder="给总指挥官发消息，@ 引用漏洞、资产等…"
        compact={collapsed}
        leftSlot={
          <>
            {agentPicker}
            <ModelSelect
              profiles={profiles}
              selected={llmProfileId}
              onChange={setLlmProfileId}
              disabled={sending || uploading}
            />
          </>
        }
        onSchedule={windowDialog.open}
        onPickFiles={pickFiles}
        uploading={uploading}
      />
    </>
  );
}

// ChatView is the right pane for one conversation — mirrors the task detail's
// main-agent console: header with agent + live badge + token/duration meta, a
// scroll-stick transcript (chat mode), and the composer.
function ChatView({
  conv,
  agents,
  profiles,
  initial,
  onTitleMaybeChanged,
  onConvUpdated,
  collapsed,
}: {
  conv: Conversation;
  agents: Agent[];
  profiles: LLMProfile[];
  // pending text + already-uploaded attachments handed off from a draft that
  // created this conversation via the paperclip (consumed once, on mount).
  initial?: { input?: string; attachments?: ChatAttachment[] };
  onTitleMaybeChanged: () => void;
  onConvUpdated: () => void;
  collapsed?: boolean;
}) {
  const approvalFocus = useApprovalFocus({ conversationId: conv.id });
  const windowDialog = useTaskRunWindowDialog();
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [input, setInput] = React.useState(initial?.input ?? "");
  const [sending, setSending] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  // 方式1 文件上传:已上传的附件(落到 sessions/conv-<id>/uploads/),随下条消息一起发。
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>(initial?.attachments ?? []);
  const [uploading, setUploading] = React.useState(false);
  const cursorRef = React.useRef(0); // newest loaded id — incremental-tail anchor
  const earliestRef = React.useRef(0); // earliest loaded id — reverse-pagination anchor
  const hasMoreRef = React.useRef(false); // older history remains above the loaded window
  const loadingMoreRef = React.useRef(false); // guard: one scroll-up load at a time
  const [historyLoaded, setHistoryLoaded] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false); // drives the "load earlier" hint
  const agent = agents.find((a) => a.key === conv.agent_key);
  const currentProfileId = conv.llm_profile_id ?? null;
  const side = useSideQuestions(`/api/conversations/${conv.id}`);

  async function changeProfile(id: number | null) {
    try {
      await api.updateConversationProfile(conv.id, id);
      onConvUpdated();
    } catch (e) {
      toast.error("切换 LLM 失败：" + (e as Error).message);
    }
  }

  // conversation-scoped detail fetcher for the reused Transcript renderer.
  const fetchDetail = React.useCallback((seq: number) => api.conversationMsgDetail(conv.id, seq), [conv.id]);

  // seq of the most-recent TodoWrite tool call (for the Todo popover); null if none.
  const latestTodoSeq = React.useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      const a = messages[i];
      if (a.kind === "tool_use" && a.tool === "TodoWrite") return a.seq;
    }
    return null;
  }, [messages]);

  // reset + load whenever the selected conversation changes. Load only the LATEST
  // page on open — a long thread's final answer sits at the very end, so the newest
  // page shows it immediately (issue #3: opening/refresh used to load the oldest
  // page, so the completed result was missing until another message advanced the
  // cursor). Older history streams in on scroll-up (loadEarlier below).
  React.useEffect(() => {
    cursorRef.current = 0;
    earliestRef.current = 0;
    hasMoreRef.current = false;
    setHasMore(false);
    setMessages([]);
    setHistoryLoaded(false);
    setRunning(false);
    let live = true;
    api
      .conversationHistory(conv.id, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        setMessages((current) => mergeActivities(r.items, current));
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        earliestRef.current = r.items.length ? r.items[0].seq : 0;
        hasMoreRef.current = r.hasMore;
        setHasMore(r.hasMore);
        setRunning((current) => current || r.running);
        setHistoryLoaded(true);
      })
      .catch(() => {
        // A source link can retry history through its locator; ordinary chats
        // retain the existing usable empty state on a transient failure.
        if (live) setHistoryLoaded(true);
      });
    return () => {
      live = false;
    };
  }, [conv.id]);

  // A trigger or another tab may start a turn while this conversation is open.
  // A false list snapshot must not stop the tail before its final messages load.
  React.useEffect(() => {
    if (conv.running) setRunning(true);
  }, [conv.running]);

  // poll while a turn is running: pull new steps after the cursor.
  React.useEffect(() => {
    if (!running) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      let keepPolling = true;
      try {
        const r = await api.conversationMessages(conv.id, cursorRef.current);
        if (!live) return;
        if (r.items.length) {
          setMessages((prev) => mergeActivities(prev, r.items));
        }
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        keepPolling = r.running;
        setRunning(r.running);
        if (!r.running) onTitleMaybeChanged(); // first-turn auto-title landed
      } catch {
        /* transient — keep polling */
      } finally {
        // Slow responses must not overlap another poll with the same cursor.
        if (live && keepPolling) timer = setTimeout(() => void tick(), 1000);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [running, conv.id, onTitleMaybeChanged]);

  const loadFocusPage = React.useCallback((before: number) => api.conversationHistory(conv.id, before, HISTORY_PAGE), [conv.id]);
  const mergeFocusPage = React.useCallback((page: { items: Activity[]; hasMore: boolean }) => {
    setMessages((prev) => mergeActivities(page.items, prev));
    earliestRef.current = page.items[0]?.seq ?? earliestRef.current;
    hasMoreRef.current = page.hasMore;
    setHasMore(page.hasMore);
  }, []);
  const focusHistory = useApprovalHistory(approvalFocus.state?.source, historyLoaded, messages, loadFocusPage, mergeFocusPage);

  // ---- transcript auto-scroll (open → bottom; stick to bottom unless scrolled up) ----
  const contentRef = React.useRef<HTMLDivElement | null>(null);
  const atBottomRef = React.useRef(true);
  const viewport = React.useCallback(
    () => (contentRef.current?.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null) ?? null,
    [],
  );
  // Scroll-up loads one older page and prepends it, preserving the visual position
  // so the view doesn't jump (record height/offset before, restore the delta after).
  const loadEarlier = React.useCallback(async () => {
    if (loadingMoreRef.current || !hasMoreRef.current) return;
    const vp = viewport();
    if (!vp) return;
    loadingMoreRef.current = true;
    const prevH = vp.scrollHeight;
    const prevTop = vp.scrollTop;
    try {
      const r = await api.conversationHistory(conv.id, earliestRef.current, HISTORY_PAGE);
      if (r.items.length) {
        setMessages((prev) => mergeActivities(r.items, prev));
        earliestRef.current = r.items[0].seq;
      }
      hasMoreRef.current = r.hasMore;
      setHasMore(r.hasMore);
      requestAnimationFrame(() => {
        const v = viewport();
        if (v) v.scrollTop = prevTop + (v.scrollHeight - prevH);
      });
    } catch {
      /* transient — a later scroll retries */
    } finally {
      loadingMoreRef.current = false;
    }
  }, [conv.id, viewport]);
  React.useEffect(() => {
    const vp = viewport();
    if (!vp) return;
    const onScroll = () => {
      if (approvalFocus.state && !focusHistory.ready) return;
      atBottomRef.current = vp.scrollTop + vp.clientHeight >= vp.scrollHeight - 60;
      if (vp.scrollTop <= 80) void loadEarlier(); // near top → pull an older page
    };
    vp.addEventListener("scroll", onScroll, { passive: true });
    return () => vp.removeEventListener("scroll", onScroll);
  }, [viewport, loadEarlier, approvalFocus.state, focusHistory.ready]);
  // open/switch a conversation → jump to the latest (bottom)
  // biome-ignore lint/correctness/useExhaustiveDependencies: changing conversations intentionally retriggers the scroll reset.
  React.useLayoutEffect(() => {
    const vp = viewport();
    if (vp) {
      vp.scrollTop = vp.scrollHeight;
      atBottomRef.current = true;
    }
  }, [conv.id, viewport]);
  // new activity → stick to bottom only if the user is already pinned there
  // biome-ignore lint/correctness/useExhaustiveDependencies: message and running changes intentionally retrigger bottom anchoring.
  React.useLayoutEffect(() => {
    if (approvalFocus.state || !atBottomRef.current) return;
    const vp = viewport();
    if (vp) vp.scrollTop = vp.scrollHeight;
  }, [messages, running, viewport, approvalFocus.state]);

  // Per-conversation token total, live — same accounting as the main-agent
  // console: completed runs' `result` sum + the in-progress run's latest `usage`.
  const tokenTotal = React.useMemo(() => {
    let i = 0,
      o = 0,
      cr = 0;
    let li = 0,
      lo = 0,
      lcr = 0;
    let turns = 0; // agent 循环轮次 = 模型调用次数（每次一条 kind='usage'）
    for (const a of messages) {
      if (a.kind === "result") {
        i += a.input_tokens ?? 0;
        o += a.output_tokens ?? 0;
        cr += a.cache_read_tokens ?? 0;
        li = lo = lcr = 0;
      } else if (a.kind === "usage") {
        turns += 1;
        li = a.input_tokens ?? 0;
        lo = a.output_tokens ?? 0;
        lcr = a.cache_read_tokens ?? 0;
      }
    }
    const I = i + li,
      O = o + lo,
      CR = cr + lcr;
    return { i: I, o: O, cr: CR, turns, any: I + O + CR > 0 };
  }, [messages]);

  // pickFiles uploads into this conversation's session dir (sessions/conv-<id>/
  // uploads/) and queues the returned metadata to send with the next message.
  async function pickFiles(files: File[]) {
    if (files.length === 0) return;
    setUploading(true);
    try {
      const r = await api.chatUpload("session", `conv-${conv.id}`, files);
      setAttachments((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
    } finally {
      setUploading(false);
    }
  }

  async function send() {
    const msg = input.trim();
    const atts = attachments;
    if (windowDialog.intercept(msg, () => setInput(""))) return;
    if (side.handleCommand(msg, () => setInput(""))) return;
    if ((!msg && atts.length === 0) || sending || running) return;
    setSending(true);
    setInput("");
    setAttachments([]);
    try {
      await api.sendConversationMessage(conv.id, msg, atts.length ? atts : undefined);
      fireIgnition({ subtitle: "TARGET ACQUIRED · 指令已送达" });
      // The live loop pulls the persisted human turn immediately. Sharing that
      // fetch avoids racing a separate post-send request against the poller.
      setRunning(true);
    } catch (e) {
      toast.error("发送失败：" + (e as Error).message);
      setInput(msg); // restore so the user doesn't lose their text
      setAttachments(atts); // and their attachments
    } finally {
      setSending(false);
    }
  }

  // stop aborts the in-flight run for this conversation. running flips to false on
  // the next 1s poll once the backend unwinds the agent; the trigger queue is not
  // affected — the agent's next queued fire still starts.
  async function stop() {
    if (stopping) return;
    setStopping(true);
    try {
      await api.stopConversation(conv.id);
    } catch (e) {
      toast.error("停止失败：" + (e as Error).message);
    } finally {
      setStopping(false);
    }
  }

  return (
    <SideQuestionWorkspace side={side} label={agent?.name ?? conv.agent_key} composerLayout="inline">
      {/* header: which agent + live + token meta */}
      <div
        className={cn(
          "flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1.5 border-b border-border/40 px-1 pb-2",
          collapsed && "hidden",
        )}
      >
        <span className="mono-label text-[12px]">消息流</span>
        <span className="h-3 w-px bg-border/60" />
        <span className="tech min-w-0 max-w-64 truncate text-[13.5px] font-medium" title={conv.title || "新对话"}>
          {conv.title || "新对话"}
        </span>
        <span className="h-3 w-px bg-border/60" />
        <Bot className="text-muted-foreground size-3.5 shrink-0" />
        <span className="tech min-w-0 max-w-48 truncate text-[13px] font-medium">{agent?.name ?? conv.agent_key}</span>
        <span className="tech hidden shrink-0 text-[12px] text-muted-foreground sm:inline">{conv.agent_key}</span>
        {agent && !agent.builtin && (
          <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[12px]">
            自定义
          </Badge>
        )}
        {agent?.description && (
          <span className="hidden min-w-0 truncate text-[12px] text-muted-foreground md:inline">
            {agent.description}
          </span>
        )}
        {running && <LiveBadge />}
        <SideQuestionButton side={side} />
        <div className="ml-auto hidden min-w-0 max-w-full items-center justify-end gap-x-3 gap-y-1 text-[12px] text-muted-foreground xl:flex max-sm:w-full max-sm:flex-wrap">
          {tokenTotal.turns > 0 && (
            <span title="agent 循环轮次（模型调用次数）" className="tech tabular-nums">
              {tokenTotal.turns} 轮
            </span>
          )}
          {tokenTotal.any && (
            <span
              title="input / cache(read) / output tokens"
              className="readout min-w-0 truncate text-[12px] tabular-nums"
            >
              input {fmtTokens(tokenTotal.i)} · cache {fmtTokens(tokenTotal.cr)} · output {fmtTokens(tokenTotal.o)}
            </span>
          )}
        </div>
      </div>

      <ApprovalExecutionFocus focus={approvalFocus} history={focusHistory} />

      {/* messages */}
      <ScrollArea
        type="auto"
        className={cn(
          "min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!",
          collapsed && "hidden",
        )}
      >
        <div className="min-w-0 max-w-full px-1 py-3" ref={contentRef}>
          {messages.length === 0 && !running ? (
            <div className="py-10 text-center text-[12.5px] text-muted-foreground">
              开始和「{agent?.name ?? conv.agent_key}」对话
            </div>
          ) : (
            <>
              {hasMore && (
                <div className="pb-2 text-center text-[12px] text-muted-foreground/70">向上滚动加载更早的消息…</div>
              )}
              <div
                className={cn(
                  "min-w-0",
                  // 用户回合：主色 6% 底 + 左侧 2px 主色竖线，去掉胶囊圆角。
                  "[&_.whitespace-pre-wrap.bg-primary]:rounded-none [&_.whitespace-pre-wrap.bg-primary]:border-primary [&_.whitespace-pre-wrap.bg-primary]:border-l-2 [&_.whitespace-pre-wrap.bg-primary]:bg-primary/[0.06] [&_.whitespace-pre-wrap.bg-primary]:text-foreground",
                  // 助手正文：直接裸排在底图上，不再用一块 muted 底板。
                  "[&_.bg-muted]:rounded-none [&_.bg-muted]:bg-transparent [&_.bg-muted]:px-0 [&_.bg-muted]:py-0",
                  // 附件 chip：方形发丝框。
                  "[&_.bg-card]:rounded-none [&_.bg-card]:bg-transparent [&_.bg-card]:shadow-none",
                  // 工具调用/结果：等宽小字 + 左侧状态竖线（块内仍自带折叠）。
                  "[&_section]:border-border/50 [&_section]:border-l-2 [&_section]:pl-2 [&_section]:font-mono",
                  "[&_section:has(.text-emerald-600)]:border-l-[var(--signal-ok)]",
                  "[&_section:has(.text-red-600)]:border-l-[var(--signal-bad)]",
                  "[&_section:has(.text-sky-600)]:border-l-[var(--signal-trace)]",
                  // 每条消息自带的等宽时间戳，统一成仪器读数。
                  "[&_time]:font-mono [&_time]:text-[12px] [&_time]:tracking-[0.08em]",
                )}
              >
                <Transcript
                  activity={messages}
                  live={running}
                  chat
                  fetchDetail={fetchDetail}
                  focusedSeq={focusHistory.ready ? approvalFocus.state?.source?.seq : undefined}
                />
              </div>
            </>
          )}
        </div>
      </ScrollArea>

      {windowDialog.dialog}
      <Composer
        value={input}
        onChange={setInput}
        onSend={send}
        disabled={running || sending}
        allowBtw
        compact={collapsed}
        leftSlot={
          <>
            <ModelSelect
              profiles={profiles}
              selected={currentProfileId}
              onChange={changeProfile}
              disabled={running || sending}
            />
            <TodoPopover seq={latestTodoSeq} fetchDetail={fetchDetail} />
          </>
        }
        onSchedule={windowDialog.open}
        placeholder="给总指挥官发消息，@ 引用漏洞、资产等…"
        running={running}
        onStop={stop}
        stopDisabled={stopping}
        attachments={attachments}
        onPickFiles={pickFiles}
        onRemoveAttachment={(path) => setAttachments((p) => p.filter((x) => x.path !== path))}
        uploading={uploading}
      />
    </SideQuestionWorkspace>
  );
}

// ConversationItem is one row in the left rail: title, agent subtitle, inline
// rename, pin marker, and a compact action menu. Rows nested under an agent
// group drop the agent subtitle (showAgent=false) — the header already says it.
const ConversationItem = React.memo(function ConversationItem({
  conv,
  agent,
  index,
  showAgent = true,
  active,
  renaming,
  renameText,
  onSelect,
  onStartRename,
  onRenameText,
  onCommitRename,
  onCancelRename,
  onTogglePinned,
  onDelete,
  selectionMode,
  selectedForDelete,
  onSelectedForDeleteChange,
}: {
  conv: Conversation;
  agent?: Agent;
  index: number;
  showAgent?: boolean;
  active: boolean;
  renaming: boolean;
  renameText: string;
  onSelect: (id: number) => void;
  onStartRename: (conversation: Conversation) => void;
  onRenameText: (v: string) => void;
  onCommitRename: (id: number, title: string) => void;
  onCancelRename: () => void;
  onTogglePinned: (conversation: Conversation) => void;
  onDelete: (id: number) => void;
  selectionMode: boolean;
  selectedForDelete: boolean;
  onSelectedForDeleteChange: (id: number, checked: boolean) => void;
}) {
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const renameInputRef = React.useRef<HTMLInputElement>(null);
  const cancelRenameRef = React.useRef(false);
  const pinned = conversationIsPinned(conv);

  React.useEffect(() => {
    if (!renaming) return;
    cancelRenameRef.current = false;
    renameInputRef.current?.focus();
    renameInputRef.current?.select();
  }, [renaming]);

  return (
    <div className="group/conv relative min-w-0" onDoubleClick={() => onStartRename(conv)}>
      {selectionMode && (
        <span className="absolute top-2.5 left-2 z-10 flex">
          <Checkbox
            checked={selectedForDelete}
            onCheckedChange={(checked) => onSelectedForDeleteChange(conv.id, checked === true)}
            aria-label={`选择对话「${conv.title || "新对话"}」`}
            className="shrink-0 rounded-none"
          />
        </span>
      )}
      {renaming ? (
        <div className="flex min-w-0 items-center gap-2 border-border/40 border-b py-2.5 pr-8 pl-2">
          <span className="index-num shrink-0 text-[12px]">{String(index).padStart(2, "0")}</span>
          <input
            ref={renameInputRef}
            value={renameText}
            onChange={(e) => onRenameText(e.target.value)}
            onBlur={() => {
              if (!cancelRenameRef.current) onCommitRename(conv.id, renameText);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") onCommitRename(conv.id, renameText);
              if (e.key === "Escape") {
                e.preventDefault();
                cancelRenameRef.current = true;
                onCancelRename();
              }
            }}
            className="min-w-0 flex-1 rounded-none border-0 border-primary/60 border-b bg-transparent px-1 py-0.5 text-[13.5px] outline-none"
          />
        </div>
      ) : (
        <RailRow
          index={String(index).padStart(2, "0")}
          active={active}
          onClick={() => onSelect(conv.id)}
          className={cn("pr-8", selectionMode && "pl-8")}
          title={
            <>
              {pinned && <PinIcon className="size-3 shrink-0 text-primary" aria-label="已置顶" />}
              <span className="truncate">{conv.title || "新对话"}</span>
            </>
          }
          meta={
            <>
              {showAgent && (
                <>
                  <Bot className="size-3 shrink-0" />
                  <span className="min-w-0 truncate">{agent?.name ?? conv.agent_key}</span>
                  <span className="shrink-0">·</span>
                </>
              )}
              <span className="shrink-0">
                {new Date(conv.created_at).toLocaleDateString("zh-CN", {
                  month: "numeric",
                  day: "numeric",
                  hour: "2-digit",
                  minute: "2-digit",
                })}
              </span>
              <span className="shrink-0 opacity-60">#{conv.id}</span>
            </>
          }
        >
          {conv.running ? (
            <span className="flex shrink-0 items-center gap-1 pt-0.5" title="Agent 正在运行">
              <Spinner className="size-3" aria-hidden="true" />
              <span className="tech text-[12px] text-muted-foreground">运行中</span>
            </span>
          ) : null}
        </RailRow>
      )}
      <div className="absolute top-1.5 right-0.5">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="icon-sm"
              className="size-6 rounded-none text-muted-foreground/60 hover:text-foreground"
              aria-label={`管理对话「${conv.title || "新对话"}」`}
            >
              <MoreHorizontalIcon className="size-3.5" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuGroup>
              <DropdownMenuItem onSelect={() => onStartRename(conv)}>
                <PencilIcon />
                重命名
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => onTogglePinned(conv)}>
                {pinned ? <PinOffIcon /> : <PinIcon />}
                {pinned ? "取消置顶" : "置顶"}
              </DropdownMenuItem>
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            <DropdownMenuGroup>
              <DropdownMenuItem variant="destructive" onSelect={() => setDeleteOpen(true)}>
                <Trash2Icon />
                删除
              </DropdownMenuItem>
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除对话「{conv.title || "新对话"}」？</AlertDialogTitle>
            <AlertDialogDescription>此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => onDelete(conv.id)}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
});

// AgentGroupHeader is the sticky, clickable divider above one agent's rows:
// collapse chevron, agent name, a running marker, and the row count.
function AgentGroupHeader({
  group,
  collapsed,
  hasActive,
  onToggle,
}: {
  group: AgentGroup;
  collapsed: boolean;
  hasActive: boolean;
  onToggle: (key: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onToggle(group.key)}
      aria-expanded={!collapsed}
      title={collapsed ? `展开「${group.name}」` : `收起「${group.name}」`}
      className={cn(
        "sticky top-0 z-10 flex min-w-0 items-center gap-1.5 border-border/40 border-b bg-background px-2 py-1.5 text-left transition-colors hover:bg-foreground/[0.03]",
        collapsed && hasActive ? "text-foreground" : "text-muted-foreground",
      )}
    >
      <ChevronRightIcon className={cn("size-3 shrink-0 transition-transform", !collapsed && "rotate-90")} />
      <Bot className="size-3 shrink-0" />
      <span className="tech min-w-0 flex-1 truncate text-[12px]">{group.name}</span>
      {collapsed && hasActive && (
        <span className="size-1.5 shrink-0 rounded-full bg-primary" title="当前对话在此分组内" />
      )}
      {group.runningCount > 0 && (
        <Spinner className="size-3 shrink-0" aria-label={`${group.runningCount} 个对话运行中`} />
      )}
      <span className="readout shrink-0 text-[12px] opacity-60">{group.conversations.length}</span>
    </button>
  );
}

// ContextReadout is one hairline row in the right-hand context rail: a mono label
// on the left, a readout value on the right. Pure presentation — no data access.
function ContextReadout({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-[7px]">
      <span className="mono-label shrink-0 text-[12px]">{label}</span>
      <span className="tech min-w-0 truncate text-right text-[12.5px] text-foreground/85">{children}</span>
    </div>
  );
}

function fmtStamp(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

// ContextRail is the third console column: the selected conversation's parameters,
// active model and the agent's skill/MCP/tool bindings, all as hairline readouts.
function ContextRail({
  conv,
  agent,
  profiles,
  conversationTotal,
}: {
  conv: Conversation | null;
  agent?: Agent;
  profiles: LLMProfile[];
  conversationTotal: number;
}) {
  const boundProfileId = conv?.llm_profile_id ?? null;
  const boundProfile =
    boundProfileId != null ? (profiles.find((p) => Number(p.id) === boundProfileId) ?? null) : null;
  const activeProfile = boundProfile ?? profiles.find((p) => p.is_default) ?? null;

  return (
    <aside className="hidden min-h-0 min-w-0 flex-col xl:flex xl:border-border/40 xl:border-l xl:pl-4">
      <PanelHead index="03" title="上下文" hint={conv ? `#${conv.id}` : "—"} />
      <div className="mt-2 min-h-0 flex-1 overflow-y-auto pr-1">
        <SectionBand index="01" label="当前会话" note={conv ? "进行中" : "空闲"} />
        <div className="mt-1">
          <ContextReadout label="状态">
            <Signal
              tone={conv?.running ? "trace" : "ok"}
              label={conv ? (conv.running ? "运行中" : "空闲") : "未选择"}
              pulse={Boolean(conv?.running)}
            />
          </ContextReadout>
          <ContextReadout label="标题">{conv?.title || "新对话"}</ContextReadout>
          <ContextReadout label="智能体">{agent?.name ?? conv?.agent_key ?? "—"}</ContextReadout>
          <ContextReadout label="标识">{agent?.key ?? conv?.agent_key ?? "—"}</ContextReadout>
          <ContextReadout label="类型">{agent ? (agent.builtin ? "内置" : "自定义") : "—"}</ContextReadout>
          <ContextReadout label="角色">{agent?.role ?? "—"}</ContextReadout>
          <ContextReadout label="创建">{fmtStamp(conv?.created_at)}</ContextReadout>
          <ContextReadout label="更新">{fmtStamp(conv?.updated_at)}</ContextReadout>
          <ContextReadout label="置顶">{conv ? (conversationIsPinned(conv) ? "是" : "否") : "—"}</ContextReadout>
          <ContextReadout label="会话总量">{conversationTotal}</ContextReadout>
        </div>

        <SectionBand index="02" label="模型" note={activeProfile?.format ?? "—"} className="mt-4" />
        <div className="mt-1">
          <ContextReadout label="配置">
            {boundProfile ? boundProfile.name : activeProfile ? `默认 · ${activeProfile.name}` : "—"}
          </ContextReadout>
          <ContextReadout label="模型">{activeProfile?.model ?? "—"}</ContextReadout>
          <ContextReadout label="格式">{activeProfile?.format ?? "—"}</ContextReadout>
          <ContextReadout label="绑定">
            {conv?.llm_profile_id != null ? `#${conv.llm_profile_id}` : "默认"}
          </ContextReadout>
        </div>

        <SectionBand index="03" label="绑定项" note="智能体" className="mt-4" />
        <div className="mt-1 grid grid-cols-3 gap-2 border-border/40 border-b py-2">
          <div>
            <span className="mono-label text-[12px]">MCP</span>
            <div className="readout mt-1 text-[15px]">{agent?.mcp_count ?? 0}</div>
          </div>
          <div>
            <span className="mono-label text-[12px]">技能</span>
            <div className="readout mt-1 text-[15px]">{agent?.skill_count ?? 0}</div>
          </div>
          <div>
            <span className="mono-label text-[12px]">工具</span>
            <div className="readout mt-1 text-[15px]">{agent?.tool_count ?? 0}</div>
          </div>
        </div>
        <div>
          <ContextReadout label="网络搜索">{agent?.web_search ? "启用" : "关闭"}</ContextReadout>
          <ContextReadout label="交互 SHELL">{agent?.interactive_shell ? "启用" : "关闭"}</ContextReadout>
          <ContextReadout label="最大轮次">{agent?.max_turns ? agent.max_turns : "不限"}</ContextReadout>
          <ContextReadout label="运行上限">{agent?.run_seconds ? `${agent.run_seconds}s` : "不限"}</ContextReadout>
        </div>

        {agent?.description && (
          <>
            <SectionBand index="04" label="提示词" note="说明" className="mt-4" />
            <p className="mt-2 border-border/40 border-l-2 border-l-primary/40 pl-2 text-[12.5px] leading-relaxed text-muted-foreground">
              {agent.description}
            </p>
          </>
        )}
      </div>
    </aside>
  );
}

export default function ChatPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [convs, setConvs] = React.useState<Conversation[]>([]);
  const [agentFilter, setAgentFilter] = React.useState<string | null>(null);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [sourceRequested, setSourceRequested] = React.useState(false);
  const [convsLoaded, setConvsLoaded] = React.useState(false);
  const selectConversation = React.useCallback((id: number | null) => {
    if (id !== selectedId) {
      const url = new URL(window.location.href);
      url.searchParams.delete("approval");
      setSourceRequested(false);
      window.history.replaceState(null, "", url);
    }
    setSelectedId(id);
  }, [selectedId]);

  const [renamingId, setRenamingId] = React.useState<number | null>(null);
  const [renameText, setRenameText] = React.useState("");
  const [selectedConversationIds, setSelectedConversationIds] = React.useState<Set<number>>(() => new Set());
  // selectionMode gates the multi-select UI: off by default (clean list, no
  // checkboxes); the header "多选" button turns it on, "完成" turns it off and
  // clears the selection.
  const [selectionMode, setSelectionMode] = React.useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);
  const [visibleConversationCount, setVisibleConversationCount] = React.useState(CONVERSATION_LIST_PAGE);
  // Collapsed agent groups. Hydrated from localStorage after mount (not a lazy
  // useState init) so the server and client render the same first pass.
  const [collapsedAgents, setCollapsedAgents] = React.useState<Set<string>>(() => new Set());
  // Pending text + uploaded attachments handed off from a draft that created a
  // conversation via the paperclip, keyed by the new conversation id (consumed once
  // by ChatView on mount; ids never repeat, so leftover entries are harmless).
  const [pendingByConv, setPendingByConv] = React.useState<
    Record<number, { input?: string; attachments?: ChatAttachment[] }>
  >({});
  // 对话坞收起：只留单行指令输入，把纵向空间全部让给作战大屏。
  const [dockCollapsed, setDockCollapsed] = React.useState(false);

  const conversationListSeq = React.useRef(0);
  const reloadConvs = React.useCallback(async () => {
    const seq = ++conversationListSeq.current;
    try {
      const items = await api.conversations();
      if (seq === conversationListSeq.current) { setConvs(items); setConvsLoaded(true); }
    } catch {
      // Preserve the selected transcript and list on a transient poll failure.
    }
  }, []);
  React.useEffect(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        /* Agent metadata is optional for rendering an existing conversation. */
      });
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => {
        /* The conversation remains usable without profile labels. */
      });
  }, []);

  // One list poll supplies runtime state for all sidebar rows, including the
  // unselected ones. Await completion so slow requests do not overlap.
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      await reloadConvs();
      if (!disposed) timer = setTimeout(() => void poll(), 2000);
    }
    void poll();
    return () => {
      disposed = true;
      conversationListSeq.current++;
      clearTimeout(timer);
    };
  }, [reloadConvs]);

  React.useEffect(() => {
    setSelectedConversationIds((current) => {
      if (current.size === 0) return current;
      const live = new Set(convs.map((conversation) => conversation.id));
      const next = new Set([...current].filter((id) => live.has(id)));
      return next.size === current.size ? current : next;
    });
  }, [convs]);

  React.useEffect(() => {
    const raw = getLocalStorageValue(COLLAPSED_AGENTS_KEY);
    if (!raw) return;
    try {
      const keys = JSON.parse(raw);
      if (Array.isArray(keys))
        setCollapsedAgents(new Set(keys.filter((key): key is string => typeof key === "string")));
    } catch {
      // Corrupted entry → start with everything expanded.
    }
  }, []);

  const toggleAgentCollapsed = React.useCallback((key: string) => {
    setCollapsedAgents((current) => {
      const next = new Set(current);
      if (!next.delete(key)) next.add(key);
      setLocalStorageValue(COLLAPSED_AGENTS_KEY, JSON.stringify([...next]));
      return next;
    });
  }, []);

  // Restore the open conversation from the URL (?c=<id>) on mount, so a refresh
  // returns to the same thread instead of the empty draft view. Runs after
  // hydration (not a lazy useState init) to avoid a server/client mismatch.
  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setSourceRequested(params.has("approval"));
    const c = params.get("c");
    const id = c ? Number(c) : NaN;
    if (Number.isFinite(id)) setSelectedId(id);
  }, []);
  // Mirror the current selection into the URL (replaceState → no history spam). A
  // selectedId with no matching conversation (e.g. a stale ?c=, or a just-created
  // one before reloadConvs lands) simply renders the draft view — harmless — so we
  // deliberately do NOT auto-clear it here (that raced new-conversation creation).
  React.useEffect(() => {
    const url = new URL(window.location.href);
    if (selectedId != null) url.searchParams.set("c", String(selectedId));
    else url.searchParams.delete("c");
    window.history.replaceState(null, "", url);
  }, [selectedId]);

  const selected = React.useMemo(() => convs.find((c) => c.id === selectedId) ?? null, [convs, selectedId]);
  const activeProfile = React.useMemo(() => {
    const bound =
      selected?.llm_profile_id != null
        ? (profiles.find((p) => Number(p.id) === selected.llm_profile_id) ?? null)
        : null;
    return bound ?? profiles.find((p) => p.is_default) ?? null;
  }, [profiles, selected]);
  const agentByKey = React.useMemo(() => new Map(agents.map((agent) => [agent.key, agent])), [agents]);
  const selectedAgent = selected ? agentByKey.get(selected.agent_key) : undefined;
  const filteredConversations = React.useMemo(
    () => (agentFilter === null ? convs : convs.filter((conversation) => conversation.agent_key === agentFilter)),
    [convs, agentFilter],
  );
  const visibleConversations = React.useMemo(
    () => filteredConversations.slice(0, visibleConversationCount),
    [filteredConversations, visibleConversationCount],
  );
  // Rail numbering: stable ordinal per row in the currently visible list.
  const conversationOrder = React.useMemo(
    () => new Map(visibleConversations.map((conversation, index) => [conversation.id, index + 1])),
    [visibleConversations],
  );
  // Pinned rows stay a flat block above the groups (server order = pinned_at DESC);
  // everything else is bucketed per agent, most-recently-active agent first.
  const pinnedConversations = React.useMemo(
    () => visibleConversations.filter(conversationIsPinned),
    [visibleConversations],
  );
  const agentGroups = React.useMemo(
    () =>
      groupByAgent(
        visibleConversations.filter((c) => !conversationIsPinned(c)),
        agentByKey,
      ),
    [visibleConversations, agentByKey],
  );
  // conversation agents: custom agents + conversational built-ins (role=assistant,
  // e.g. Auto / 渗透测试). The orchestration built-ins (goals/planner/mainagent/worker)
  // are task-specific and stay hidden from the chat page.
  const chatAgents = React.useMemo(() => agents.filter((a) => !a.builtin || a.role === "assistant"), [agents]);
  const agentFilterOptions = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const conversation of convs) {
      counts.set(conversation.agent_key, (counts.get(conversation.agent_key) ?? 0) + 1);
    }
    // Include historical sources even if their Agent has since been disabled or deleted.
    const keys = new Set([...chatAgents.map((agent) => agent.key), ...counts.keys()]);
    if (agentFilter !== null) keys.add(agentFilter);
    return [...keys]
      .map((key) => ({ key, name: agentByKey.get(key)?.name || key, count: counts.get(key) ?? 0 }))
      .sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
  }, [convs, chatAgents, agentByKey, agentFilter]);
  const conversationCountLabel =
    agentFilter === null ? `共 ${convs.length} 个` : `${filteredConversations.length} / ${convs.length} 个`;

  function changeAgentFilter(key: string | null) {
    setAgentFilter(key);
    setVisibleConversationCount(CONVERSATION_LIST_PAGE);
    setSelectedConversationIds(new Set());
    setBulkDeleteOpen(false);
    setRenamingId(null);
  }

  const selectedConversationCount = selectedConversationIds.size;
  const allConversationsSelected =
    filteredConversations.length > 0 && selectedConversationCount === filteredConversations.length;
  const someConversationsSelected = selectedConversationCount > 0 && !allConversationsSelected;
  let conversationHeaderChecked: boolean | "indeterminate" = false;
  if (allConversationsSelected) conversationHeaderChecked = true;
  else if (someConversationsSelected) conversationHeaderChecked = "indeterminate";

  const toggleConversationSelected = React.useCallback((id: number, checked: boolean) => {
    setSelectedConversationIds((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  function toggleAllConversations(checked: boolean) {
    setSelectedConversationIds(
      checked ? new Set(filteredConversations.map((conversation) => conversation.id)) : new Set(),
    );
  }

  function exitSelectionMode() {
    setSelectionMode(false);
    setSelectedConversationIds(new Set());
  }

  const del = React.useCallback(
    async (id: number) => {
      try {
        const result = await api.deleteConversation(id);
        if (result.cleanup_warning) toast.warning(`对话已删除，但部分文件清理未完成：${result.cleanup_warning}`);
        setSelectedId((current) => (current === id ? null : current));
        setSelectedConversationIds((current) => {
          if (!current.has(id)) return current;
          const next = new Set(current);
          next.delete(id);
          return next;
        });
        void reloadConvs();
      } catch (e) {
        toast.error("删除失败：" + (e as Error).message);
      }
    },
    [reloadConvs],
  );

  async function deleteSelectedConversations() {
    const ids = [...selectedConversationIds];
    if (ids.length === 0 || bulkDeleting) return;
    setBulkDeleting(true);
    const deleted = new Set<number>();
    const failed: { id: number; error: string }[] = [];
    const cleanupWarnings: string[] = [];
    try {
      for (let offset = 0; offset < ids.length; offset += 100) {
        const result = await api.deleteConversations(ids.slice(offset, offset + 100));
        for (const item of result.items) {
          if (item.ok) deleted.add(item.id);
          else failed.push({ id: item.id, error: item.error ?? "对话不存在" });
          if (item.cleanup_warning) cleanupWarnings.push(`#${item.id}：${item.cleanup_warning}`);
        }
      }
      if (deleted.has(selectedId ?? -1)) selectConversation(null);
      setSelectedConversationIds((current) => {
        const next = new Set(current);
        for (const id of deleted) next.delete(id);
        return next;
      });
      if (deleted.size > 0) toast.success(`已删除 ${deleted.size} 个对话`);
      if (cleanupWarnings.length > 0) {
        toast.warning(`部分会话文件清理未完成：${cleanupWarnings.slice(0, 3).join("；")}${cleanupWarnings.length > 3 ? " 等" : ""}`);
      }
      if (failed.length > 0) {
        const details = failed
          .slice(0, 3)
          .map((item) => `#${item.id}（${item.error}）`)
          .join("；");
        toast.error(`${failed.length} 个对话删除失败：${details}${failed.length > 3 ? " 等" : ""}`);
      }
      setBulkDeleteOpen(false);
      // Fully successful → return to the clean list; keep selection mode on if
      // some failed so the user can retry the remaining ones.
      if (failed.length === 0) setSelectionMode(false);
      void reloadConvs();
    } catch (error) {
      toast.error(`批量删除失败：${(error as Error).message}`);
      void reloadConvs();
    } finally {
      setBulkDeleting(false);
    }
  }

  const togglePinned = React.useCallback(
    async (conversation: Conversation) => {
      const pinned = conversationIsPinned(conversation);
      try {
        await api.pinConversation(conversation.id, !pinned);
        void reloadConvs();
      } catch (e) {
        toast.error(`${pinned ? "取消置顶" : "置顶"}失败：${(e as Error).message}`);
      }
    },
    [reloadConvs],
  );

  const startRename = React.useCallback((c: Conversation) => {
    setRenamingId(c.id);
    setRenameText(c.title || "");
  }, []);
  const commitRename = React.useCallback(
    async (id: number, value: string) => {
      const title = value.trim();
      setRenamingId(null);
      if (!title) return;
      try {
        await api.renameConversation(id, title);
        void reloadConvs();
      } catch (e) {
        toast.error("重命名失败：" + (e as Error).message);
      }
    },
    [reloadConvs],
  );
  const cancelRename = React.useCallback(() => setRenamingId(null), []);

  /* ---- 大屏 / 对话坞 高度：可拖拽分隔条 + 本地记忆 ---- */
  const splitRef = React.useRef<HTMLDivElement | null>(null);
  const [battleH, setBattleH] = React.useState<number | null>(null);

  React.useEffect(() => {
    const raw = window.localStorage.getItem("disposition.chat.battleH");
    const n = raw ? Number(raw) : Number.NaN;
    if (Number.isFinite(n) && n >= 200) setBattleH(n);
  }, []);

  const startSplitDrag = React.useCallback((event: React.PointerEvent<HTMLButtonElement>) => {
    const wrap = splitRef.current;
    if (!wrap) return;
    event.preventDefault();
    const rect = wrap.getBoundingClientRect();
    const battleEl = wrap.firstElementChild as HTMLElement | null;
    // 用「起点高度 + 指针位移」的增量方式，避免指针一落下就跳变、往下拖不动。
    const startY = event.clientY;
    const startH = battleEl ? battleEl.getBoundingClientRect().height : rect.height * 0.7;
    const minH = 200;
    const maxH = Math.max(minH, rect.height - 140);
    const prevCursor = document.body.style.cursor;
    const prevSelect = document.body.style.userSelect;
    document.body.style.cursor = "row-resize";
    document.body.style.userSelect = "none";
    const move = (ev: PointerEvent) => {
      const next = Math.min(Math.max(startH + (ev.clientY - startY), minH), maxH);
      setBattleH(Math.round(next));
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      window.removeEventListener("pointercancel", up);
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevSelect;
      setBattleH((cur) => {
        if (cur) window.localStorage.setItem("disposition.chat.battleH", String(cur));
        return cur;
      });
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    window.addEventListener("pointercancel", up);
  }, []);

  const resetSplit = React.useCallback(() => {
    window.localStorage.removeItem("disposition.chat.battleH");
    setBattleH(null);
  }, []);

  // 视口变小时把已记忆的高度收回来，保证对话坞至少留 220px。
  React.useEffect(() => {
    if (battleH === null) return;
    const onResize = () => {
      const wrap = splitRef.current;
      if (!wrap) return;
      const max = Math.max(200, wrap.getBoundingClientRect().height - 140);
      setBattleH((cur) => (cur !== null && cur > max ? Math.round(max) : cur));
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [battleH]);

  /* ---- 大屏任务 ↔ 左侧会话 联动（后端 tasks.conversation_id） ---- */
  const [battleTask, setBattleTask] = React.useState("auto");
  const [taskList, setTaskList] = React.useState<Task[]>([]);
  const [boundTaskId, setBoundTaskId] = React.useState<string | null>(null);
  // 用户手动选「跟随运行任务」后，该会话不再被标题匹配强行覆盖。
  const autoSuppressedRef = React.useRef<string | null>(null);
  const taskListRef = React.useRef<Task[]>([]);

  // 任务列表只用来做标题匹配与展示，id 序列不变就不触发重渲染。
  const handleTasksLoaded = React.useCallback((list: Task[]) => {
    taskListRef.current = list;
    setTaskList((prev) =>
      prev.map((item) => item.id).join(",") === list.map((item) => item.id).join(",") ? prev : list,
    );
  }, []);

  // 切换会话：读后端绑定 → 标题唯一匹配 → 跟随运行任务。
  React.useEffect(() => {
    if (!selectedId) {
      setBoundTaskId(null);
      setBattleTask("auto");
      return;
    }
    let cancelled = false;
    void api
      .conversationTask(selectedId)
      .catch(() => null)
      .then((taskId) => {
        if (cancelled) return;
        setBoundTaskId(taskId);
        if (taskId) {
          autoSuppressedRef.current = null;
          setBattleTask(taskId);
          return;
        }
        if (autoSuppressedRef.current === String(selectedId)) return;
        const title = convs.find((item) => item.id === selectedId)?.title ?? "";
        setBattleTask(matchTaskByTitle(taskListRef.current, title) ?? "auto");
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, convs]);

  // 大屏切任务：写回后端绑定（选「跟随运行任务」则解绑），失败时提示并回滚到后端值。
  const handleBattleTask = React.useCallback(
    (next: string) => {
      setBattleTask(next);
      if (!selectedId) return;
      autoSuppressedRef.current = next === "auto" ? String(selectedId) : null;
      setBoundTaskId(next === "auto" ? null : next);
      void api
        .bindConversationTask(selectedId, next === "auto" ? null : next)
        .then((taskId) => {
          setBoundTaskId(taskId);
          if (taskId !== (next === "auto" ? null : next)) setBattleTask(taskId ?? "auto");
        })
        .catch((error: unknown) => {
          toast.error(`绑定任务失败：${error instanceof Error ? error.message : String(error)}`);
          void api
            .conversationTask(selectedId)
            .then((taskId) => {
              setBoundTaskId(taskId);
              setBattleTask(taskId ?? "auto");
            })
            .catch(() => undefined);
        });
    },
    [selectedId],
  );

  return (
    <div className="flex max-h-[calc(100svh-88px)] h-full min-h-0 min-w-0 flex-1 flex-col gap-3 overflow-hidden">
      <PageHeader
        index="19"
        channel="CHAT / CONSOLE"
        title="智能对话"
        subtitle="作战大屏 · 实时事件流 · 指令下发"
        meta={
          <>
            <Signal
              tone={selected?.running ? "trace" : "ok"}
              label={selected?.running ? "输出中" : "就绪"}
              pulse={Boolean(selected?.running)}
            />
            <span
              className="tech text-[12px] text-muted-foreground tabular-nums"
              title={activeProfile?.name ?? undefined}
            >
              {activeProfile ? `${activeProfile.format} · ${activeProfile.model}` : "未配置模型"}
            </span>
            <span className="tech text-[12px] text-muted-foreground tabular-nums">共 {convs.length} 会话</span>
          </>
        }
      />

      <div ref={splitRef} className="flex min-h-0 min-w-0 flex-1 flex-col gap-1.5 overflow-hidden">
      <BattleScreen
        className={cn("min-h-[200px]", dockCollapsed ? "flex-1" : battleH === null ? "flex-[3]" : "")}
        style={!dockCollapsed && battleH !== null ? { height: battleH, flex: "0 0 auto" } : undefined}
        taskId={battleTask}
        onTaskChange={handleBattleTask}
        onTasksLoaded={handleTasksLoaded}
      />

      {dockCollapsed ? null : (
        <button
          type="button"
          aria-label="拖拽调整大屏与对话坞高度，双击恢复默认"
          title="拖拽调整高度 · 双击恢复默认"
          onPointerDown={startSplitDrag}
          onDoubleClick={resetSplit}
          className="group flex h-3 shrink-0 touch-none cursor-row-resize items-center justify-center"
        >
          <span className="h-[3px] w-20 rounded-full bg-border transition-all group-hover:h-[5px] group-hover:w-28 group-hover:bg-primary/70 group-active:bg-primary" />
        </button>
      )}

      <section
        className={cn(
          "flex min-w-0 flex-col overflow-hidden rounded-xl border border-border/60 bg-card/30",
          dockCollapsed
            ? "shrink-0"
            : battleH === null
              ? "min-h-[264px] flex-[1]"
              : "min-h-[120px] flex-[1]",
        )}
      >
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border/50 px-3 py-1">
          <div className="flex min-w-0 items-baseline gap-2">
            <span className="shrink-0 font-semibold text-[12.5px]">{dockCollapsed ? "指令坞" : "会话索引"}</span>
            {dockCollapsed ? null : (
              <>
                <span className="shrink-0 text-[12px] text-muted-foreground tabular-nums">{convs.length} 个</span>
                {selected ? (
                  <span className="min-w-0 truncate text-[12px] text-muted-foreground">
                    · {selected.title || "新对话"}
                  </span>
                ) : null}
                {battleTask !== "auto" ? (
                  <span
                    className="min-w-0 truncate text-[12px] text-cyan-600 dark:text-cyan-400/90"
                    title={boundTaskId ? "已保存到后端的会话↔任务绑定" : "按会话标题自动匹配的任务（未保存绑定）"}
                  >
                    · 联动 {taskList.find((item) => item.id === battleTask)?.name || battleTask}
                  </span>
                ) : null}
              </>
            )}
          </div>
          <Button
            size="sm"
            variant="ghost"
            className="h-6 shrink-0 rounded-md px-2 text-[12px] text-muted-foreground"
            onClick={() => setDockCollapsed((v) => !v)}
            title={dockCollapsed ? "展开对话区" : "收起为单行输入"}
          >
            {dockCollapsed ? <ChevronUpIcon data-icon="inline-start" /> : <ChevronDownIcon data-icon="inline-start" />}
            {dockCollapsed ? "展开对话" : "收起对话"}
          </Button>
        </div>

        <div className={cn("flex min-h-0 min-w-0 flex-1 gap-4 p-2", dockCollapsed && "p-0")}>
          {/* left: conversation index */}
          <aside
            className={cn(
              "flex min-h-0 min-w-0 flex-col lg:w-[200px] lg:shrink-0 lg:border-border/40 lg:border-r lg:pr-3",
              dockCollapsed && "hidden",
            )}
          >
            <Toolbar className="flex-col items-stretch gap-1.5 pb-1.5">
            <div className="grid grid-cols-2 gap-1.5">
            <Button
              size="sm"
              className="min-w-0 rounded-none px-1.5"
              onClick={() => selectConversation(null)}
              title="新建对话"
            >
              <PlusIcon data-icon="inline-start" />
              <span className="truncate">新建对话</span>
            </Button>
            <Select
              value={agentFilter === null ? "all" : `agent:${agentFilter}`}
              onValueChange={(value) => changeAgentFilter(value === "all" ? null : value.slice(6))}
              disabled={bulkDeleting}
            >
              <SelectTrigger size="sm" className="w-full min-w-0 rounded-none px-1.5" aria-label="按 Agent 筛选对话">
                <Bot />
                <SelectValue placeholder="全部 Agent" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">全部 Agent</SelectItem>
                  {agentFilterOptions.map((agent) => (
                    <SelectItem key={agent.key} value={`agent:${agent.key}`}>
                      {agent.name}（{agent.count}）
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            </div>
            {convs.length > 0 &&
              (selectionMode ? (
                <div className="flex items-center gap-2">
                  <Checkbox
                    className="rounded-none"
                    checked={conversationHeaderChecked}
                    onCheckedChange={(checked) => toggleAllConversations(checked === true)}
                    aria-label="选择当前筛选的全部对话"
                    disabled={filteredConversations.length === 0 || bulkDeleting}
                  />
                  <span className="tech min-w-0 flex-1 text-[12px] text-muted-foreground tabular-nums">
                    {selectedConversationCount > 0 ? `已选 ${selectedConversationCount} 个` : conversationCountLabel}
                  </span>
                  {selectedConversationCount > 0 && (
                    <Button
                      size="sm"
                      variant="destructive"
                      className="rounded-none"
                      disabled={bulkDeleting}
                      onClick={() => setBulkDeleteOpen(true)}
                    >
                      <Trash2Icon data-icon="inline-start" />
                      删除
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" className="rounded-none" onClick={exitSelectionMode}>
                    完成
                  </Button>
                </div>
              ) : (
                <div className="flex items-center gap-2">
                  <span className="tech min-w-0 flex-1 text-[11.5px] text-muted-foreground tabular-nums">
                    {conversationCountLabel}
                  </span>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 rounded-none px-1.5 text-[11.5px] text-muted-foreground"
                    onClick={() => setSelectionMode(true)}
                    disabled={filteredConversations.length === 0}
                  >
                    <ListChecksIcon data-icon="inline-start" />
                    多选
                  </Button>
                </div>
              ))}
          </Toolbar>
          <ScrollArea
            key={agentFilter === null ? "all" : `agent:${agentFilter}`}
            type="auto"
            className="mt-1 min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!"
          >
            <div className="flex min-w-0 flex-col">
              {filteredConversations.length === 0 && (
                <p className="px-2 py-6 text-center text-[12.5px] text-muted-foreground">
                  {agentFilter === null ? "暂无对话" : "该 Agent 暂无对话"}
                </p>
              )}
              {pinnedConversations.map((c) => (
                <ConversationItem
                  key={c.id}
                  conv={c}
                  agent={agentByKey.get(c.agent_key)}
                  index={conversationOrder.get(c.id) ?? 0}
                  active={selectedId === c.id}
                  renaming={renamingId === c.id}
                  renameText={renamingId === c.id ? renameText : ""}
                  onSelect={selectConversation}
                  onStartRename={startRename}
                  onRenameText={setRenameText}
                  onCommitRename={commitRename}
                  onCancelRename={cancelRename}
                  onTogglePinned={togglePinned}
                  onDelete={del}
                  selectionMode={selectionMode}
                  selectedForDelete={selectedConversationIds.has(c.id)}
                  onSelectedForDeleteChange={toggleConversationSelected}
                />
              ))}
              {agentGroups.map((group) => {
                const collapsed = collapsedAgents.has(group.key);
                return (
                  <React.Fragment key={group.key}>
                    <AgentGroupHeader
                      group={group}
                      collapsed={collapsed}
                      hasActive={group.conversations.some((c) => c.id === selectedId)}
                      onToggle={toggleAgentCollapsed}
                    />
                    {!collapsed &&
                      group.conversations.map((c) => (
                        <ConversationItem
                          key={c.id}
                          conv={c}
                          agent={agentByKey.get(c.agent_key)}
                          index={conversationOrder.get(c.id) ?? 0}
                          showAgent={false}
                          active={selectedId === c.id}
                          renaming={renamingId === c.id}
                          renameText={renamingId === c.id ? renameText : ""}
                          onSelect={selectConversation}
                          onStartRename={startRename}
                          onRenameText={setRenameText}
                          onCommitRename={commitRename}
                          onCancelRename={cancelRename}
                          onTogglePinned={togglePinned}
                          onDelete={del}
                          selectionMode={selectionMode}
                          selectedForDelete={selectedConversationIds.has(c.id)}
                          onSelectedForDeleteChange={toggleConversationSelected}
                        />
                      ))}
                  </React.Fragment>
                );
              })}
              {visibleConversationCount < filteredConversations.length && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="mt-1 w-full rounded-none"
                  onClick={() => setVisibleConversationCount((count) => count + CONVERSATION_LIST_PAGE)}
                >
                  加载更多
                </Button>
              )}
            </div>
          </ScrollArea>
        </aside>

        {/* center: message stream */}
        <section className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
          {selected ? (
            <ChatView
              key={selected.id}
              conv={selected}
              agents={agents}
              profiles={profiles}
              initial={pendingByConv[selected.id]}
              onTitleMaybeChanged={reloadConvs}
              onConvUpdated={reloadConvs}
              collapsed={dockCollapsed}
            />
          ) : sourceRequested ? (
            <div role="status" className="p-6 text-[12.5px] text-muted-foreground">
              {convsLoaded ? "对话已被删除" : "正在加载对应对话…"}
            </div>
          ) : (
            <DraftChat
              agents={chatAgents}
              profiles={profiles}
              collapsed={dockCollapsed}
              onStarted={(c, pending) => {
                if (agentFilter !== null && agentFilter !== c.agent_key) changeAgentFilter(null);
                // Insert the new conversation immediately so `selected` resolves to
                // it on this render (switching to ChatView right away, before the
                // async reloadConvs lands); reloadConvs then reconciles titles etc.
                if (pending) setPendingByConv((p) => ({ ...p, [c.id]: pending }));
                setConvs((prev) => {
                  if (prev.some((item) => item.id === c.id)) return prev;
                  const firstUnpinned = prev.findIndex((item) => !conversationIsPinned(item));
                  const insertAt = firstUnpinned < 0 ? prev.length : firstUnpinned;
                  return [...prev.slice(0, insertAt), c, ...prev.slice(insertAt)];
                });
                setSelectedId(c.id);
                void reloadConvs();
              }}
            />
          )}
        </section>
        </div>
      </section>
      </div>

      <AlertDialog open={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除选中的 {selectedConversationCount} 个对话？</AlertDialogTitle>
            <AlertDialogDescription>对话消息和执行记录将一并删除，此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={bulkDeleting || selectedConversationCount === 0}
              onClick={(event) => {
                event.preventDefault();
                void deleteSelectedConversations();
              }}
            >
              {bulkDeleting && <Loader2Icon data-icon="inline-start" className="animate-spin" />}
              {bulkDeleting ? "删除中" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
