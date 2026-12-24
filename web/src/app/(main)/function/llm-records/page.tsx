"use client";

import * as React from "react";
import {
  SearchIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  Loader2Icon,
  XIcon,
  Trash2Icon,
  CopyIcon,
  CheckIcon,
} from "lucide-react";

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

import { Deck, DeckCell, DeckGrid, PageHeader, Signal, Toolbar } from "@/components/instrument";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import { api } from "@/lib/api";
import type { LLMRecordItem, LLMRecordDetail, LLMTask } from "@/lib/types";

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function fmtLatency(ms: number) {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

function fmtTokens(n: number) {
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

function tryFormatJSON(s: string): string {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}

// 复制当前框内文本的小按钮。复制成功后短暂显示对勾。text 为空/仅占位符时禁用。
function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = React.useState(false);
  const timer = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  React.useEffect(() => () => { if (timer.current) clearTimeout(timer.current); }, []);

  const disabled = !text;
  const copy = async () => {
    if (disabled) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // navigator.clipboard 在非安全上下文(如 http 局域网)不可用，回退到 execCommand。
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch { /* 忽略：不支持则静默 */ }
      document.body.removeChild(ta);
    }
    setCopied(true);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1500);
  };

  return (
    <Button
      variant="ghost"
      size="icon"
      className="size-5 shrink-0"
      disabled={disabled}
      title={copied ? "已复制" : "复制内容"}
      onClick={copy}
    >
      {copied ? <CheckIcon className="size-3 text-[var(--signal-ok)]" /> : <CopyIcon className="size-3" />}
    </Button>
  );
}

const PAGE_SIZES = [25, 50, 100];
// 母板表格列宽：时间 / 任务 / worker / profile / model / 延迟 / tokens / 状态。
const LLM_COLS = "grid-cols-[7.25rem_4rem_5rem_7rem_9rem_5rem_6.5rem_4.25rem]";

export default function LLMRecordsPage() {
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [session, setSession] = React.useState("");
  const [sessionQ, setSessionQ] = React.useState("");
  const [model, setModel] = React.useState("");

  const [records, setRecords] = React.useState<LLMRecordItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);

  // Recording on/off toggle (settings.llm_record; default off). When off the
  // backend records nothing.
  const [recEnabled, setRecEnabled] = React.useState(false);
  const [recBusy, setRecBusy] = React.useState(false);

  // Inline detail panel (Burp-style split, not a dialog)
  const [selected, setSelected] = React.useState<LLMRecordItem | null>(null);
  const [detail, setDetail] = React.useState<LLMRecordDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  // 归一化视图 / HTTP 原文视图。原文是排查 provider 侧问题的唯一依据：归一化视图
  // 不含工具 schema，响应里也没有 tool_use 块。
  const [rawView, setRawView] = React.useState(false);

  const hasRaw = !!(detail?.raw_request || detail?.raw_response);
  // 开关保持用户选择，但切到一条无原文的旧记录时自动落回解析视图，而不是显示空白。
  const showRaw = rawView && hasRaw;
  // 原文请求体是 JSON，pretty-print 只改排版不改语义，便于阅读；原文响应是 SSE
  // 帧，tryFormatJSON 解析失败会原样返回，故两边共用一个函数即可。
  const reqText = showRaw
    ? detail?.raw_request && tryFormatJSON(detail.raw_request)
    : detail?.request_body && tryFormatJSON(detail.request_body);
  const respText = showRaw
    ? detail?.raw_response
    : detail?.response_body && tryFormatJSON(detail.response_body);

  // Per-task delete (task picker + confirm dialog)
  const [tasks, setTasks] = React.useState<LLMTask[]>([]);
  const [pickedTask, setPickedTask] = React.useState("");
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [reloadTick, setReloadTick] = React.useState(0); // manual refetch trigger

  // Load recording toggle state on mount.
  React.useEffect(() => {
    let alive = true;
    api
      .settings()
      .then((s) => { if (alive) setRecEnabled(!!s.llm_record); })
      .catch(() => {});
    return () => { alive = false; };
  }, []);

  const toggleRecording = async (on: boolean) => {
    setRecBusy(true);
    setRecEnabled(on); // optimistic
    try {
      const s = await api.setSettings({ llm_record: on });
      setRecEnabled(!!s.llm_record);
    } catch {
      setRecEnabled(!on); // revert on failure
    } finally {
      setRecBusy(false);
    }
  };

  // Debounce session filter.
  React.useEffect(() => {
    const t = setTimeout(() => setSessionQ(session.trim()), 300);
    return () => clearTimeout(t);
  }, [session]);

  // Reset page on filter change.
  React.useEffect(() => {
    setPage(0);
  }, [sessionQ, model, size, pickedTask]);

  // Load list.
  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .llmRecords({ model: model || undefined, session: sessionQ || undefined, task: pickedTask || undefined, page, size })
      .then((r) => {
        if (!alive) return;
        setRecords(r.records ?? []);
        setTotal(r.total ?? 0);
      })
      .catch(() => {})
      .finally(() => alive && setLoading(false));
    api
      .llmTasks()
      .then((r) => { if (alive) setTasks(r.tasks ?? []); })
      .catch(() => {});
    return () => { alive = false; };
  }, [page, size, sessionQ, model, pickedTask, reloadTick]);

  // Delete every LLM record for the picked task, then refetch.
  const confirmDelete = () => {
    setDeleting(true);
    api
      .llmRecordsDeleteTask(pickedTask)
      .then(() => {
        setDeleteOpen(false);
        setSelected(null);
        setDetail(null);
        setPickedTask("");
        setPage(0);
        setReloadTick((t) => t + 1);
      })
      .catch(() => {})
      .finally(() => setDeleting(false));
  };

  // Lazy-load full request/response when a row is selected.
  React.useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    let alive = true;
    setDetailLoading(true);
    setDetail(null);
    api
      .llmRecordDetail(selected.id)
      .then((d) => { if (alive) setDetail(d); })
      .catch(() => {})
      .finally(() => { if (alive) setDetailLoading(false); });
    return () => { alive = false; };
  }, [selected]);

  const totalPages = Math.max(1, Math.ceil(total / size));
  const rangeStart = total === 0 ? 0 : page * size + 1;
  const rangeEnd = page * size + records.length;

  const okCount = records.filter((rec) => rec.status === "ok").length;
  const errCount = records.length - okCount;
  const avgTokens = records.length
    ? Math.round(records.reduce((n, rec) => n + rec.input_tokens + rec.output_tokens, 0) / records.length)
    : 0;
  const modelCount = new Set(records.map((rec) => rec.model).filter(Boolean)).size;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <PageHeader
        index="21"
        channel="LLM / RECORDS"
        title="LLM 录制"
        subtitle="每次模型调用的请求、响应与用量，可按任务、会话与模型回溯"
        meta={
          <>
            <Signal tone={recEnabled ? "ok" : "warn"} label={recEnabled ? "录制中" : "未录制"} pulse={recEnabled} />
            <span className="tech text-[12px] text-muted-foreground tabular-nums">共 {total} 条</span>
          </>
        }
      />

      <DeckGrid cols={4}>
        <DeckCell label="记录" value={total} unit="条" hint="当前筛选条件下的调用记录" tone="primary" />
        <DeckCell
          label="成功 / 失败"
          value={`${okCount} / ${errCount}`}
          hint={`本页 ${records.length} 条`}
          tone={errCount ? "warn" : "ok"}
        />
        <DeckCell label="平均 Token" value={fmtTokens(avgTokens)} hint="本页平均 输入 + 输出" tone="trace" />
        <DeckCell label="模型" value={modelCount} unit="个" hint="本页涉及的模型" tone="ok" />
      </DeckGrid>

      <Toolbar className="gap-2">
        <div className="relative max-w-sm flex-1">
          <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="搜索 Session ID..."
            value={session}
            onChange={(e) => setSession(e.target.value)}
            className="h-8 pl-8"
          />
        </div>
        <Input
          placeholder="Model"
          className="h-8 w-48"
          value={model}
          onChange={(e) => setModel(e.target.value)}
        />
        <Select value={pickedTask} onValueChange={setPickedTask}>
          <SelectTrigger size="sm" className="w-56">
            <SelectValue placeholder="选择任务…" />
          </SelectTrigger>
          <SelectContent>
            {tasks.length === 0 ? (
              <SelectItem value="__none__" disabled>
                暂无任务记录
              </SelectItem>
            ) : (
              tasks.map((t) => (
                <SelectItem key={t.task_id} value={t.task_id}>
                  <span className="font-mono">#{t.task_id}</span>
                  <span className="ml-2 text-muted-foreground">（{t.count}）</span>
                </SelectItem>
              ))
            )}
          </SelectContent>
        </Select>
        <Button
          variant="destructive"
          size="sm"
          className="h-8"
          disabled={!pickedTask || deleting}
          title={pickedTask ? undefined : "先在上方选择任务"}
          onClick={() => setDeleteOpen(true)}
        >
          <Trash2Icon className="size-3.5" />
          删除任务对话
        </Button>
        <Select value={String(size)} onValueChange={(v) => setSize(Number(v))}>
          <SelectTrigger size="sm" className="w-28">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {PAGE_SIZES.map((n) => (
              <SelectItem key={n} value={String(n)}>
                {n} / 页
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {/* Recording on/off — off means no LLM calls are recorded */}
        <div className="flex items-center gap-2 border-border/60 border-l pl-2.5">
          <Switch
            id="llm-rec-toggle"
            size="sm"
            checked={recEnabled}
            onCheckedChange={toggleRecording}
            disabled={recBusy}
          />
          <label
            htmlFor="llm-rec-toggle"
            className={cn(
              "cursor-pointer text-xs font-medium select-none",
              recEnabled ? "text-foreground" : "text-muted-foreground",
            )}
          >
            {recEnabled ? "录制中" : "已关闭"}
          </label>
        </div>

        <div className="tech ml-auto flex items-center gap-2 text-[12px] text-muted-foreground tabular-nums">
          <span>
            {rangeStart}–{rangeEnd} / {total}
          </span>
          <Button
            variant="outline"
            size="icon"
            className="size-8"
            disabled={page <= 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
          >
            <ChevronLeftIcon />
          </Button>
          <span>
            {page + 1} / {totalPages}
          </span>
          <Button
            variant="outline"
            size="icon"
            className="size-8"
            disabled={page + 1 >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
          >
            <ChevronRightIcon />
          </Button>
        </div>
      </Toolbar>

      {/* History table + inline detail (Burp-style split) */}
      <div className="flex min-h-0 flex-1 flex-col gap-3">
        <Deck index="02" title="记录" hint={`${records.length} / ${total} 条`}>
          <div className="max-h-[calc(100vh-28rem)] min-h-[14rem] overflow-auto border border-border/65">
            <div className="min-w-[60rem]">
              <div
                className={cn(
                  "sticky top-0 z-10 grid items-center gap-3 border-border/60 border-b bg-card/60 px-3 py-1.5",
                  LLM_COLS,
                )}
              >
                <span className="mono-label text-[12px]">时间</span>
                <span className="mono-label text-[12px]">任务</span>
                <span className="mono-label text-[12px]">执行体</span>
                <span className="mono-label text-[12px]">配置</span>
                <span className="mono-label text-[12px]">模型</span>
                <span className="mono-label text-[12px]">耗时</span>
                <span className="mono-label text-[12px]">Token</span>
                <span className="mono-label text-[12px]">状态</span>
              </div>
              {loading && records.length === 0 ? (
                <div className="py-12 text-center">
                  <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
                </div>
              ) : records.length === 0 ? (
                <p className="py-12 text-center text-[13px] text-muted-foreground">暂无 LLM 调用记录</p>
              ) : (
                <div className="divide-y divide-border/40">
                  {records.map((rec) => (
                    <button
                      key={rec.id}
                      type="button"
                      onClick={() => setSelected(rec)}
                      className={cn(
                        "grid w-full items-center gap-3 px-3 py-2 text-left transition-colors",
                        "hover:bg-foreground/[0.035] focus-visible:ring-1 focus-visible:ring-ring focus-visible:outline-none",
                        selected?.id === rec.id && "bg-primary/[0.06]",
                        LLM_COLS,
                      )}
                    >
                      <span className="tech truncate text-[12.5px] text-muted-foreground tabular-nums">
                        {fmtTime(rec.ts)}
                      </span>
                      <span className="tech truncate text-[12.5px] text-muted-foreground">
                        {rec.task_id ? `#${rec.task_id}` : "-"}
                      </span>
                      <span className="tech truncate text-[12.5px] text-muted-foreground">{rec.worker || "-"}</span>
                      <span className="truncate text-[12.5px] text-muted-foreground">{rec.profile_name || "-"}</span>
                      <span className="truncate font-mono text-[13px]">{rec.model || "-"}</span>
                      <span
                        className="readout text-[12.5px]"
                        style={{ color: rec.latency_ms > 30000 ? "var(--signal-warn)" : undefined }}
                      >
                        {fmtLatency(rec.latency_ms)}
                      </span>
                      <span className="tech truncate text-[12.5px] text-muted-foreground tabular-nums">
                        {fmtTokens(rec.input_tokens)} / {fmtTokens(rec.output_tokens)}
                      </span>
                      <span className="flex items-center gap-1.5">
                        <span
                          className="size-1.5 shrink-0"
                          style={{ background: rec.status === "ok" ? "var(--signal-ok)" : "var(--signal-bad)" }}
                        />
                        <span
                          className="tech text-[12px]"
                          style={{ color: rec.status === "ok" ? "var(--signal-ok)" : "var(--signal-bad)" }}
                        >
                          {rec.status === "ok" ? "OK" : "Error"}
                        </span>
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        </Deck>

        {/* Inline detail panel */}
        {selected && (
          <div className="flex h-[42vh] min-h-[16rem] flex-col overflow-hidden border border-border/65">
            {/* Detail header */}
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-border/60 border-b px-3 py-2">
              <span className="index-num text-[12px]">#{selected.id}</span>
              <span className="tech text-[12px] text-muted-foreground">{selected.profile_name || "-"}</span>
              <span className="tech text-[12.5px]">{selected.model || "-"}</span>
              {selected.task_id && (
                <span className="tech text-[12px] text-muted-foreground">任务 #{selected.task_id}</span>
              )}
              <span className="tech text-[12px] text-muted-foreground tabular-nums">{fmtTime(selected.ts)}</span>
              <span
                className="readout text-[12.5px]"
                style={{ color: selected.latency_ms > 30000 ? "var(--signal-warn)" : undefined }}
              >
                {fmtLatency(selected.latency_ms)}
              </span>
              <Signal
                tone={selected.status === "ok" ? "ok" : "bad"}
                label={selected.status === "ok" ? "成功" : "失败"}
                pulse={false}
              />
              {/* 原文视图开关。旧记录没有原文，此时禁用而非静默回退，避免看着像
                  「原文与解析一致」。 */}
              <Button
                variant={showRaw ? "secondary" : "ghost"}
                size="sm"
                className="ml-auto h-7 shrink-0 text-xs"
                disabled={!hasRaw}
                title={hasRaw ? "查看与 provider 实际收发的 HTTP 原文" : "该记录录制于此功能上线前，无原文"}
                onClick={() => setRawView((v) => !v)}
              >
                原文
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="size-7 shrink-0"
                onClick={() => setSelected(null)}
              >
                <XIcon />
              </Button>
            </div>
            {/* Request / Response split：两块等宽正文，直接铺在底板上 */}
            <div className="grid min-h-0 flex-1 grid-cols-2 divide-x divide-border/50">
              <div className="flex min-h-0 min-w-0 flex-col">
                <div className="flex items-center gap-2 border-border/50 border-b py-1 pr-1.5 pl-3">
                  <span className="mono-label text-[12px]">Request{showRaw && " · 原文"}</span>
                  <CopyButton text={reqText || ""} />
                </div>
                <div className="min-h-0 flex-1 overflow-auto">
                  {detailLoading ? (
                    <div className="flex items-center gap-2 p-3 text-xs text-muted-foreground">
                      <Loader2Icon className="size-3.5 animate-spin" />
                      加载…
                    </div>
                  ) : (
                    <pre
                      className="min-h-full p-3 font-mono text-[13px] break-all whitespace-pre-wrap"
                      style={{ background: "color-mix(in oklch, var(--foreground) 4%, transparent)" }}
                    >
                      {reqText || "（空）"}
                    </pre>
                  )}
                </div>
              </div>
              <div className="flex min-h-0 min-w-0 flex-col">
                <div className="flex items-center gap-2 border-border/50 border-b py-1 pr-1.5 pl-3">
                  <span className="mono-label text-[12px]">Response{showRaw && " · 原文（SSE）"}</span>
                  <CopyButton text={respText || ""} />
                </div>
                <div className="min-h-0 flex-1 overflow-auto">
                  {detailLoading ? (
                    <div className="flex items-center gap-2 p-3 text-xs text-muted-foreground">
                      <Loader2Icon className="size-3.5 animate-spin" />
                      加载…
                    </div>
                  ) : (
                    <pre
                      className={cn(
                        "min-h-full p-3 font-mono text-[13px] break-all whitespace-pre-wrap",
                        selected.status !== "ok" && "text-[var(--signal-bad)]",
                      )}
                      style={{ background: "color-mix(in oklch, var(--foreground) 4%, transparent)" }}
                    >
                      {respText || "（空）"}
                    </pre>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除任务「{pickedTask}」的全部 LLM 对话？</AlertDialogTitle>
            <AlertDialogDescription>
              将永久删除该任务的所有 LLM 调用记录（含请求/响应原文），此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                confirmDelete();
              }}
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? "删除中…" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
