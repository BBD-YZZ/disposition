"use client";

import * as React from "react";

import { BarChart3Icon, ChevronLeftIcon, ChevronRightIcon, Loader2Icon, SearchIcon } from "lucide-react";

import { Deck, DeckCell, DeckGrid, PageHeader, Signal, Toolbar } from "@/components/instrument";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import type { CommandRecord, ToolStat } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

// toolInput renders a tool's raw input for display. Most tools carry one primary
// string argument (bash command, curl input, python code); show that bare string
// instead of the JSON envelope, which repeats keys on every row.
const PRIMARY_INPUT_KEYS = ["command", "input", "cmd", "code", "query", "url", "path"];
function toolInput(raw: string): string {
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj === "object") {
      for (const key of PRIMARY_INPUT_KEYS) {
        const value = (obj as Record<string, unknown>)[key];
        if (typeof value === "string" && value.trim()) return value;
      }
    }
    return JSON.stringify(obj);
  } catch {
    /* not JSON */
  }
  return raw;
}

// truncate clips a string to maxLen characters.
function truncate(s: string, maxLen: number): string {
  const first = s.split("\n")[0]; // single-line preview
  if (first.length <= maxLen) return first;
  return first.slice(0, maxLen) + "…";
}

const PAGE_SIZES = [25, 50, 100];
const CMD_MAX_LEN = 80;
// 母板表格：表头与数据行共用一份列宽（时间 / 任务 / worker / 工具 / 输入 / 状态）。
const CMD_COLS = "grid-cols-[7.25rem_4rem_5rem_6.75rem_minmax(0,1fr)_4.25rem]";

export default function CommandsPage() {
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [query, setQuery] = React.useState("");
  const [queryQ, setQueryQ] = React.useState("");
  const [taskFilter, setTaskFilter] = React.useState("");

  const [commands, setCommands] = React.useState<CommandRecord[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);

  // 各工具调用次数。弹窗打开时才拉取（多一次聚合查询，不必每次翻页都付）。
  const [statsOpen, setStatsOpen] = React.useState(false);
  const [stats, setStats] = React.useState<ToolStat[]>([]);
  const [statsLoading, setStatsLoading] = React.useState(false);

  // Selected execution is rendered in a right-side detail sheet.
  const [selected, setSelected] = React.useState<CommandRecord | null>(null);

  // Debounce search input.
  React.useEffect(() => {
    const t = setTimeout(() => setQueryQ(query.trim()), 300);
    return () => clearTimeout(t);
  }, [query]);

  // Reset page on filter change.
  // biome-ignore lint/correctness/useExhaustiveDependencies: every filter change intentionally resets pagination.
  React.useEffect(() => {
    setPage(0);
  }, [queryQ, taskFilter, size]);

  // Load data.
  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .commands({ task: taskFilter || undefined, q: queryQ || undefined, page, size })
      .then((r) => {
        if (!alive) return;
        setCommands(r.commands ?? []);
        setTotal(r.total ?? 0);
      })
      .catch(() => {
        if (!alive) return;
        setCommands([]);
        setTotal(0);
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [page, size, queryQ, taskFilter]);

  // 统计跟随筛选条件走，和表格描述的是同一批记录（但不分页）。
  React.useEffect(() => {
    if (!statsOpen) return;
    let alive = true;
    setStatsLoading(true);
    api
      .commandStats({ task: taskFilter || undefined, q: queryQ || undefined })
      .then((r) => alive && setStats(r.stats ?? []))
      .catch(() => alive && setStats([]))
      .finally(() => alive && setStatsLoading(false));
    return () => {
      alive = false;
    };
  }, [statsOpen, queryQ, taskFilter]);

  const statsTotal = stats.reduce((n, s) => n + s.total, 0);
  const statsErrors = stats.reduce((n, s) => n + s.errors, 0);
  const statsMax = stats.reduce((n, s) => Math.max(n, s.total), 0);
  const totalPages = Math.max(1, Math.ceil(total / size));
  const rangeStart = total === 0 ? 0 : page * size + 1;
  const rangeEnd = page * size + commands.length;

  const pageOk = commands.filter((c) => !c.is_error).length;
  const pageFail = commands.length - pageOk;
  const filtered = !!(taskFilter || queryQ);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <PageHeader
        index="20"
        channel="TOOLS / EXEC"
        title="工具执行"
        subtitle="每一次工具调用的输入、输出与结果，按任务与 Worker 追溯"
        meta={
          <>
            <Signal tone="ok" label="实时执行" pulse={false} />
            <span className="tech text-[12px] text-muted-foreground tabular-nums">共 {total} 条</span>
          </>
        }
      />

      <DeckGrid cols={3}>
        <DeckCell
          label="总数"
          value={total}
          unit="条"
          hint={filtered ? "当前筛选条件下的执行记录" : "全部工具执行记录"}
          tone="primary"
        />
        <DeckCell label="成功" value={pageOk} unit="条" hint={`本页 ${commands.length} 条中成功`} tone="ok" />
        <DeckCell
          label="失败"
          value={pageFail}
          unit="条"
          hint={pageFail ? "本页存在失败执行" : "本页无失败"}
          tone={pageFail ? "bad" : "ok"}
        />
      </DeckGrid>

      <Toolbar className="gap-2">
        <div className="relative max-w-sm flex-1">
          <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="搜索工具 / 参数..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="h-8 pl-8"
          />
        </div>
        <Input
          placeholder="任务 ID"
          className="h-8 w-28"
          value={taskFilter}
          onChange={(e) => setTaskFilter(e.target.value.replace(/\D/g, ""))}
        />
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

        <Button variant="outline" size="sm" className="h-8" onClick={() => setStatsOpen(true)}>
          <BarChart3Icon className="size-4" />
          统计
        </Button>

        <div className="ml-auto flex items-center gap-2 tech text-[12px] text-muted-foreground tabular-nums">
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

      {/* 执行记录母板：全宽表格，表头只留发丝线，没有逐行外框 */}
      <Deck index="02" title="执行记录" hint={`${commands.length} / ${total} 条`}>
        <div className="max-h-[calc(100vh-26rem)] min-h-[16rem] overflow-auto border border-border/65">
          <div className="min-w-[48rem]">
            <div
              className={cn(
                "sticky top-0 z-10 grid items-center gap-3 border-border/60 border-b bg-card/60 px-3 py-1.5",
                CMD_COLS,
              )}
            >
              <span className="mono-label text-[12px]">时间</span>
              <span className="mono-label text-[12px]">任务</span>
              <span className="mono-label text-[12px]">执行体</span>
              <span className="mono-label text-[12px]">工具</span>
              <span className="mono-label text-[12px]">输入</span>
              <span className="mono-label text-[12px]">状态</span>
            </div>
            {loading && commands.length === 0 ? (
              <div className="py-12 text-center">
                <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
              </div>
            ) : commands.length === 0 ? (
              <p className="py-12 text-center text-[13px] text-muted-foreground">暂无工具执行记录</p>
            ) : (
              <div className="divide-y divide-border/40">
                {commands.map((cmd) => (
                  <button
                    key={cmd.id}
                    type="button"
                    onClick={() => setSelected(cmd)}
                    className={cn(
                      "grid w-full items-center gap-3 px-3 py-2 text-left transition-colors",
                      "hover:bg-foreground/[0.035] focus-visible:ring-1 focus-visible:ring-ring focus-visible:outline-none",
                      selected?.id === cmd.id && "bg-primary/[0.06]",
                      CMD_COLS,
                    )}
                  >
                    <span className="tech truncate text-[12.5px] text-muted-foreground tabular-nums">
                      {fmtTime(cmd.created_at)}
                    </span>
                    <span className="tech truncate text-[12.5px] text-muted-foreground">#{cmd.exploration_id}</span>
                    <span className="tech truncate text-[12.5px] text-muted-foreground">{cmd.worker || "-"}</span>
                    <span className="truncate font-mono text-[13px]">{cmd.tool || "-"}</span>
                    <code className="min-w-0 truncate font-mono text-[12.5px] text-muted-foreground/85">
                      {truncate(toolInput(cmd.command).replace(/\s+/g, " "), CMD_MAX_LEN)}
                    </code>
                    <span className="flex items-center gap-1.5">
                      <span
                        className="size-1.5 shrink-0"
                        style={{ background: cmd.is_error ? "var(--signal-bad)" : "var(--signal-ok)" }}
                      />
                      <span
                        className="tech text-[12px]"
                        style={{ color: cmd.is_error ? "var(--signal-bad)" : "var(--signal-ok)" }}
                      >
                        {cmd.is_error ? "失败" : "成功"}
                      </span>
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </Deck>

      {/* 工具调用统计：与表格同一批记录（同筛选、不分页） */}
      <Dialog open={statsOpen} onOpenChange={setStatsOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>工具调用统计</DialogTitle>
            <DialogDescription>
              {taskFilter || queryQ ? "当前筛选条件下的全部记录" : "全部工具执行记录"}
              {stats.length > 0 && (
                <>
                  {" · "}
                  <span className="tabular-nums">{stats.length}</span> 个工具 ·{" "}
                  <span className="tabular-nums">{statsTotal}</span> 次调用
                  {statsErrors > 0 && (
                    <>
                      {" · 失败 "}
                      <span className="tabular-nums text-[var(--signal-bad)]">{statsErrors}</span>
                    </>
                  )}
                </>
              )}
            </DialogDescription>
          </DialogHeader>

          {statsLoading && stats.length === 0 ? (
            <div className="py-10 text-center">
              <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
            </div>
          ) : stats.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">暂无统计数据</div>
          ) : (
            <div className="-mr-2 max-h-[55vh] space-y-1 overflow-auto pr-2">
              {stats.map((s) => (
                <div key={s.tool} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-md p-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-mono text-xs font-medium">{s.tool}</span>
                      {s.errors > 0 && (
                        <span className="text-[12.5px] tabular-nums text-[var(--signal-bad)]">失败 {s.errors}</span>
                      )}
                    </div>
                    <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full rounded-full bg-primary"
                        style={{ width: `${statsMax > 0 ? (s.total / statsMax) * 100 : 0}%` }}
                      />
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-xs font-semibold tabular-nums">{s.total}</div>
                    <div className="text-[12.5px] tabular-nums text-muted-foreground">
                      {statsTotal > 0 ? ((s.total / statsTotal) * 100).toFixed(1) : "0.0"}%
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}>
        <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[46rem]! sm:max-w-[46rem]!">
          {selected && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="pr-8">工具执行详情</SheetTitle>
                <SheetDescription>{fmtTime(selected.created_at)}</SheetDescription>
                <div className="flex flex-wrap items-center gap-2 pt-2">
                  <Badge variant="outline" className="text-xs font-mono">
                    #{selected.exploration_id}
                  </Badge>
                  <Badge variant="outline" className="text-xs font-mono">
                    {selected.worker || "-"}
                  </Badge>
                  <Badge variant="secondary" className="text-xs font-mono">
                    {selected.tool || "-"}
                  </Badge>
                  {selected.is_error ? (
                    <Badge variant="destructive" className="text-xs">
                      失败
                    </Badge>
                  ) : (
                    <Badge variant="secondary" className="text-xs text-[var(--signal-ok)]">
                      成功
                    </Badge>
                  )}
                </div>
              </SheetHeader>
              <div className="grid min-h-0 flex-1 grid-rows-2 divide-y">
                <div className="flex min-h-0 min-w-0 flex-col">
                  <div className="border-b px-5 py-2 text-xs font-medium text-muted-foreground">输入 Input</div>
                  <div className="min-h-0 flex-1 overflow-auto">
                    <pre className="p-5 font-mono text-xs break-all whitespace-pre-wrap">
                      {toolInput(selected.command)}
                    </pre>
                  </div>
                </div>
                <div className="flex min-h-0 min-w-0 flex-col">
                  <div className="border-b px-5 py-2 text-xs font-medium text-muted-foreground">输出 Output</div>
                  <div className="min-h-0 flex-1 overflow-auto">
                    <pre
                      className={cn(
                        "p-5 font-mono text-xs break-all whitespace-pre-wrap",
                        selected.is_error && "text-[var(--signal-bad)]",
                      )}
                    >
                      {selected.output || "（空）"}
                    </pre>
                  </div>
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
