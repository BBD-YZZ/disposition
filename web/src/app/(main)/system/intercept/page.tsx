"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  BotIcon,
  ListFilterIcon,
  PencilIcon,
  PlusIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";

import { Deck, DeckCell, DeckGrid, PageHeader, Signal } from "@/components/instrument";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import type {
  InterceptAction,
  InterceptRule,
  InterceptRuleTestResult,
  JudgeConfig,
  JudgeDayUsage,
  JudgeUsage,
  LLMProfile,
  Tool,
} from "@/lib/types";

// fmtTokens 把 token 数压成紧凑写法(1.2k / 3.4M),用于审批用量统计。
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return String(n);
}

// JudgeSparkbars 用纯 div 画近 N 天每日消耗(输入+输出)的迷你柱图,免图表库依赖。
function JudgeSparkbars({ daily }: { daily: JudgeDayUsage[] }) {
  const max = Math.max(1, ...daily.map((d) => d.input_tokens + d.output_tokens));
  return (
    <div className="flex h-16 items-end gap-0.5">
      {daily.map((d) => {
        const total = d.input_tokens + d.output_tokens;
        const h = Math.max(2, Math.round((total / max) * 100));
        return (
          <div
            key={d.date}
            title={`${d.date} · ${d.calls} 次 · ${fmtTokens(total)} tokens`}
            className="min-w-[2px] flex-1 opacity-70 transition-opacity hover:opacity-100"
            style={{ height: `${h}%`, background: "var(--signal-trace)" }}
          />
        );
      })}
    </div>
  );
}

// ---- tool scope ----

// SDK tools are intentionally not seeded into the DB (they apply to every agent
// and have no per-agent binding). We hardcode them here so they still appear in
// the scope dialog.
function sdkTool(key: string, description: string): Tool {
  return { key, system: true, description, schema: {}, agents: [], enabled: true, kind: "builtin" };
}

const SDK_EXEC: Tool[] = [
  sdkTool("Bash",        "在 shell 中执行命令"),
  sdkTool("WebFetch",    "发起 HTTP/HTTPS 请求（含代理支持）"),
  sdkTool("web_search",  "网络搜索"),
  sdkTool("shell_open",  "开启持久 PTY 交互会话"),
  sdkTool("shell_send",  "向交互会话发送输入"),
  sdkTool("shell_read",  "读取交互会话输出"),
  sdkTool("shell_close", "关闭交互会话"),
  sdkTool("shell_list",  "列出所有交互会话"),
];

const SDK_WRITE: Tool[] = [
  sdkTool("Write",     "写入文件"),
  sdkTool("Edit",      "编辑文件（精确替换）"),
  sdkTool("MultiEdit", "批量编辑文件"),
];

const SDK_KEYS = new Set([...SDK_EXEC, ...SDK_WRITE].map((t) => t.key));

function groupTools(dbTools: Tool[]) {
  const sys: Tool[] = [], custom: Tool[] = [];
  for (const t of dbTools) {
    if (SDK_KEYS.has(t.key)) continue; // already covered by hardcoded groups
    if (t.system) sys.push(t);
    else          custom.push(t);
  }
  return [
    { label: "执行类",      tools: SDK_EXEC },
    { label: "写入/编辑类", tools: SDK_WRITE },
    { label: "系统工具",    tools: sys },
    { label: "自定义工具",  tools: custom },
  ].filter((g) => g.tools.length > 0);
}

// ---- form state ----

type RuleForm = {
  name: string;
  enabled: boolean;
  priority: number;
  match_target: "tool_name" | "tool_input";
  match_type: "string" | "regex";
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
};

const defaultForm = (): RuleForm => ({
  name: "",
  enabled: true,
  priority: 0,
  match_target: "tool_name",
  match_type: "string",
  pattern: "",
  action: "deny",
  message: "",
  timeout_enabled: true,
  timeout_seconds: 60,
  timeout_action: "deny",
});

// ---- small components ----

function ActionSignal({ action }: { action: InterceptAction }) {
  if (action === "allow") return <Signal tone="ok" label="允许" pulse={false} />;
  if (action === "deny") return <Signal tone="bad" label="禁止" pulse={false} />;
  return <Signal tone="warn" label="申请" pulse={false} />;
}

function Field({ label, hint, children }: { label: string; hint?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="grid gap-1.5 border-border/40 border-b py-2.5 sm:grid-cols-[104px_minmax(0,1fr)] sm:items-start sm:gap-4">
      <Label className="mono-label pt-1.5 text-[12px] leading-4">{label}</Label>
      <div className="min-w-0">
        {children}
        {hint && <div className="mt-1 text-[12px] text-muted-foreground">{hint}</div>}
      </div>
    </div>
  );
}

// ---- LLM fallback judge card ----

const FOLLOW_ACTIVE = "0"; // profile_id 0 = 跟随激活/默认配置

const defaultJudge = (): JudgeConfig => ({
  enabled: false,
  profile_id: 0,
  prompt: "",
  timeout_seconds: 15,
  fail_action: "ask",
  ask_timeout_seconds: 300,
  ask_timeout_action: "deny",
});

function JudgeCard() {
  const [cfg, setCfg] = React.useState<JudgeConfig>(defaultJudge());
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [usage, setUsage] = React.useState<JudgeUsage | null>(null);

  // 审批用量统计:失败不打断配置页,仅在开启时拉取。
  const loadUsage = React.useCallback(async () => {
    try {
      setUsage(await api.interceptJudgeUsage(30));
    } catch {
      // 忽略:统计不可用不应影响配置编辑
    }
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [j, ps] = await Promise.all([api.interceptGetJudgeConfig(), api.llmProfiles()]);
      setCfg(j);
      setProfiles(ps);
    } catch (e) {
      toast.error("加载模型兜底配置失败: " + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  // 开启后(含初次加载把开关读为 true 时)拉取审批用量统计。
  React.useEffect(() => {
    if (cfg.enabled) loadUsage();
  }, [cfg.enabled, loadUsage]);

  function patch(p: Partial<JudgeConfig>) {
    setCfg((c) => ({ ...c, ...p }));
  }

  async function save() {
    setSaving(true);
    try {
      await api.interceptSetJudgeConfig(cfg);
      toast.success("模型兜底配置已保存");
      await load(); // 回读:提示词若清空则回填内置模板
    } catch (e) {
      toast.error("保存失败: " + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function restorePrompt() {
    // 清空提示词并保存 → 服务端下次返回内置模板全文,回填到输入框。
    setSaving(true);
    try {
      await api.interceptSetJudgeConfig({ ...cfg, prompt: "" });
      const j = await api.interceptGetJudgeConfig();
      setCfg(j);
      toast.success("已恢复内置默认模板");
    } catch (e) {
      toast.error("恢复失败: " + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="flex flex-col gap-5">
      {/* 启用开关 */}
      <div className="flex flex-wrap items-center justify-between gap-3 border border-border/65 px-3.5 py-3">
        <div className="flex min-w-0 items-start gap-2.5">
          <BotIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium text-[13.5px]">模型兜底审批</span>
              <Signal tone={cfg.enabled ? "ok" : "warn"} label={cfg.enabled ? "已启用" : "未启用"} pulse={false} />
            </div>
            <p className="mt-1 text-[12.5px] text-muted-foreground">
              在拦截范围内、且没有任何拦截规则命中的命令，才由模型做语义判断（放行 / 转人工 / 拦截）
            </p>
          </div>
        </div>
        <Switch checked={cfg.enabled} disabled={loading} onCheckedChange={(v) => patch({ enabled: v })} />
      </div>

      {/* 审批 Token 用量统计(全局累计,独立于各模型配置) */}
      {cfg.enabled && usage && (
        <Deck
          index="03"
          title="审批 TOKEN 消耗"
          hint="worker=judge"
          actions={
            <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={loadUsage}>
              刷新
            </Button>
          }
        >
          <div className="flex flex-col gap-4">
            <p className="text-[12.5px] text-muted-foreground">
              模型兜底审批累计用量,单独计量(worker=judge),不与各模型配置的统计混在一起
            </p>
            <DeckGrid cols={3}>
              <DeckCell label="审批调用" value={usage.calls.toLocaleString()} tone="primary" />
              <DeckCell label="输入 Token" value={fmtTokens(usage.input_tokens)} tone="trace" />
              <DeckCell label="输出 Token" value={fmtTokens(usage.output_tokens)} tone="trace" />
              <DeckCell label="缓存读" value={fmtTokens(usage.cache_read_tokens)} tone="ok" />
              <DeckCell label="缓存写" value={fmtTokens(usage.cache_write_tokens)} tone="ok" />
              <DeckCell
                label="合计"
                value={fmtTokens(usage.input_tokens + usage.output_tokens)}
                tone="primary"
                hint="输入 + 输出"
              />
            </DeckGrid>
            {usage.daily.length > 0 && (
              <div className="flex flex-col gap-2">
                <span className="mono-label text-[12px]">近 30 天每日消耗(输入 + 输出)</span>
                <JudgeSparkbars daily={usage.daily} />
              </div>
            )}
          </div>
        </Deck>
      )}

      {cfg.enabled && (
        <div className="grid gap-5 lg:grid-cols-5">
          {/* 左:提示词编辑器(直接展开,主区域) */}
          <Deck
            index="04"
            title="审批提示词"
            hint="允许 / 询问 / 禁止"
            className="lg:col-span-3"
            actions={
              <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={restorePrompt} disabled={saving}>
                恢复默认模板
              </Button>
            }
          >
            <div className="flex flex-col gap-2">
              <p className="text-[12.5px] text-muted-foreground">模型据此判定 ALLOW / ASK / DENY，可直接编辑</p>
              <Textarea
                className="min-h-[22rem] flex-1 resize-none font-mono text-xs leading-relaxed"
                value={cfg.prompt}
                onChange={(e) => patch({ prompt: e.target.value })}
                placeholder="留空使用内置模板"
                spellCheck={false}
              />
              <p className="text-right text-[12.5px] text-muted-foreground">{cfg.prompt.length} 字</p>
            </div>
          </Deck>

          {/* 右:判定参数(设置栏) */}
          <Deck index="05" title="判定模型与策略" className="lg:col-span-2">
            <div className="flex flex-col">
              <Field label="审批模型">
                <Select value={String(cfg.profile_id || 0)} onValueChange={(v) => patch({ profile_id: Number(v) })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value={FOLLOW_ACTIVE}>跟随激活配置</SelectItem>
                    {profiles.map((p) => (
                      <SelectItem key={p.id} value={p.id}>
                        {p.name}（{p.model}）
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Field label="模型判定超时（秒）">
                <Input
                  type="number"
                  min={1}
                  value={cfg.timeout_seconds}
                  onChange={(e) => {
                    const n = parseInt(e.target.value, 10);
                    if (n > 0) patch({ timeout_seconds: n });
                  }}
                />
              </Field>
              <Field label="模型失败时（出错 / 超时 / 无法解析）">
                <Select value={cfg.fail_action} onValueChange={(v) => patch({ fail_action: v as JudgeConfig["fail_action"] })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="allow">放行</SelectItem>
                    <SelectItem value="ask">转人工审批</SelectItem>
                    <SelectItem value="deny">拦截</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            <div className="pt-4">
              <span className="mono-label text-[12px]">人工审批（模型判为「转人工」时）</span>
              <div className="mt-1 flex flex-col">
                <Field label="审批等待超时（秒）">
                  <Input
                    type="number"
                    min={5}
                    value={cfg.ask_timeout_seconds}
                    onChange={(e) => {
                      const n = parseInt(e.target.value, 10);
                      if (n > 0) patch({ ask_timeout_seconds: n });
                    }}
                  />
                </Field>
                <Field label="超时后默认动作">
                  <Select value={cfg.ask_timeout_action} onValueChange={(v) => patch({ ask_timeout_action: v as JudgeConfig["ask_timeout_action"] })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="deny">拦截</SelectItem>
                      <SelectItem value="allow">放行</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </div>
            </div>
          </Deck>
        </div>
      )}

      <div className="flex justify-end">
        <Button size="sm" onClick={save} disabled={saving || loading}>
          {saving ? "保存中…" : "保存配置"}
        </Button>
      </div>
    </div>
  );
}

// ---- page ----

export default function InterceptPage() {
  const [rules, setRules]     = React.useState<InterceptRule[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen]       = React.useState(false);
  const [editing, setEditing] = React.useState<InterceptRule | null>(null);
  const [form, setForm]       = React.useState<RuleForm>(defaultForm());
  const [saving, setSaving]   = React.useState(false);
  const [regexErr, setRegexErr] = React.useState("");
  const [regexWarn, setRegexWarn] = React.useState(false); // true = JS 无法解析但可能是合法 Go 语法

  // ---- tool scope dialog ----
  const [scopeOpen, setScopeOpen]       = React.useState(false);
  const [allTools, setAllTools]         = React.useState<Tool[]>([]);
  const [enabledTools, setEnabledTools] = React.useState<Set<string>>(new Set());
  const [scopeLoading, setScopeLoading] = React.useState(false);
  const [scopeSaving, setScopeSaving]   = React.useState(false);
  const [scopeTools, setScopeTools]     = React.useState<string[]>([]); // 页头信息条:当前进入拦截的工具

  // ---- rule test-match dialog（只做规则匹配，不执行工具/不写审批） ----
  const [testOpen, setTestOpen]         = React.useState(false);
  const [testTool, setTestTool]         = React.useState("Bash");
  const [testInput, setTestInput]       = React.useState('{"command":"curl https://www.gov.cn/"}');
  const [testBusy, setTestBusy]         = React.useState(false);
  const [testResult, setTestResult]     = React.useState<InterceptRuleTestResult | null>(null);

  // ---- data ----

  const loadScope = React.useCallback(async () => {
    try {
      const cfg = await api.interceptGetToolConfig();
      setScopeTools(cfg.enabled_tools);
    } catch {
      // 信息条非关键,失败静默
    }
  }, []);

  const load = React.useCallback(async () => {
    try {
      const r = await api.interceptRules();
      setRules(r);
    } catch {
      toast.error("加载拦截规则失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => { load(); loadScope(); }, [load, loadScope]);

  React.useEffect(() => {
    if (form.match_type !== "regex" || !form.pattern) { setRegexErr(""); setRegexWarn(false); return; }
    try {
      new RegExp(form.pattern);
      setRegexErr("");
      setRegexWarn(false);
    } catch {
      // JS RegExp 不支持 Go RE2 扩展语法（如 (?i) 内联 flag）。
      // 这里只是预览校验失败，不代表 Go 端无效；交给服务端最终验证。
      setRegexErr("");
      setRegexWarn(true);
    }
  }, [form.pattern, form.match_type]);

  // ---- rule handlers ----

  function set(patch: Partial<RuleForm>) { setForm(f => ({ ...f, ...patch })); }

  function openNew() {
    setEditing(null);
    setForm(defaultForm());
    setRegexErr("");
    setOpen(true);
  }

  function openEdit(rule: InterceptRule) {
    setEditing(rule);
    setForm({
      name: rule.name, enabled: rule.enabled, priority: rule.priority,
      match_target: rule.match_target, match_type: rule.match_type,
      pattern: rule.pattern, action: rule.action, message: rule.message,
      timeout_enabled: rule.timeout_enabled, timeout_seconds: rule.timeout_seconds,
      timeout_action: rule.timeout_action,
    });
    setRegexErr("");
    setOpen(true);
  }

  async function handleSave() {
    if (!form.name.trim())    { toast.error("名称不能为空"); return; }
    if (!form.pattern.trim()) { toast.error("模式不能为空"); return; }
    if (regexErr)             { toast.error("正则表达式语法无效"); return; }
    setSaving(true);
    try {
      if (editing) {
        await api.updateInterceptRule(editing.id, form);
        toast.success("规则已更新");
      } else {
        await api.createInterceptRule(form);
        toast.success("规则已创建");
      }
      setOpen(false);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete(id: number) {
    try {
      await api.deleteInterceptRule(id);
      toast.success("规则已删除");
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleToggle(rule: InterceptRule) {
    try {
      await api.toggleInterceptRule(rule.id, !rule.enabled);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  // ---- scope handlers ----

  async function openScope() {
    setScopeOpen(true);
    setScopeLoading(true);
    try {
      const [tools, cfg] = await Promise.all([api.tools(), api.interceptGetToolConfig()]);
      setAllTools(tools);
      setEnabledTools(new Set(cfg.enabled_tools));
    } catch (e) {
      toast.error("加载失败: " + (e as Error).message);
    } finally {
      setScopeLoading(false);
    }
  }

  function toggleTool(key: string, val: boolean) {
    setEnabledTools(prev => {
      const next = new Set(prev);
      if (val) next.add(key); else next.delete(key);
      return next;
    });
  }

  async function saveScope() {
    setScopeSaving(true);
    try {
      await api.interceptSetToolConfig([...enabledTools]);
      toast.success("拦截范围已保存");
      setScopeTools([...enabledTools]);
      setScopeOpen(false);
    } catch (e) {
      toast.error("保存失败: " + (e as Error).message);
    } finally {
      setScopeSaving(false);
    }
  }

  const toolGroups = React.useMemo(() => groupTools(allTools), [allTools]);

  async function runTestMatch() {
    if (testBusy) return;
    const name = testTool.trim();
    if (!name) {
      toast.error("请填写工具名 tool_name");
      return;
    }
    let payload: unknown = {};
    const raw = testInput.trim();
    if (raw) {
      try {
        payload = JSON.parse(raw);
      } catch {
        payload = raw; // 非 JSON 文本按字符串提交，后端同样支持
      }
    }
    setTestBusy(true);
    try {
      const r = await api.interceptTestRule({ tool_name: name, tool_input: payload });
      setTestResult(r);
    } catch (e) {
      toast.error("试匹配失败：" + (e as Error).message);
    } finally {
      setTestBusy(false);
    }
  }

  const enabledCount = rules.filter((r) => r.enabled).length;
  const denyCount = rules.filter((r) => r.action === "deny").length;
  const askCount = rules.filter((r) => r.action === "ask").length;
  const allowCount = rules.filter((r) => r.action === "allow").length;

  // ---- render ----

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <PageHeader
        index="14"
        channel="INTERCEPT / RULES"
        title="命令拦截"
        subtitle="工具执行前先按拦截规则匹配；未命中的命令可交由模型兜底判定"
        meta={
          <>
            <Signal
              tone={scopeTools.length ? "ok" : "warn"}
              label={scopeTools.length ? `覆盖 ${scopeTools.length} 个工具` : "未覆盖工具"}
              pulse={false}
            />
            <span className="tech text-[12px] text-muted-foreground">{rules.length} 条规则</span>
          </>
        }
        actions={
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              className="shrink-0"
              onClick={() => {
                setTestResult(null);
                setTestOpen(true);
              }}
            >
              <ShieldAlertIcon className="size-4" />
              试匹配
            </Button>
            <Button onClick={openNew} size="sm" className="shrink-0">
              <PlusIcon className="size-4" />
              新建规则
            </Button>
          </div>
        }
      />

      <DeckGrid cols={4}>
        <DeckCell label="总数" value={rules.length} unit="条" hint="全部拦截规则" tone="primary" />
        <DeckCell
          label="已启用"
          value={enabledCount}
          unit="条"
          hint={rules.length - enabledCount ? `${rules.length - enabledCount} 条停用` : "全部启用"}
          tone="ok"
        />
        <DeckCell label="动作分布" value={`${denyCount}/${askCount}/${allowCount}`} hint="禁止 / 申请 / 允许" tone="trace" />
        <DeckCell
          label="作用范围"
          value={scopeTools.length}
          unit="个工具"
          hint={scopeTools.length ? "进入拦截的工具" : "未启用任何工具"}
          tone={scopeTools.length ? "ok" : "warn"}
        />
      </DeckGrid>

      {/* ---- 拦截范围信息条（规则匹配与模型兜底共用：不在范围内的工具两者都不介入）---- */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-border/60 border-b pb-3">
        <div className="flex min-w-0 items-center gap-2">
          <ListFilterIcon className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="mono-label shrink-0 text-[12px]">拦截范围</span>
          {scopeTools.length === 0 ? (
            <>
              <Signal tone="warn" label="未覆盖工具" pulse={false} />
              <span className="text-[12.5px]" style={{ color: "var(--signal-warn)" }}>
                未启用任何工具 — 拦截规则与模型兜底均不会生效
              </span>
            </>
          ) : (
            <>
              <span className="tech shrink-0 text-[12px] text-muted-foreground">{scopeTools.length} 个工具</span>
              <span className="tech truncate text-[12px] text-muted-foreground/80" title={scopeTools.join("、")}>
                {scopeTools.join("、")}
              </span>
            </>
          )}
        </div>
        <Button variant="ghost" size="sm" className="shrink-0" onClick={openScope}>
          <ListFilterIcon className="size-4" />
          调整范围
        </Button>
      </div>

      <Tabs defaultValue="rules" className="flex-1">
        <TabsList>
          <TabsTrigger value="rules">拦截规则</TabsTrigger>
          <TabsTrigger value="judge">判定模型</TabsTrigger>
        </TabsList>

        {/* ---- tab: 拦截规则 ---- */}
        <TabsContent value="rules" className="mt-4 flex flex-col gap-4">
          <Deck index="02" title="规则清单" hint={`${rules.length} 条`}>
            <div className="flex flex-col gap-3">
              <p className="text-[12.5px] text-muted-foreground">
                按优先级（数字越大越先）逐条匹配，首条命中的规则生效
              </p>
              {loading ? (
                <p className="tech border border-border/65 py-10 text-center text-[12.5px] text-muted-foreground">
                  加载中…
                </p>
              ) : rules.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-3 border border-border/65 py-14 text-center">
                  <ShieldAlertIcon className="size-6 text-muted-foreground/40" />
                  <p className="tech text-[12.5px] text-muted-foreground">（暂无规则）</p>
                  <Button size="sm" variant="outline" onClick={openNew}>
                    <PlusIcon className="size-4" />
                    新建第一条规则
                  </Button>
                </div>
              ) : (
                <div className="divide-y divide-border/50 border border-border/65">
                  <div className="hidden items-center gap-3 border-border/60 border-b px-3 py-2 lg:flex">
                    <span className="mono-label w-12 text-[12px]">优先级</span>
                    <span className="mono-label min-w-0 flex-1 text-[12px]">规则 / 模式</span>
                    <span className="mono-label w-20 text-[12px]">动作</span>
                    <span className="mono-label w-32 text-[12px]">状态</span>
                    <span className="mono-label w-16 text-right text-[12px]">操作</span>
                  </div>
                  {rules.map((rule) => (
                    <div
                      key={rule.id}
                      className={cn(
                        "flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-2.5 transition-colors hover:bg-foreground/[0.03]",
                        !rule.enabled && "opacity-55",
                      )}
                    >
                      <span className="readout w-12 text-[12.5px]">{rule.priority}</span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[13.5px] font-medium">{rule.name}</span>
                        <span className="flex min-w-0 items-center gap-2">
                          <code className="min-w-0 truncate font-mono text-[12.5px] text-muted-foreground">
                            {rule.pattern}
                          </code>
                          <span className="tech shrink-0 text-[11.5px] text-muted-foreground/80">
                            {rule.match_target === "tool_name" ? "工具名" : "输入内容"} ·{" "}
                            {rule.match_type === "regex" ? "正则" : "字符串"}
                          </span>
                        </span>
                      </span>
                      <span className="w-20">
                        <ActionSignal action={rule.action} />
                      </span>
                      <span className="flex w-32 items-center gap-2">
                        <Switch checked={rule.enabled} onCheckedChange={() => handleToggle(rule)} />
                        <Signal tone={rule.enabled ? "ok" : "warn"} label={rule.enabled ? "启用" : "关闭"} pulse={false} />
                      </span>
                      <span className="ml-auto flex w-16 items-center justify-end gap-0.5">
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7 text-muted-foreground/70 hover:text-foreground"
                          onClick={() => openEdit(rule)}
                        >
                          <PencilIcon className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7 text-muted-foreground/70 hover:text-destructive"
                          onClick={() => handleDelete(rule.id)}
                        >
                          <Trash2Icon className="h-3.5 w-3.5" />
                        </Button>
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Deck>
        </TabsContent>

        {/* ---- tab: 模型配置 ---- */}
        <TabsContent value="judge" className="mt-4">
          <JudgeCard />
        </TabsContent>
      </Tabs>

      {/* ---- editor sheet ---- */}
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? "编辑规则" : "新建规则"}</SheetTitle>
            <SheetDescription className="text-xs">
              优先级越大越先匹配；首条命中规则生效，后续跳过
            </SheetDescription>
          </SheetHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-2">
            <Field label="名称">
              <Input
                placeholder="给规则起个名字"
                value={form.name}
                onChange={(e) => set({ name: e.target.value })}
              />
            </Field>

            <Field label="优先级（数字越大越先匹配）">
              <Input
                type="number"
                value={form.priority}
                onChange={(e) => set({ priority: parseInt(e.target.value) || 0 })}
              />
            </Field>

            <Field label="匹配目标">
              <Select
                value={form.match_target}
                onValueChange={(v) => set({ match_target: v as RuleForm["match_target"] })}
              >
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="tool_name">工具名（tool_name）</SelectItem>
                  <SelectItem value="tool_input">输入内容（tool_input JSON）</SelectItem>
                </SelectContent>
              </Select>
            </Field>

            <Field label="匹配类型">
              <Select
                value={form.match_type}
                onValueChange={(v) => set({ match_type: v as RuleForm["match_type"] })}
              >
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="string">字符串包含</SelectItem>
                  <SelectItem value="regex">正则表达式</SelectItem>
                </SelectContent>
              </Select>
            </Field>

            <Field label="模式">
              <Input
                placeholder={form.match_type === "regex" ? "^Bash$" : "rm -rf"}
                value={form.pattern}
                onChange={(e) => set({ pattern: e.target.value })}
                className={regexErr ? "border-destructive focus-visible:ring-destructive" : ""}
              />
              {regexErr && (
                <p className="text-xs text-destructive mt-1">{regexErr}</p>
              )}
              {regexWarn && (
                <p className="mt-1 text-[12.5px]" style={{ color: "var(--signal-warn)" }}>
                  包含 Go RE2 扩展语法（如 <code className="font-mono">(?i)</code>），浏览器无法预览，提交后由服务端验证
                </p>
              )}
            </Field>

            <Field label="拦截策略">
              <Select
                value={form.action}
                onValueChange={(v) => set({ action: v as InterceptAction })}
              >
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="allow">允许 — 直接放行，跳过后续规则</SelectItem>
                  <SelectItem value="deny">禁止 — 阻断，返回拒绝消息给模型</SelectItem>
                  <SelectItem value="ask">向用户申请 — 等待审批</SelectItem>
                </SelectContent>
              </Select>
            </Field>

            {form.action !== "allow" && (
              <Field label={form.action === "deny" ? "拒绝消息（返回给模型）" : "审批说明（可选）"}>
                <Textarea
                  placeholder={form.action === "deny" ? "操作被安全策略阻止" : ""}
                  value={form.message}
                  onChange={(e) => set({ message: e.target.value })}
                  rows={2}
                  className="resize-none"
                />
              </Field>
            )}

            {form.action === "ask" && (
              <>
                <div className="flex items-center justify-between gap-3 border-border/40 border-b py-2.5">
                  <div>
                    <p className="text-[13px] font-medium">启用审批超时</p>
                    <p className="mt-0.5 text-[12px] text-muted-foreground">超时后自动处置，不再等待</p>
                  </div>
                  <Switch
                    checked={form.timeout_enabled}
                    onCheckedChange={(v) => set({ timeout_enabled: v })}
                  />
                </div>
                {form.timeout_enabled && (
                  <div className="flex flex-col">
                    <Field label="超时时间（秒）">
                      <Input
                        type="number"
                        min={5}
                        value={form.timeout_seconds}
                        onChange={(e) => {
                          const n = parseInt(e.target.value, 10);
                          if (n > 0) set({ timeout_seconds: n });
                        }}
                      />
                    </Field>
                    <Field label="超时动作">
                      <Select
                        value={form.timeout_action}
                        onValueChange={(v) => set({ timeout_action: v as "deny" | "allow" })}
                      >
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="deny">自动拒绝</SelectItem>
                          <SelectItem value="allow">自动允许</SelectItem>
                        </SelectContent>
                      </Select>
                    </Field>
                  </div>
                )}
              </>
            )}

            <div className="flex items-center gap-3 py-3">
              <Switch
                id="rule-enabled"
                checked={form.enabled}
                onCheckedChange={(v) => set({ enabled: v })}
              />
              <Label htmlFor="rule-enabled" className="cursor-pointer">启用此规则</Label>
            </div>
          </div>

          <SheetFooter className="border-t px-6 py-4 flex-row justify-end gap-2">
            <Button variant="outline" onClick={() => setOpen(false)}>取消</Button>
            <Button onClick={handleSave} disabled={saving || !!regexErr}>
              {saving ? "保存中…" : "保存"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      {/* ---- scope dialog ---- */}
      <Dialog open={scopeOpen} onOpenChange={setScopeOpen}>
        <DialogContent className="sm:max-w-lg flex flex-col overflow-hidden p-0 gap-0" style={{ maxHeight: "min(80vh, 560px)" }}>
          <DialogHeader className="shrink-0 border-b px-6 py-4">
            <DialogTitle className="flex items-center gap-2">
              <ListFilterIcon className="h-4 w-4" />
              拦截范围
            </DialogTitle>
            <DialogDescription className="text-xs">
              只有启用拦截的工具才会进入规则匹配；其余工具直接放行
            </DialogDescription>
          </DialogHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-4 space-y-5">
            {scopeLoading ? (
              <p className="text-sm text-muted-foreground py-4">加载中…</p>
            ) : (
              toolGroups.map((group, gi) => (
                <div key={group.label}>
                  {gi > 0 && <Separator className="mb-5" />}
                  <p className="mono-label mb-2 text-[12px]">
                    {group.label}
                  </p>
                  <div className="space-y-0.5">
                    {group.tools.map((t) => (
                      <div key={t.key} className="flex items-center gap-3 px-2 py-1.5 hover:bg-foreground/[0.03]">
                        <Switch
                          id={`scope-${t.key}`}
                          checked={enabledTools.has(t.key)}
                          onCheckedChange={(v) => toggleTool(t.key, v)}
                        />
                        <label htmlFor={`scope-${t.key}`} className="flex-1 min-w-0 cursor-pointer">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-sm">{t.key}</span>
                            {(t.kind && t.kind !== "builtin") && (
                              <Badge variant="outline" className="px-1 py-0 text-[12px]">{t.kind}</Badge>
                            )}
                          </div>
                          {t.description && (
                            <p className="text-[12.5px] text-muted-foreground line-clamp-1">{t.description}</p>
                          )}
                        </label>
                      </div>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="shrink-0 border-t px-6 py-3 flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => setScopeOpen(false)}>取消</Button>
            <Button size="sm" onClick={saveScope} disabled={scopeSaving || scopeLoading}>
              {scopeSaving ? "保存中…" : "保存"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* ---- rule test-match dialog ---- */}
      <Dialog open={testOpen} onOpenChange={setTestOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldAlertIcon className="h-4 w-4" />
              拦截规则试匹配
            </DialogTitle>
            <DialogDescription className="text-xs">
              使用与真实工具调用相同的 Match 逻辑（含 JSON 转义还原、键/值、多轮百分号解码候选），但不执行工具、不写审批或审计记录，也不触发模型兜底判定。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid gap-1.5">
              <Label className="text-xs">工具名 tool_name</Label>
              <Input value={testTool} onChange={(e) => setTestTool(e.target.value)} placeholder="例如 Bash / WebFetch" />
            </div>
            <div className="grid gap-1.5">
              <Label className="text-xs">工具输入 tool_input（JSON 对象或任意文本）</Label>
              <Textarea
                rows={4}
                className="font-mono text-[12px]"
                value={testInput}
                onChange={(e) => setTestInput(e.target.value)}
                placeholder='{"command":"curl https://example.com"}'
              />
            </div>
            <Button size="sm" onClick={() => void runTestMatch()} disabled={testBusy}>
              {testBusy ? "匹配中…" : "开始试匹配"}
            </Button>
            {testResult && (
              <div className="space-y-1.5 rounded-md border border-border/70 p-3 text-[12.5px]">
                <div className="flex flex-wrap items-center gap-2">
                  <Signal
                    tone={
                      testResult.matched
                        ? testResult.decision?.action === "deny"
                          ? "bad"
                          : testResult.decision?.action === "ask"
                            ? "warn"
                            : "ok"
                        : "ok"
                    }
                    label={testResult.matched ? "已命中规则" : "未命中规则"}
                    pulse={false}
                  />
                  <span className="tech text-[12px] text-muted-foreground">tool: {testResult.tool_name}</span>
                </div>
                {testResult.matched && testResult.decision && (
                  <div className="space-y-1">
                    <div>
                      规则：<span className="font-medium">{testResult.decision.rule_name || "未命名规则"}</span>
                      （ID {testResult.decision.rule_id ?? "-"}）
                    </div>
                    <div>
                      动作：<span className="font-medium">{testResult.decision.action}</span>
                      {testResult.decision.timeout_enabled
                        ? ` · 超时 ${testResult.decision.timeout_seconds}s 后 ${testResult.decision.timeout_action}`
                        : ""}
                    </div>
                    {testResult.decision.message && (
                      <div className="whitespace-pre-wrap break-words text-muted-foreground">
                        说明：{testResult.decision.message}
                      </div>
                    )}
                  </div>
                )}
                {!testResult.matched && (
                  <p className="text-muted-foreground">
                    没有启用中的规则命中该调用；真实调用会继续进入模型兜底判定（若已启用）。
                  </p>
                )}
              </div>
            )}
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => setTestOpen(false)}>
              关闭
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
