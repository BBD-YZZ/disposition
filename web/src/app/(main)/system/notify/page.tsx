"use client";

import * as React from "react";

import { PlusIcon, SendIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  Deck,
  DeckCell,
  DeckGrid,
  PageHeader,
  PanelHead,
  RailRow,
  SectionBand,
  Signal,
  Split,
} from "@/components/instrument";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { NotificationChannel, NotificationFilter, NotificationMeta } from "@/lib/types";

import {
  CHANNEL_FIELDS,
  type ChannelForm,
  emptyForm,
  KIND_LABEL,
  parseIDs,
  parseKeywords,
  parseKV,
  SEVERITY_OPTIONS,
} from "./_components/channel-fields";
import { ConfigField, FilterSummary } from "./_components/channel-form";
import { DeliveryList } from "./_components/delivery-list";
import { formatBacklog } from "./_components/stat-tile";

// FieldRow 是「标签 + 控件」的发丝行：标签等宽固定一列，控件在右，
// 行与行之间只有一条细线，不给每个字段套方框。
function FieldRow({
  label,
  htmlFor,
  hint,
  children,
}: {
  label: string;
  htmlFor?: string;
  hint?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="grid gap-1.5 border-b border-border/40 py-3 sm:grid-cols-[8rem_minmax(0,1fr)] sm:gap-4">
      <label htmlFor={htmlFor} className="mono-label pt-2">
        {label}
      </label>
      <div className="min-w-0">
        {children}
        {hint && <p className="mt-1.5 text-[12.5px] leading-relaxed text-muted-foreground">{hint}</p>}
      </div>
    </div>
  );
}

// 回链与汇总设置：暂时隐藏界面入口（后端与接口逻辑保留），改回 true 即可恢复显示。
const SHOW_ROUTING_AND_DIGEST_UI = false;

// 本页只负责编排：加载数据、维护表单状态、调用接口。
// 字段定义与解析在 _components/channel-fields.ts，控件与过滤摘要在
// _components/channel-form.tsx，投递记录在 _components/delivery-list.tsx——
// 拆开是因为它们各自能被单独读懂，而挤在一个文件里时这个页面接近 1100 行。
export default function NotifyPage() {
  const [meta, setMeta] = React.useState<NotificationMeta | null>(null);
  const [channels, setChannels] = React.useState<NotificationChannel[]>([]);
  const [tab, setTab] = React.useState<"channels" | "deliveries">("channels");

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<NotificationChannel | null>(null);
  const [form, setForm] = React.useState<ChannelForm>(emptyForm("dingtalk"));
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);

  const [globalSaving, setGlobalSaving] = React.useState(false);
  const [baseURL, setBaseURL] = React.useState("");
  const [digestMin, setDigestMin] = React.useState("");

  const load = React.useCallback(() => {
    api
      .notifyMeta()
      .then((m) => {
        setMeta(m);
        setBaseURL(m.public_base_url);
        setDigestMin(m.digest_interval_min);
      })
      .catch((e) => toast.error("读取推送配置失败：" + (e as Error).message));
    // 渠道列表加载失败要报出来：静默失败会显示成「一个渠道都没有」，
    // 用户会以为配置丢了，比直接报错更让人慌。
    api
      .notifyChannels()
      .then(setChannels)
      .catch((e) => toast.error("读取渠道列表失败：" + (e as Error).message));
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  function setF(patch: Partial<ChannelForm>) {
    setForm((f) => ({ ...f, ...patch }));
  }
  function setCfg(key: string, value: unknown) {
    setForm((f) => ({ ...f, config: { ...f.config, [key]: value } }));
  }

  function openAdd() {
    setEditing(null);
    setForm(emptyForm(meta?.kinds[0]?.kind ?? "dingtalk"));
    setOpen(true);
  }

  function openEdit(ch: NotificationChannel) {
    setEditing(ch);
    // filter 在后端是 Go 结构体，永远序列化成对象（不会是 null），所以不需要兜底。
    const f = ch.filter;
    setForm({
      name: ch.name,
      kind: ch.kind,
      mode: ch.mode,
      enabled: ch.enabled,
      ratePerMin: String(ch.rate_per_min),
      // 后端回显的 config 里凭据是掩码值；原样放进表单，提交时原样送回，
      // 后端据此保留库中原值。
      config: { ...ch.config },
      minSeverity: f.min_severity ?? "",
      includeText: (f.vulnclass_include ?? []).join("\n"),
      excludeText: (f.vulnclass_exclude ?? []).join("\n"),
      taskIDsText: (f.task_ids ?? []).join(","),
      assetIDsText: (f.asset_ids ?? []).join(","),
      onStatusChange: f.on_status_change ?? false,
      onLLMError: f.on_llm_error ?? false,
      onWorkflowHitl: f.on_workflow_hitl ?? false,
    });
    setOpen(true);
  }

  // buildConfig 把表单状态转成渠道 config。
  //
  // 唯一的规则，两类值：
  //   - 掩码值（"__masked__..."）原样送回 → 后端解读为「这个字段没改，保留库中原值」
  //   - 其余一律按用户输入提交，空串即「清空该字段」
  //
  // 之所以不特殊照顾凭据字段（比如「凭据留空就跳过」），是因为那会让用户**无法清除**
  // 一个设错的密钥——界面上没有任何操作能表达「我要把它删掉」。现在的规则下，
  // 清空输入框就等于清空该字段，语义唯一且用户可控。
  // 掩码值不会出现在输入框里（见 ConfigField），所以「框里有字」永远等于
  // 「用户主动填的」。
  function buildConfig(): Record<string, unknown> {
    const defs = CHANNEL_FIELDS[form.kind] ?? [];
    const out: Record<string, unknown> = {};
    for (const d of defs) {
      const raw = form.config[d.key];
      if (d.kind === "switch") {
        out[d.key] = raw === true;
        continue;
      }
      if (typeof raw === "string" && raw.startsWith("__masked__")) {
        out[d.key] = raw;
        continue;
      }
      if (d.kind === "number") {
        const n = Number(raw);
        out[d.key] = Number.isFinite(n) && n > 0 ? n : 0;
        continue;
      }
      if (d.kind === "kv") {
        out[d.key] = parseKV(String(raw ?? ""));
        continue;
      }
      if (d.kind === "list") {
        out[d.key] = String(raw ?? "")
          .split(/[\s,，]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        continue;
      }
      out[d.key] = String(raw ?? "").trim();
    }
    return out;
  }

  function buildFilter(): NotificationFilter {
    return {
      min_severity: form.minSeverity || undefined,
      vulnclass_include: parseKeywords(form.includeText),
      vulnclass_exclude: parseKeywords(form.excludeText),
      task_ids: parseIDs(form.taskIDsText),
      asset_ids: parseIDs(form.assetIDsText),
      on_status_change: form.onStatusChange,
      on_llm_error: form.onLLMError,
      on_workflow_hitl: form.onWorkflowHitl,
    };
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error("请填写渠道名称");
      return;
    }
    setSaving(true);
    try {
      const payload = {
        name: form.name.trim(),
        kind: form.kind,
        mode: form.mode,
        enabled: form.enabled,
        config: buildConfig(),
        filter: buildFilter(),
        rate_per_min: form.ratePerMin.trim() === "" ? undefined : Number(form.ratePerMin),
      };
      if (editing) {
        await api.notifyUpdateChannel(editing.id, payload);
        toast.success("已保存");
        setOpen(false);
      } else {
        await api.notifyCreateChannel(payload);
        toast.success("已添加渠道");
        setOpen(false);
      }
      load();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function testChannel() {
    if (!editing) return;
    setTesting(true);
    try {
      const r = await api.notifyTestChannel(editing.id);
      toast.success(`已发出测试消息（${r.latency_ms} ms），请到群里确认`);
    } catch (e) {
      // 后端把渠道返回的原始错误如实回传，这是排查配置的唯一线索，原样展示。
      toast.error("测试失败：" + (e as Error).message, { duration: 12000 });
    } finally {
      setTesting(false);
    }
  }

  async function removeChannel(ch: NotificationChannel) {
    try {
      await api.notifyDeleteChannel(ch.id);
      toast.success(`已删除：${ch.name}`);
      setOpen(false);
      load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  async function toggleEnabled(ch: NotificationChannel) {
    try {
      await api.notifyUpdateChannel(ch.id, { enabled: !ch.enabled });
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  async function toggleGlobal(on: boolean) {
    setGlobalSaving(true);
    try {
      await api.setSettings({ notify_enabled: on });
      setMeta((m) => (m ? { ...m, enabled: on } : m));
      toast.success(on ? "推送已开启" : "推送已暂停");
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setGlobalSaving(false);
    }
  }

  async function saveGlobal() {
    setGlobalSaving(true);
    try {
      const patch: Record<string, unknown> = { notify_public_base_url: baseURL.trim() };
      const n = Number(digestMin);
      if (Number.isFinite(n) && n > 0) patch.notify_digest_interval_min = n;
      await api.setSettings(patch);
      toast.success("已保存");
      load();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setGlobalSaving(false);
    }
  }

  const fields = CHANNEL_FIELDS[form.kind] ?? [];
  const secretKeys = new Set(meta?.kinds.find((k) => k.kind === form.kind)?.secret_keys ?? []);
  const defaultRate = meta?.kinds.find((k) => k.kind === form.kind)?.default_rate_per_min ?? 0;
  // 汇总 / 实时在面板头上只做读数，不重复表单里的下拉。
  const modeLabel = (m: string) => (m === "digest" ? "汇总" : "实时");

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        index="13"
        channel="NOTIFY / CHANNELS"
        title="通知推送"
        subtitle="发现漏洞或任务 LLM 异常时推送到钉钉 / 飞书 / 企业微信 / WeLink 等渠道 · 每个渠道可独立设过滤规则"
        meta={
          <>
            <Signal
              tone={meta?.enabled ? "ok" : "trace"}
              label={meta?.enabled ? "推送已启用" : "推送已停用"}
              pulse={false}
            />
            {meta && (
              <span className="tech text-[12px] text-muted-foreground">
                启用 {meta.stats.channels_on} / {meta.stats.channels}
              </span>
            )}
          </>
        }
        actions={
          <div className="flex items-center gap-3">
            {meta && (
              // 用 div 而不是 label：Switch 自带 aria-label，外面再套一层 label
              // 既关联不到任何原生控件，又会让点击文字看起来应该能切换。
              <div className="flex shrink-0 items-center gap-2 text-[13px]">
                <span className="text-muted-foreground">总开关</span>
                <Switch
                  checked={meta.enabled}
                  disabled={globalSaving}
                  onCheckedChange={toggleGlobal}
                  aria-label="推送总开关"
                />
              </div>
            )}
            <Button size="sm" onClick={openAdd}>
              <PlusIcon /> 新增渠道
            </Button>
          </div>
        }
      />

      {meta && (
        <DeckGrid cols={3}>
          <DeckCell label="总数" value={meta.stats.channels} unit="个" hint="渠道总数" tone="primary" />
          <DeckCell
            label="已启用"
            value={meta.stats.channels_on}
            unit="个"
            hint={meta.enabled ? "总开关已开启" : "总开关已暂停"}
            tone={meta.stats.channels_on > 0 ? "ok" : "trace"}
          />
          <DeckCell
            label="今日已发送"
            value={meta.stats.sent_today}
            unit="条"
            // 积压年龄比积压条数有用得多：积压 3 条可以是从 3 秒到 3 小时。
            hint={`待发送 ${meta.stats.pending} · 失败 ${meta.stats.failed} · 最久积压 ${formatBacklog(meta.stats.backlog_age_ms)}`}
            tone={meta.stats.failed > 0 || meta.stats.backlog_age_ms > 5 * 60_000 ? "bad" : "ok"}
          />
        </DeckGrid>
      )}

      {SHOW_ROUTING_AND_DIGEST_UI && meta && (
        <Deck index="02" title="回链与汇总" hint="全局">
          <div className="flex flex-col">
            <FieldRow label="回链地址" htmlFor="n-base" hint="消息里「查看详情」按钮指向的地址。留空则不带按钮。">
              <Input
                id="n-base"
                placeholder="https://disposition.example.com"
                className="max-w-md"
                value={baseURL}
                onChange={(e) => setBaseURL(e.target.value)}
              />
            </FieldRow>
            <FieldRow label="汇总周期（分钟）" htmlFor="n-digest" hint="仅对「汇总」模式的渠道生效。">
              <Input
                id="n-digest"
                type="number"
                min={1}
                max={1440}
                placeholder="30"
                className="w-28"
                value={digestMin}
                onChange={(e) => setDigestMin(e.target.value)}
              />
            </FieldRow>
            <div className="pt-3">
              <Button size="sm" onClick={saveGlobal} disabled={globalSaving}>
                保存全局设置
              </Button>
            </div>
          </div>
        </Deck>
      )}

      <Tabs value={tab} onValueChange={(v) => setTab(v as "channels" | "deliveries")} className="flex flex-col gap-4">
        <TabsList variant="line">
          <TabsTrigger value="channels">通知渠道</TabsTrigger>
          <TabsTrigger value="deliveries">投递记录</TabsTrigger>
        </TabsList>

        <TabsContent value="channels" className="mt-0">
          <Deck index="03" title="通知渠道" hint={`${channels.length} 个`}>
            {channels.length === 0 ? (
              <p className="border-border/40 border-b px-2 py-8 text-center text-[13px] text-muted-foreground">
                还没有通知渠道，点击右上角「新增渠道」创建第一个。
              </p>
            ) : (
              <div>
                {channels.map((ch, i) => (
                  <RailRow
                    key={ch.id}
                    index={String(i + 1).padStart(2, "0")}
                    title={ch.name}
                    tone={ch.enabled ? "ok" : "trace"}
                    active={open && editing?.id === ch.id}
                    meta={
                      <span className="tech truncate">
                        {KIND_LABEL[ch.kind] ?? ch.kind} · {ch.mode === "digest" ? "汇总" : "实时"}
                      </span>
                    }
                    onClick={() => openEdit(ch)}
                  />
                ))}
              </div>
            )}
          </Deck>

          {/* 渠道编辑：居中弹窗 */}
          <Dialog open={open} onOpenChange={setOpen}>
            <DialogContent className="max-h-[88dvh] gap-0 overflow-y-auto p-0 sm:max-w-2xl">
              <DialogHeader className="sr-only">
                <DialogTitle>{editing ? `编辑渠道：${editing.name}` : "新增通知渠道"}</DialogTitle>
                <DialogDescription>配置渠道凭据、推送时机与过滤条件。</DialogDescription>
              </DialogHeader>
              <div className="flex min-h-0 flex-col px-5 py-4">
                <PanelHead
                  index="04"
                  title={editing ? editing.name : "新增渠道"}
                  hint={editing ? modeLabel(editing.mode) : "NEW"}
                  actions={
                    editing ? (
                      <div className="flex items-center gap-2">
                        <Signal
                          tone={editing.enabled ? "ok" : "trace"}
                          label={editing.enabled ? "已启用" : "已停用"}
                          pulse={false}
                        />
                        <Switch
                          checked={editing.enabled}
                          onCheckedChange={() => toggleEnabled(editing)}
                          aria-label="启用"
                        />
                        <Button
                          size="icon-sm"
                          variant="outline"
                          aria-label="删除"
                          onClick={() => {
                            // void 显式丢弃 Promise：removeChannel 自己 catch 并 toast，
                            // 这里不需要 await（onClick 不是 async）。
                            void removeChannel(editing);
                          }}
                        >
                          <Trash2Icon className="text-destructive" />
                        </Button>
                      </div>
                    ) : null
                  }
                />
                <p className="border-b border-border/40 py-2 text-[12.5px] text-muted-foreground">
                  {KIND_LABEL[form.kind] ?? form.kind}
                  {defaultRate > 0 ? ` · 默认限流 ${defaultRate} 条/分钟` : " · 不限流"}
                </p>
                {editing && (
                  <div className="border-b border-border/40 py-2">
                    <FilterSummary filter={editing.filter} />
                  </div>
                )}

                <div className="flex min-h-0 flex-col">
                  <FieldRow
                    label="渠道类型"
                    hint={editing ? "渠道类型不可修改——改了类型等于换一套凭据，请新建渠道。" : undefined}
                  >
                    <Select
                      value={form.kind}
                      onValueChange={(v) => {
                        // 换类型等于换一套凭据字段，不能把旧配置合并进来。
                        setF({ kind: v, config: {} });
                      }}
                      disabled={!!editing}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {(meta?.kinds ?? []).map((k) => (
                          <SelectItem key={k.kind} value={k.kind}>
                            {KIND_LABEL[k.kind] ?? k.kind}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </FieldRow>

                  <FieldRow label="渠道名称" htmlFor="n-name">
                    <Input
                      id="n-name"
                      placeholder="应急响应群 / 日常播报群"
                      value={form.name}
                      onChange={(e) => setF({ name: e.target.value })}
                    />
                  </FieldRow>

                  {fields.length === 0 ? (
                    <p className="border-b border-border/40 py-3 text-[13px] text-muted-foreground">
                      该渠道的表单尚未定义（前端缺 CHANNEL_FIELDS 条目），请补全后再试。
                    </p>
                  ) : (
                    fields.map((d) => (
                      <div key={d.key} className="border-b border-border/40 py-3">
                        <ConfigField
                          def={d}
                          value={form.config[d.key]}
                          isSecret={secretKeys.has(d.key)}
                          onChange={(v) => setCfg(d.key, v)}
                        />
                      </div>
                    ))
                  )}

                  {SHOW_ROUTING_AND_DIGEST_UI && (
                    <FieldRow
                      label="推送时机"
                      hint="想做「高危实时、其余汇总」就建两个渠道：一个实时 + 门槛高危，一个汇总 + 不限级别。"
                    >
                      <Select value={form.mode} onValueChange={(v) => setF({ mode: v as "realtime" | "digest" })}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="realtime">实时 · 每条漏洞单独发一条</SelectItem>
                          <SelectItem value="digest">汇总 · 按周期合并成一条</SelectItem>
                        </SelectContent>
                      </Select>
                    </FieldRow>
                  )}

                  <FieldRow
                    label="限流（条/分钟）"
                    htmlFor="n-rate"
                    hint="留空用渠道默认值；0 表示不限流。超限不会丢消息，只会推迟发送。"
                  >
                    <Input
                      id="n-rate"
                      type="number"
                      min={0}
                      className="w-28"
                      placeholder={defaultRate > 0 ? String(defaultRate) : "0 = 不限"}
                      value={form.ratePerMin}
                      onChange={(e) => setF({ ratePerMin: e.target.value })}
                    />
                  </FieldRow>

                  <SectionBand index="05" label="过滤" note="留空即不过滤" />

                  <FieldRow label="最低级别">
                    <Select
                      value={form.minSeverity || "all"}
                      onValueChange={(v) => setF({ minSeverity: v === "all" ? "" : v })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {SEVERITY_OPTIONS.map((o) => (
                          <SelectItem key={o.value || "all"} value={o.value || "all"}>
                            {o.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </FieldRow>

                  <FieldRow
                    label="只推这些漏洞类型"
                    htmlFor="n-inc"
                    hint="每行一个关键词，大小写不敏感的子串匹配。留空=全部类型。"
                  >
                    <Textarea
                      id="n-inc"
                      placeholder={"SQL注入\n命令执行"}
                      value={form.includeText}
                      onChange={(e) => setF({ includeText: e.target.value })}
                    />
                  </FieldRow>

                  <FieldRow label="排除这些漏洞类型" htmlFor="n-exc" hint="排除优先于包含：同时命中时会被排除。">
                    <Textarea
                      id="n-exc"
                      placeholder={"信息泄露"}
                      value={form.excludeText}
                      onChange={(e) => setF({ excludeText: e.target.value })}
                    />
                  </FieldRow>

                  <FieldRow label="限定任务 ID" htmlFor="n-tasks">
                    <Input
                      id="n-tasks"
                      placeholder="1, 2, 3"
                      value={form.taskIDsText}
                      onChange={(e) => setF({ taskIDsText: e.target.value })}
                    />
                  </FieldRow>

                  <FieldRow label="限定资产 ID" htmlFor="n-assets" hint="任务/资产留空=不限；填写后要求与漏洞有交集。">
                    <Input
                      id="n-assets"
                      placeholder="10, 11"
                      value={form.assetIDsText}
                      onChange={(e) => setF({ assetIDsText: e.target.value })}
                    />
                  </FieldRow>

                  <SectionBand index="06" label="事件订阅" note="事件订阅" />

                  <div className="flex items-center gap-2.5 border-b border-border/40 py-2.5">
                    <Checkbox
                      checked={form.onStatusChange}
                      onCheckedChange={(v) => setF({ onStatusChange: v === true })}
                      aria-label="接收状态变更"
                    />
                    <span className="flex-1 text-[13px]">漏洞处置状态变更时也推送（仅实时模式）</span>
                    <Signal
                      tone={form.onStatusChange ? "ok" : "trace"}
                      label={form.onStatusChange ? "开" : "关"}
                      pulse={false}
                    />
                  </div>
                  <div className="flex items-center gap-2.5 border-b border-border/40 py-2.5">
                    <Checkbox
                      checked={form.onLLMError}
                      onCheckedChange={(v) => setF({ onLLMError: v === true })}
                      aria-label="接收 LLM 异常"
                    />
                    <span className="flex-1 text-[13px]">任务因 LLM 超时或额度耗尽暂停时推送（始终实时）</span>
                    <Signal
                      tone={form.onLLMError ? "ok" : "trace"}
                      label={form.onLLMError ? "开" : "关"}
                      pulse={false}
                    />
                  </div>
                  <div className="flex items-center gap-2.5 border-b border-border/40 py-2.5">
                    <Checkbox
                      checked={form.onWorkflowHitl}
                      onCheckedChange={(v) => setF({ onWorkflowHitl: v === true })}
                      aria-label="接收工作流待审批"
                    />
                    <span className="flex-1 text-[13px]">工作流运行到人工审批节点时推送（不受上方漏洞过滤条件限制）</span>
                    <Signal
                      tone={form.onWorkflowHitl ? "ok" : "trace"}
                      label={form.onWorkflowHitl ? "开" : "关"}
                      pulse={false}
                    />
                  </div>

                  <div className="flex items-center justify-between gap-3 border-b border-border/40 py-3">
                    <span className="mono-label">启用该渠道</span>
                    <div className="flex items-center gap-2">
                      <Signal
                        tone={form.enabled ? "ok" : "trace"}
                        label={form.enabled ? "已启用" : "已停用"}
                        pulse={false}
                      />
                      <Switch checked={form.enabled} onCheckedChange={(v) => setF({ enabled: v })} aria-label="启用" />
                    </div>
                  </div>

                  <div className="flex gap-2 pt-4">
                    <Button onClick={saveForm} disabled={saving}>
                      {editing ? "保存" : "添加"}
                    </Button>
                    {editing && (
                      <Button variant="outline" onClick={testChannel} disabled={testing}>
                        <SendIcon /> 发送测试消息
                      </Button>
                    )}
                  </div>
                </div>
              </div>
            </DialogContent>
          </Dialog>
        </TabsContent>

        <TabsContent value="deliveries" className="mt-0">
          <DeliveryList channels={channels} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
