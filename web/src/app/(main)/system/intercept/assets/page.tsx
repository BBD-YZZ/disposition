"use client";

import * as React from "react";

import { BanIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Deck, DeckCell, DeckGrid, PageHeader, Signal } from "@/components/instrument";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { AssetInterceptKind, AssetInterceptRule } from "@/lib/types";
import { cn } from "@/lib/utils";

// ---- kind 元信息 ----

const KIND_OPTIONS: { value: AssetInterceptKind; label: string; group: string; placeholder: string }[] = [
  { value: "exact_domain", label: "域名（全等）", group: "全等匹配", placeholder: "example.gov.cn" },
  { value: "exact_ip", label: "IP（全等）", group: "全等匹配", placeholder: "203.0.113.10" },
  { value: "exact_url", label: "URL（全等）", group: "全等匹配", placeholder: "https://example.gov.cn/login" },
  { value: "fuzzy_domain", label: "域名（模糊）", group: "模糊匹配", placeholder: ".gov.cn" },
  { value: "fuzzy_ip", label: "IP（模糊）", group: "模糊匹配", placeholder: "203.0.113." },
  { value: "fuzzy_url", label: "URL（模糊）", group: "模糊匹配", placeholder: "/admin" },
  { value: "cidr", label: "CIDR 网段", group: "网段", placeholder: "192.168.0.0/16" },
];

const KIND_LABEL: Record<AssetInterceptKind, string> = Object.fromEntries(
  KIND_OPTIONS.map((o) => [o.value, o.label]),
) as Record<AssetInterceptKind, string>;

const KIND_GROUPS = ["全等匹配", "模糊匹配", "网段"];

function KindSignal({ kind }: { kind: AssetInterceptKind }) {
  const color =
    kind === "cidr" ? "var(--primary)" : kind.startsWith("fuzzy_") ? "var(--signal-warn)" : "var(--signal-ok)";
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="size-1.5 shrink-0" style={{ background: color }} />
      <span className="tech whitespace-nowrap text-[12px] text-foreground/80">{KIND_LABEL[kind]}</span>
    </span>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="text-xs font-medium text-muted-foreground">{label}</Label>
      {children}
      {hint && <p className="text-[12.5px] text-muted-foreground">{hint}</p>}
    </div>
  );
}

// ---- form state ----

type RuleForm = {
  enabled: boolean;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
};

const defaultForm = (): RuleForm => ({ enabled: true, kind: "fuzzy_domain", pattern: "", note: "" });

// 前端轻校验（与后端一致：仅 exact_ip / cidr 做格式校验，其余交后端）。
function frontValidate(form: RuleForm): string | null {
  const p = form.pattern.trim();
  if (!p) return "匹配内容不能为空";
  if (form.kind === "cidr" && !/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(p)) {
    return "CIDR 格式无效，形如 192.168.0.0/16";
  }
  return null;
}

// ---- page ----

export default function AssetInterceptPage() {
  const [rules, setRules] = React.useState<AssetInterceptRule[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<AssetInterceptRule | null>(null);
  const [form, setForm] = React.useState<RuleForm>(defaultForm());
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      setRules(await api.assetInterceptRules());
    } catch {
      toast.error("加载资产拦截规则失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  function set(patch: Partial<RuleForm>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function openNew() {
    setEditing(null);
    setForm(defaultForm());
    setOpen(true);
  }

  function openEdit(rule: AssetInterceptRule) {
    setEditing(rule);
    setForm({ enabled: rule.enabled, kind: rule.kind, pattern: rule.pattern, note: rule.note });
    setOpen(true);
  }

  async function handleSave() {
    const err = frontValidate(form);
    if (err) {
      toast.error(err);
      return;
    }
    const payload = { ...form, pattern: form.pattern.trim() };
    setSaving(true);
    try {
      if (editing) {
        await api.updateAssetInterceptRule(editing.id, payload);
        toast.success("规则已更新");
      } else {
        await api.createAssetInterceptRule(payload);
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

  async function handleDelete(rule: AssetInterceptRule) {
    if (!window.confirm(`确定删除资产拦截规则「${rule.pattern}」？`)) return;
    try {
      await api.deleteAssetInterceptRule(rule.id);
      toast.success("规则已删除");
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleToggle(rule: AssetInterceptRule) {
    try {
      await api.toggleAssetInterceptRule(rule.id, !rule.enabled);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const placeholder = KIND_OPTIONS.find((o) => o.value === form.kind)?.placeholder ?? "";
  const enabledCount = rules.filter((r) => r.enabled).length;
  const builtinCount = rules.filter((r) => r.builtin).length;
  const exactCount = rules.filter((r) => r.kind.startsWith("exact_")).length;
  const fuzzyCount = rules.filter((r) => r.kind.startsWith("fuzzy_")).length;
  const cidrCount = rules.filter((r) => r.kind === "cidr").length;
  const latestRaw = rules.reduce((acc, r) => (r.updated_at > acc ? r.updated_at : acc), "");
  const latestText = latestRaw
    ? new Date(latestRaw).toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      })
    : "—";

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <PageHeader
        index="15"
        channel="INTERCEPT / ASSETS"
        title="资产拦截"
        subtitle="全局资产黑名单：命中的域名 / IP / URL / 网段将被拦截，不对其执行任何操作"
        meta={
          <>
            <Signal tone={enabledCount ? "ok" : "warn"} label={`${enabledCount} 条生效`} pulse={false} />
            <span className="tech text-[12px] text-muted-foreground">{rules.length} 条规则</span>
          </>
        }
        actions={
          <Button onClick={openNew} size="sm" className="shrink-0">
            <PlusIcon className="size-4" />
            新建规则
          </Button>
        }
      />

      <DeckGrid cols={3}>
        <DeckCell label="总数" value={rules.length} unit="条" hint="全局黑名单规则" tone="primary" />
        <DeckCell
          label="类型分布"
          value={`${exactCount}/${fuzzyCount}/${cidrCount}`}
          hint="全等 / 模糊 / CIDR 网段"
          tone="trace"
        />
        <DeckCell
          label="最近更新"
          value={<span className="text-[13px]">{latestText}</span>}
          hint={`内置 ${builtinCount} 条 · 自定义 ${rules.length - builtinCount} 条`}
          tone="ok"
        />
      </DeckGrid>

      <p className="text-[12.5px] text-muted-foreground">
        支持全等与模糊匹配的域名 / IP / URL，以及 CIDR 网段；默认内置模糊拦截政府（.gov / .gov.cn）与教育（.edu /
        .edu.cn）网站
      </p>

      <Deck index="02" title="黑名单" hint={`${rules.length} 条`}>
        {loading ? (
          <p className="tech border border-border/65 py-10 text-center text-[12.5px] text-muted-foreground">加载中…</p>
        ) : rules.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-3 border border-border/65 py-14 text-center">
            <BanIcon className="size-6 text-muted-foreground/40" />
            <p className="tech text-[12.5px] text-muted-foreground">（暂无资产拦截规则）</p>
            <Button size="sm" variant="outline" onClick={openNew}>
              <PlusIcon className="size-4" />
              新建第一条规则
            </Button>
          </div>
        ) : (
          <div className="divide-y divide-border/50 border border-border/65">
            <div className="hidden items-center gap-3 border-border/60 border-b px-3 py-2 md:flex">
              <span className="mono-label w-40 text-[12px]">类型</span>
              <span className="mono-label min-w-0 flex-1 text-[12px]">模式</span>
              <span className="mono-label min-w-0 flex-1 text-[12px]">备注</span>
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
                <span className="w-40">
                  <KindSignal kind={rule.kind} />
                </span>
                <code className="min-w-0 flex-1 truncate font-mono text-[13px]">{rule.pattern}</code>
                <span className="min-w-0 flex-1 truncate text-[12.5px] text-muted-foreground">
                  {rule.builtin && <span className="mono-label mr-1.5 text-[12px]">内置</span>}
                  {rule.note}
                </span>
                <span className="flex w-32 items-center gap-2">
                  <Switch checked={rule.enabled} onCheckedChange={() => handleToggle(rule)} aria-label="启用" />
                  <Signal tone={rule.enabled ? "ok" : "warn"} label={rule.enabled ? "生效" : "关闭"} pulse={false} />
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
                    onClick={() => handleDelete(rule)}
                  >
                    <Trash2Icon className="h-3.5 w-3.5" />
                  </Button>
                </span>
              </div>
            ))}
          </div>
        )}
      </Deck>

      {/* editor sheet */}
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? "编辑资产拦截规则" : "新建资产拦截规则"}</SheetTitle>
            <SheetDescription className="text-xs">命中此规则的目标资产会被全局拦截</SheetDescription>
          </SheetHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5 space-y-5">
            <Field label="匹配类型">
              <Select value={form.kind} onValueChange={(v) => set({ kind: v as AssetInterceptKind })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {KIND_GROUPS.map((g) => (
                    <React.Fragment key={g}>
                      <div className="px-2 py-1 text-[12px] font-semibold text-muted-foreground">
                        {g}
                      </div>
                      {KIND_OPTIONS.filter((o) => o.group === g).map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </React.Fragment>
                  ))}
                </SelectContent>
              </Select>
            </Field>

            <Field
              label="匹配内容"
              hint={
                form.kind === "cidr"
                  ? "CIDR 网段，形如 192.168.0.0/16"
                  : form.kind.startsWith("fuzzy_")
                    ? "模糊匹配：目标包含此内容即命中"
                    : "全等匹配：目标需与此内容完全一致"
              }
            >
              <Input
                placeholder={placeholder}
                value={form.pattern}
                onChange={(e) => set({ pattern: e.target.value })}
              />
            </Field>

            <Field label="备注（可选）">
              <Textarea
                placeholder="说明这条规则的用途"
                value={form.note}
                onChange={(e) => set({ note: e.target.value })}
                rows={2}
                className="resize-none"
              />
            </Field>

            <Separator />

            <div className="flex items-center gap-3">
              <Switch id="asset-rule-enabled" checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} />
              <Label htmlFor="asset-rule-enabled" className="cursor-pointer">
                启用此规则
              </Label>
            </div>
          </div>

          <SheetFooter className="border-t px-6 py-4 flex-row justify-end gap-2">
            <Button variant="outline" onClick={() => setOpen(false)}>
              取消
            </Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? "保存中…" : "保存"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}
