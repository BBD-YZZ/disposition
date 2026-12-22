"use client";

import { useCallback, useEffect, useState } from "react";

import { Loader2Icon, PlugZapIcon } from "lucide-react";
import { toast } from "sonner";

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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import type { CyberspaceSearchProvider } from "@/lib/types";

import { ProviderLogo } from "./_components/provider-logo";

const reasons: Record<string, string> = {
  account_not_found: "找不到指定用户 ID",
  account_required: "旧版测试结果，重新测试可仅用 API Key",
  access_denied: "账户权限或套餐不足",
  connection_interrupted: "连接提前断开",
  credential_storage_error: "服务端无法解密凭据",
  dns_error: "容器无法解析供应商域名",
  fixture_http_rejected: "供应商 HTTP 接口拒绝验证请求",
  fixture_query_rejected: "供应商业务接口拒绝固定查询",
  fixture_rejected: "供应商未接受固定测试数据",
  hunter_plan_required: "当前套餐或 H Points 不满足 API 调用条件，请在 hunter.how 账户页核对",
  hunter_request_restricted: "hunter.how 限制了当前 API 请求，未返回具体原因",
  invalid_credential: "供应商拒绝鉴权（HTTP 401）",
  invalid_response: "供应商回包格式不符合预期",
  network_error: "无法连接供应商",
  probe_error: "连接测试无法启动",
  probe_unavailable: "Disposition 暂无此引擎的验证方式",
  provider_auth_rejected: "供应商拒绝鉴权",
  provider_unavailable: "供应商服务异常",
  quota_rejected: "供应商因账号额度拒绝调用",
  rate_limited: "请求频率或套餐额度受限",
  request_rejected: "供应商拒绝检查",
  timeout: "连接供应商或等待响应超时",
  tls_certificate_error: "供应商 TLS 证书校验失败",
  tls_untrusted_certificate: "容器不信任连接的 TLS 证书颁发机构",
};

const timeFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
});

const testStatus = {
  passed: { label: "通过", className: "border-emerald-500/50 text-emerald-700 dark:text-emerald-400" },
  failed: { label: "失败", className: "border-destructive/50 text-destructive" },
  unverified: { label: "未验证", className: "border-amber-500/50 text-amber-700 dark:text-amber-400" },
};

function testPlaceholder(provider: CyberspaceSearchProvider, testing: boolean) {
  if (!provider.configured || !provider.enabled) {
    if (!provider.configured && provider.account_id_set) {
      return `已跳过 · 已保存用户 ID，缺少 ${provider.credential}`;
    }
    return provider.configured ? "已跳过 · 已停用" : "已跳过";
  }
  return testing ? "测试中" : "尚未测试";
}

function TestResult({ provider, testing }: { provider: CyberspaceSearchProvider; testing: boolean }) {
  const test = provider.configured && provider.enabled && !testing ? provider.test : undefined;
  const status = test ? testStatus[test.status] : undefined;
  return (
    <div className="space-y-1 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
        <div className="flex min-h-5 min-w-0 items-center gap-2">
          <span className="shrink-0 text-muted-foreground">最近连接测试</span>
          {status ? (
            <Badge variant="outline" className={status.className}>
              {status.label}
            </Badge>
          ) : (
            <span className="min-w-0 text-muted-foreground">{testPlaceholder(provider, testing)}</span>
          )}
        </div>
        {test && (
          <time className="ml-auto shrink-0 text-muted-foreground tabular-nums" dateTime={test.tested_at}>
            {timeFormat.format(new Date(test.tested_at))}
          </time>
        )}
      </div>
      {test?.reason && <p className="text-muted-foreground">{reasons[test.reason] ?? "检查未完成"}</p>}
    </div>
  );
}

function ProviderCard({
  provider,
  testing,
  switching,
  onEdit,
  onToggle,
}: {
  provider: CyberspaceSearchProvider;
  testing: boolean;
  switching: string | null;
  onEdit: () => void;
  onToggle: () => void;
}) {
  const toggleLabel = provider.enabled ? "停用" : "启用";
  const pending = switching === provider.id;
  // 配置接口在旧版本中曾返回 null；页面必须把它视为没有该项能力，而非让单张卡片中断整个路由。
  const discoveryCapabilities = Array.isArray(provider.discovery_capabilities) ? provider.discovery_capabilities : [];
  const manualFingerprintCapabilities = Array.isArray(provider.manual_fingerprint_capabilities)
    ? provider.manual_fingerprint_capabilities
    : [];
  return (
    <li className="flex min-w-0">
      <Card className="min-w-0 flex-1 gap-0 py-4 transition-shadow hover:ring-foreground/20">
        <CardContent className="flex flex-1 flex-col gap-3 px-4">
          <div className="flex min-w-0 items-start gap-3">
            <ProviderLogo id={provider.id} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
                <h2 className="font-medium text-sm">{provider.name}</h2>
                <Badge
                  variant="outline"
                  className={
                    provider.configured && provider.enabled
                      ? "border-emerald-500/50 text-emerald-700 dark:text-emerald-400"
                      : "border-muted-foreground/40 text-muted-foreground"
                  }
                >
                  {provider.configured && provider.enabled && "已启用"}
                  {provider.configured && !provider.enabled && "已配置 · 已停用"}
                  {!provider.configured && "未配置"}
                </Badge>
              </div>
              <p className="mt-0.5 flex flex-wrap gap-x-2 text-muted-foreground text-xs">
                <span className="font-mono">{provider.credential}</span>
                <span>
                  {[
                    discoveryCapabilities.length > 0 && `自动发现：${discoveryCapabilities.join("、")}`,
                    provider.asset_lookup_supported && "任务资产核验",
                    manualFingerprintCapabilities.length > 0 && `人工核验：${manualFingerprintCapabilities.join("、")}`,
                  ]
                    .filter(Boolean)
                    .join(" · ") || "仅连接测试"}
                </span>
              </p>
            </div>
          </div>
          <TestResult provider={provider} testing={testing} />
          <div className="mt-auto grid grid-cols-2 gap-2">
            <Button
              variant="outline"
              size="sm"
              aria-label={`配置 ${provider.name}`}
              disabled={testing || Boolean(switching)}
              onClick={onEdit}
            >
              配置
            </Button>
            <Button
              variant="outline"
              size="sm"
              aria-label={`${toggleLabel} ${provider.name}`}
              aria-busy={pending}
              disabled={!provider.configured || Boolean(switching) || (testing && !provider.enabled)}
              onClick={onToggle}
            >
              {pending && <Loader2Icon className="animate-spin" />}
              {toggleLabel}
            </Button>
          </div>
        </CardContent>
      </Card>
    </li>
  );
}

function ProviderEditor({
  provider,
  onClose,
  onSaved,
}: {
  provider: CyberspaceSearchProvider;
  onClose: () => void;
  onSaved: (provider: CyberspaceSearchProvider) => void;
}) {
  const [key, setKey] = useState("");
  const [account, setAccount] = useState("");
  const [email, setEmail] = useState("");
  const [removeEmail, setRemoveEmail] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const credentialRequired = !provider.configured;

  async function save(clear = false) {
    if (!clear && credentialRequired && !key.trim()) {
      setError(`请先填写 ${provider.credential}`);
      return;
    }
    setSaving(true);
    setError("");
    try {
      const updated = await api.saveCyberspaceSearchProvider(provider.id, {
        revision: provider.revision,
        enabled: provider.enabled,
        ...(clear
          ? { clear: true }
          : {
              api_key: key.trim() || undefined,
              account_id: account.trim() || undefined,
              email: removeEmail ? "" : email.trim() || undefined,
            }),
      });
      setKey("");
      setAccount("");
      setEmail("");
      onSaved(updated);
      toast.success(clear ? "已清除凭据" : "已保存搜索引擎配置");
    } catch (err) {
      setError(err instanceof Error ? err.message : "配置保存失败");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open onOpenChange={(open) => !open && !saving && onClose()}>
      <SheetContent className="w-full sm:max-w-md">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            <ProviderLogo id={provider.id} />
            {provider.name}
          </SheetTitle>
          <SheetDescription>凭据保存后隐藏。留空保留已保存的值。</SheetDescription>
        </SheetHeader>
        <form
          className="flex flex-col gap-5 px-4 pb-5"
          onSubmit={(event) => {
            event.preventDefault();
            void save();
          }}
        >
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <Label htmlFor="cyberspace-key">{provider.credential}</Label>
              {credentialRequired && (
                <span className="text-muted-foreground text-xs" aria-hidden="true">
                  必填
                </span>
              )}
            </div>
            <Input
              id="cyberspace-key"
              type="password"
              autoComplete="new-password"
              maxLength={2048}
              disabled={saving}
              aria-required={credentialRequired}
              value={key}
              onChange={(event) => setKey(event.target.value)}
              placeholder={provider.configured ? "已配置，填写新值可替换" : "输入凭据"}
            />
          </div>
          {provider.supports_email && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <Label htmlFor="cyberspace-email">注册邮箱（旧版选填）</Label>
                {provider.email_set && (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={saving}
                    onClick={() => {
                      setRemoveEmail(!removeEmail);
                      setEmail("");
                    }}
                  >
                    {removeEmail ? "保留邮箱" : "清除邮箱"}
                  </Button>
                )}
              </div>
              <Input
                id="cyberspace-email"
                type="email"
                autoComplete="off"
                maxLength={254}
                disabled={saving || removeEmail}
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder={provider.email_set ? "已配置，填写新值可替换" : "填写 FOFA 注册邮箱"}
              />
              <p className="text-muted-foreground text-xs">
                {removeEmail ? "保存后将仅使用 API Key。" : "当前版只需 API Key。旧版要求邮箱时再填写。"}
              </p>
            </div>
          )}
          {provider.needs_account_id && (
            <div className="space-y-2">
              <Label htmlFor="cyberspace-account">用户 ID（选填）</Label>
              <Input
                id="cyberspace-account"
                type="password"
                autoComplete="new-password"
                maxLength={128}
                disabled={saving}
                value={account}
                onChange={(event) => setAccount(event.target.value)}
                placeholder={provider.account_id_set ? "已配置，填写新值可替换" : "可留空"}
              />
              <p className="text-muted-foreground text-xs">未保存用户 ID 时，使用固定示例验证 API Key。</p>
            </div>
          )}
          {error && (
            <p className="text-destructive text-sm" role="alert">
              {error}
            </p>
          )}
          <div className="flex items-center justify-between gap-2">
            <div>
              {(provider.configured || provider.account_id_set || provider.email_set) && (
                <AlertDialog>
                  <AlertDialogTrigger asChild>
                    <Button type="button" variant="outline" className="text-destructive" disabled={saving}>
                      清除凭据
                    </Button>
                  </AlertDialogTrigger>
                  <AlertDialogContent>
                    <AlertDialogHeader>
                      <AlertDialogTitle>清除 {provider.name} 的凭据</AlertDialogTitle>
                      <AlertDialogDescription>清除凭据后，此引擎将停用。</AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogCancel>取消</AlertDialogCancel>
                      <AlertDialogAction onClick={() => void save(true)}>确认清除</AlertDialogAction>
                    </AlertDialogFooter>
                  </AlertDialogContent>
                </AlertDialog>
              )}
            </div>
            <Button type="submit" disabled={saving}>
              {saving ? "保存中" : "保存"}
            </Button>
          </div>
        </form>
      </SheetContent>
    </Sheet>
  );
}

export default function CyberspaceSearchPage() {
  const [providers, setProviders] = useState<CyberspaceSearchProvider[]>([]);
  const [editor, setEditor] = useState<CyberspaceSearchProvider | null>(null);
  const [loading, setLoading] = useState(true);
  const [testing, setTesting] = useState(false);
  const [switching, setSwitching] = useState<string | null>(null);
  const [error, setError] = useState("");
  const hasEnabledProvider = providers.some((provider) => provider.configured && provider.enabled);

  const mergeProviders = useCallback((next: CyberspaceSearchProvider[]) => {
    setProviders((current) =>
      next.map(
        (provider) =>
          current.find(({ id, revision }) => id === provider.id && revision > provider.revision) ?? provider,
      ),
    );
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      mergeProviders(await api.cyberspaceSearchProviders());
    } catch (err) {
      setError(err instanceof Error ? err.message : "读取配置失败");
    } finally {
      setLoading(false);
    }
  }, [mergeProviders]);

  useEffect(() => {
    void load();
  }, [load]);

  async function testAll() {
    setTesting(true);
    try {
      mergeProviders(await api.testCyberspaceSearchProviders());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "连接测试失败");
      await load();
    } finally {
      setTesting(false);
    }
  }

  function updateProvider(updated: CyberspaceSearchProvider) {
    setProviders((current) => current.map((provider) => (provider.id === updated.id ? updated : provider)));
  }

  async function toggleProvider(provider: CyberspaceSearchProvider) {
    setSwitching(provider.id);
    try {
      const updated = await api.saveCyberspaceSearchProvider(provider.id, {
        revision: provider.revision,
        enabled: !provider.enabled,
      });
      updateProvider(updated);
      toast.success(updated.enabled ? `已启用 ${provider.name}` : `已停用 ${provider.name}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "启停操作失败");
      await load();
    } finally {
      setSwitching(null);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">网络空间搜索引擎（实验功能）</h1>
          <p className="text-muted-foreground text-sm">
            仅测试已启用的引擎。测试使用账户接口或固定数据，可能消耗额度，不发送任务资产。
          </p>
        </div>
        <Button
          size="sm"
          variant="outline"
          onClick={() => void testAll()}
          disabled={loading || testing || Boolean(switching) || !hasEnabledProvider || Boolean(error)}
        >
          {testing ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />}
          {testing ? "正在测试" : "测试全部"}
        </Button>
      </div>

      {loading || error ? (
        <div className="flex min-h-36 items-center justify-center gap-3 rounded-xl border p-4 text-sm">
          <p className={error ? "text-destructive" : "text-muted-foreground"} role={error ? "alert" : "status"}>
            {error || "正在读取配置…"}
          </p>
          {error && (
            <Button variant="outline" size="sm" onClick={() => void load()}>
              重试
            </Button>
          )}
        </div>
      ) : (
        <ul
          className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3"
          aria-label="搜索引擎配置"
          aria-live="polite"
          aria-busy={testing}
        >
          {providers.map((provider) => (
            <ProviderCard
              key={provider.id}
              provider={provider}
              testing={testing}
              switching={switching}
              onEdit={() => setEditor(provider)}
              onToggle={() => void toggleProvider(provider)}
            />
          ))}
        </ul>
      )}

      {editor && (
        <ProviderEditor
          key={editor.id}
          provider={editor}
          onClose={() => setEditor(null)}
          onSaved={(updated) => {
            updateProvider(updated);
            setEditor(null);
          }}
        />
      )}
    </div>
  );
}
