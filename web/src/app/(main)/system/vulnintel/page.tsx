"use client";

import * as React from "react";

import { ChevronDownIcon, Loader2Icon, PlugZapIcon, RefreshCwIcon, RotateCcwIcon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import { Deck, DeckCell, DeckGrid, PageHeader, Signal } from "@/components/instrument";
import { TablePagination } from "@/components/table-pagination";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type {
  VulnIntelAssetMatch,
  VulnIntelConfig,
  VulnIntelConfigInput,
  VulnIntelProbeResponse,
  VulnIntelStatus,
  VulnIntelSyncSource,
} from "@/lib/types";

const SOURCE_LABEL: Record<string, string> = {
  nvd: "NVD 主同步",
  nvd_fastlane: "近期高危快通道",
  ghsa: "GitHub Advisory",
  kev: "CISA KEV",
  poc: "GitHub PoC",
};

const PROBE_LABEL: Record<string, string> = {
  nvd: "NVD CVE API",
  kev: "CISA KEV",
  ghsa: "GitHub Advisory",
  github: "GitHub API",
};

const timeFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

function fmtTime(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return timeFormat.format(d);
}

function fmtUnix(sec?: number): string {
  if (!sec) return "—";
  return timeFormat.format(new Date(sec * 1000));
}

function hostOf(raw: string): string {
  try {
    return new URL(raw).host;
  } catch {
    return raw;
  }
}

function toInt(raw: string, fallback: number, min: number): number {
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, n);
}

function FieldRow({
  label,
  htmlFor,
  description,
  children,
}: {
  label: string;
  htmlFor?: string;
  description?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="grid gap-2.5 py-4 md:grid-cols-[minmax(0,250px)_minmax(0,1fr)] md:gap-6">
      <div className="min-w-0 space-y-1">
        <Label htmlFor={htmlFor} className="font-medium text-[13.5px]">
          {label}
        </Label>
        {description && <p className="text-[12px] text-muted-foreground leading-relaxed">{description}</p>}
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

function SourceState({ src }: { src: VulnIntelSyncSource }) {
  if (src.last_error) {
    return <Signal tone="bad" label="异常" />;
  }
  if (src.last_sync_at) {
    return <Signal tone="ok" label="正常" />;
  }
  return <Signal tone="warn" label="未同步" />;
}

export default function VulnIntelPage() {
  const [status, setStatus] = React.useState<VulnIntelStatus | null>(null);
  const [assetMatches, setAssetMatches] = React.useState<VulnIntelAssetMatch[]>([]);
  const [matchPage, setMatchPage] = React.useState(1);
  const [matchPageSize, setMatchPageSize] = React.useState(10);
  const [matchTotal, setMatchTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [syncAction, setSyncAction] = React.useState<"" | "start" | "cancel">("");
  const [probing, setProbing] = React.useState(false);
  const [probe, setProbe] = React.useState<VulnIntelProbeResponse | null>(null);
  const [configOpen, setConfigOpen] = React.useState(false);
  const seededRef = React.useRef(false);
  const reqSeq = React.useRef(0);
  const pageKeyRef = React.useRef("1:10");

  // 表单状态（凭据输入框永远留空，避免把脱敏掩码写回后端）。
  const [enabled, setEnabled] = React.useState(false);
  const [nvdKey, setNvdKey] = React.useState("");
  const [clearNvdKey, setClearNvdKey] = React.useState(false);
  const [ghToken, setGhToken] = React.useState("");
  const [clearGhToken, setClearGhToken] = React.useState(false);
  const [proxy, setProxy] = React.useState("");
  const [pocEnabled, setPocEnabled] = React.useState(false);
  const [backfillDays, setBackfillDays] = React.useState("0");
  const [maxRuntime, setMaxRuntime] = React.useState("30");
  const [fastLaneEnabled, setFastLaneEnabled] = React.useState(true);
  const [fastLaneInterval, setFastLaneInterval] = React.useState("30");
  const [fastLaneWindow, setFastLaneWindow] = React.useState("7");

  const seedForm = React.useCallback((cfg: VulnIntelConfig) => {
    setEnabled(cfg.enabled);
    setNvdKey("");
    setClearNvdKey(false);
    setGhToken("");
    setClearGhToken(false);
    setProxy(cfg.proxy ?? "");
    setPocEnabled(cfg.poc_enabled);
    setBackfillDays(String(cfg.backfill_days ?? 0));
    setMaxRuntime(String(cfg.max_runtime_minutes ?? 30));
    setFastLaneEnabled(cfg.fast_lane_enabled);
    setFastLaneInterval(String(cfg.fast_lane_interval_minutes ?? 30));
    setFastLaneWindow(String(cfg.fast_lane_window_days ?? 7));
  }, []);

  const load = React.useCallback(
    async (opts?: { reseed?: boolean; silent?: boolean; page?: number; pageSize?: number }) => {
      const seq = ++reqSeq.current;
      if (!opts?.silent) setLoading(true);
      setError("");
      const page = Math.max(1, opts?.page ?? 1);
      const pageSize = opts?.pageSize ?? 10;
      try {
        const [next, pageRes] = await Promise.all([
          api.vulnIntelStatus(),
          // 资产命中列表失败不应阻断状态与配置展示。
          api.vulnIntelAssetMatches(pageSize, (page - 1) * pageSize).catch((e: unknown) => {
            console.warn("读取资产联动命中失败", e);
            return { matches: [] as VulnIntelAssetMatch[], total: 0 };
          }),
        ]);
        if (seq !== reqSeq.current) return;
        setStatus(next);
        setAssetMatches(pageRes.matches);
        setMatchTotal(pageRes.total);
        // 数据刷新后当前页可能越界（例如命中减少），自动回退到最后一页。
        const totalPages = Math.max(1, Math.ceil(pageRes.total / pageSize));
        if (page > totalPages) setMatchPage(totalPages);
        if (opts?.reseed || !seededRef.current) {
          seedForm(next.config);
          seededRef.current = true;
        }
      } catch (e) {
        if (seq === reqSeq.current) setError((e as Error).message);
      } finally {
        if (seq === reqSeq.current && !opts?.silent) setLoading(false);
      }
    },
    [seedForm],
  );

  React.useEffect(() => {
    void load({ reseed: true, page: 1, pageSize: 10 });
  }, [load]);

  React.useEffect(() => {
    const key = `${matchPage}:${matchPageSize}`;
    if (pageKeyRef.current === key) return;
    pageKeyRef.current = key;
    void load({ page: matchPage, pageSize: matchPageSize });
  }, [matchPage, matchPageSize, load]);

  React.useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) void load({ silent: true, page: matchPage, pageSize: matchPageSize });
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [load, matchPage, matchPageSize]);

  async function save() {
    setSaving(true);
    try {
      const payload: VulnIntelConfigInput = {
        enabled,
        proxy: proxy.trim(),
        poc_enabled: pocEnabled,
        backfill_days: toInt(backfillDays, 0, 0),
        max_runtime_minutes: toInt(maxRuntime, 30, 5),
        fast_lane_enabled: fastLaneEnabled,
        fast_lane_interval_minutes: toInt(fastLaneInterval, 30, 5),
        fast_lane_window_days: toInt(fastLaneWindow, 7, 7),
      };
      if (clearNvdKey) payload.nvd_api_key = "-";
      else if (nvdKey.trim()) payload.nvd_api_key = nvdKey.trim();
      if (clearGhToken) payload.github_token = "-";
      else if (ghToken.trim()) payload.github_token = ghToken.trim();
      await api.saveVulnIntelConfig(payload);
      toast.success("漏洞情报配置已保存");
      await load({ reseed: true, silent: true });
    } catch (e) {
      toast.error((e as Error).message || "配置保存失败");
    } finally {
      setSaving(false);
    }
  }

  async function startSync() {
    setSyncAction("start");
    try {
      await api.syncVulnIntelNow();
      toast.success("已发起同步，后台执行中（进度保留，可中断）");
      await load({ silent: true });
    } catch (e) {
      toast.error((e as Error).message || "发起同步失败");
    } finally {
      setSyncAction("");
    }
  }

  async function cancelSync() {
    setSyncAction("cancel");
    try {
      await api.cancelVulnIntelSync();
      toast.success("已发送中断请求");
      await load({ silent: true, page: matchPage, pageSize: matchPageSize });
    } catch (e) {
      toast.error((e as Error).message || "中断失败");
    } finally {
      setSyncAction("");
    }
  }

  async function runProbe() {
    setProbing(true);
    try {
      setProbe(await api.probeVulnIntel(proxy.trim()));
    } catch (e) {
      toast.error((e as Error).message || "连通性自检失败");
    } finally {
      setProbing(false);
    }
  }

  const cfg = status?.config;
  const running = Boolean(status?.sync_running);
  const counts = status?.counts ?? {};
  const sources = status?.sources ?? [];

  if (loading && !status) {
    return (
      <div className="flex flex-1 flex-col gap-5">
        <PageHeader title="漏洞情报" subtitle="正在读取情报库状态…" />
        <div className="flex min-h-40 items-center justify-center gap-2 border border-border/60 text-[13px] text-muted-foreground">
          <Loader2Icon className="size-4 animate-spin" />
          读取中
        </div>
      </div>
    );
  }

  if (error && !status) {
    return (
      <div className="flex flex-1 flex-col gap-5">
        <PageHeader title="漏洞情报" subtitle="读取情报库状态失败" />
        <div className="flex min-h-40 flex-col items-center justify-center gap-3 border border-border/60">
          <p className="text-[13px] text-[var(--signal-bad)]" role="alert">
            {error}
          </p>
          <Button size="sm" variant="outline" onClick={() => void load({ reseed: true })}>
            重试
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        title="漏洞情报"
        subtitle="NVD / CISA KEV / GitHub PoC 只读事实层：仅计划执行与专家协作可按需查询，单兵作战完全不接入。"
        meta={
          <>
            <Signal
              tone={status?.enabled ? "ok" : "warn"}
              label={status?.enabled ? "后台同步已启用" : "后台同步未启用"}
            />
            <Signal tone={running ? "ok" : "warn"} pulse={running} label={running ? "同步进行中" : "空闲"} />
            {running && (
              <span className="text-[12px] text-muted-foreground">
                {status?.sync_phase || "同步中"} · 开始于 {fmtUnix(status?.sync_started_at)}
              </span>
            )}
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              disabled={loading}
              onClick={() => void load({ page: matchPage, pageSize: matchPageSize })}
            >
              <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
              刷新
            </Button>
            {running ? (
              <Button size="sm" variant="outline" disabled={Boolean(syncAction)} onClick={() => void cancelSync()}>
                {syncAction === "cancel" ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <RotateCcwIcon className="size-3.5" />
                )}
                中断同步
              </Button>
            ) : (
              <Button
                size="sm"
                variant="outline"
                disabled={Boolean(syncAction) || saving}
                onClick={() => void startSync()}
              >
                {syncAction === "start" ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <ZapIcon className="size-3.5" />
                )}
                立即同步
              </Button>
            )}
          </div>
        }
      />

      {error && (
        <div className="rounded-md border border-[var(--signal-bad)]/40 px-3 py-2 text-[12px] text-[var(--signal-bad)]">
          {error}
        </div>
      )}

      <DeckGrid cols={4}>
        <DeckCell
          label="CVE 收录"
          value={counts.cves ?? 0}
          unit="条"
          hint={`NVD + GHSA ${counts.ghsa ?? 0} 条（含 KEV 存根行）`}
          tone="primary"
        />
        <DeckCell label="在野利用" value={counts.kev ?? 0} unit="条" hint="CISA KEV 已确认在野利用" tone="bad" />
        <DeckCell label="PoC 聚合" value={counts.pocs ?? 0} unit="个" hint="GitHub 公开仓库引用" tone="trace" />
        <DeckCell
          label="资产命中"
          value={counts.asset_matches ?? 0}
          unit="条"
          hint={`覆盖 ${counts.matched_assets ?? 0} 个资产 · ${status?.enabled ? "自动同步" : "仅手动同步"}`}
          tone={(counts.asset_matches ?? 0) > 0 ? "ok" : "warn"}
        />
      </DeckGrid>

      <Deck title="数据源水位" hint="各源独立游标；中断后会从断点续跑" bodyClassName="border-border/60 border-t">
        {sources.length === 0 ? (
          <p className="py-8 text-center text-[13px] text-muted-foreground">
            尚无同步记录：开启后台同步或点击「立即同步」后生成水位。
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] border-collapse text-left">
              <thead>
                <tr className="border-border/50 border-b bg-foreground/[0.02] text-[11px] text-muted-foreground uppercase tracking-[0.08em]">
                  <th className="px-3 py-2 font-normal">数据源</th>
                  <th className="px-3 py-2 font-normal">状态</th>
                  <th className="px-3 py-2 font-normal">上次同步</th>
                  <th className="px-3 py-2 font-normal">游标</th>
                  <th className="px-3 py-2 text-right font-normal">累计入库</th>
                  <th className="px-3 py-2 font-normal">错误与建议</th>
                </tr>
              </thead>
              <tbody>
                {sources.map((src) => (
                  <tr key={src.source} className="border-border/40 border-b align-top last:border-0">
                    <td className="px-3 py-2.5">
                      <div className="text-[13px]">{SOURCE_LABEL[src.source] ?? src.source}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">{src.source}</div>
                    </td>
                    <td className="px-3 py-2.5">
                      <SourceState src={src} />
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[12px] tabular-nums">{fmtTime(src.last_sync_at)}</td>
                    <td className="max-w-[200px] px-3 py-2.5">
                      {src.cursor ? (
                        <span
                          className="block truncate font-mono text-[11.5px] text-muted-foreground"
                          title={src.cursor}
                        >
                          {src.cursor}
                        </span>
                      ) : (
                        <span className="text-[12px] text-muted-foreground">—</span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-[12px] tabular-nums">{src.total_synced}</td>
                    <td className="max-w-[320px] px-3 py-2.5">
                      {src.last_error ? (
                        <>
                          <p className="break-words text-[12px] text-[var(--signal-bad)]">{src.last_error}</p>
                          {src.error_hint && (
                            <p className="mt-1 text-[12px] text-[var(--signal-warn)]">{src.error_hint}</p>
                          )}
                        </>
                      ) : (
                        <span className="text-[12px] text-muted-foreground">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Deck>

      <Deck
        title="资产联动命中"
        hint={`按资产 technologies 指纹与已知漏洞组件名宽匹配写入平台表；不改写任务图，仅编排/专家协作可见 · 共 ${matchTotal} 条`}
        bodyClassName="border-border/60 border-t"
      >
        {assetMatches.length === 0 ? (
          <p className="py-8 text-center text-[13px] text-muted-foreground">
            尚无命中：同步后会自动匹配；也可点击「立即同步」触发一轮匹配。
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] border-collapse text-left">
              <thead>
                <tr className="border-border/50 border-b bg-foreground/[0.02] text-[11px] text-muted-foreground uppercase tracking-[0.08em]">
                  <th className="px-3 py-2 font-normal">资产</th>
                  <th className="px-3 py-2 font-normal">技术指纹</th>
                  <th className="px-3 py-2 font-normal">命中组件</th>
                  <th className="px-3 py-2 font-normal">CVE</th>
                  <th className="px-3 py-2 font-normal">级别 / 评分</th>
                  <th className="px-3 py-2 font-normal">在野利用</th>
                </tr>
              </thead>
              <tbody>
                {assetMatches.map((m) => (
                  <tr key={`${m.asset_id}-${m.cve_id}`} className="border-border/40 border-b align-top last:border-0">
                    <td className="px-3 py-2.5">
                      <div className="font-mono text-[12px]">#{m.asset_id}</div>
                      <div
                        className="mt-0.5 max-w-[220px] truncate text-[12px] text-muted-foreground"
                        title={m.asset_label}
                      >
                        {m.asset_label || "—"}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-[12.5px]">{m.technology || "—"}</td>
                    <td className="px-3 py-2.5 font-mono text-[12px] text-muted-foreground">{m.product || "—"}</td>
                    <td className="px-3 py-2.5 font-mono text-[12px]">{m.cve_id}</td>
                    <td className="px-3 py-2.5 text-[12px]">
                      {m.severity || "UNKNOWN"}
                      {typeof m.cvss_score === "number" ? ` · ${m.cvss_score.toFixed(1)}` : ""}
                    </td>
                    <td className="px-3 py-2.5">
                      {m.kev ? (
                        <Signal tone="bad" label="KEV" />
                      ) : (
                        <span className="text-[12px] text-muted-foreground">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
            <TablePagination
              page={matchPage}
              pageSize={matchPageSize}
              total={matchTotal}
              pageSizeOptions={[10, 20, 50]}
              onPageChange={setMatchPage}
              onPageSizeChange={(size) => {
                setMatchPage(1);
                setMatchPageSize(size);
              }}
            />
          </>
        )}
      </Deck>

      <Deck
        title="同步配置"
        hint={
          configOpen
            ? "修改后下一轮生效；凭据留空表示保持当前值"
            : "默认收起，点击「展开配置」修改同步策略与凭据"
        }
        bodyClassName={configOpen ? "divide-border/40 divide-y border-border/60 border-t" : undefined}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {configOpen && (
              <Button size="sm" disabled={saving || !cfg} onClick={() => void save()}>
                {saving && <Loader2Icon className="size-3.5 animate-spin" />}
                保存配置
              </Button>
            )}
            <Button size="sm" variant="outline" onClick={() => setConfigOpen((v) => !v)}>
              <ChevronDownIcon
                className={configOpen ? "size-3.5 rotate-180 transition-transform" : "size-3.5 transition-transform"}
              />
              {configOpen ? "收起配置" : "展开配置"}
            </Button>
          </div>
        }
      >
        {!configOpen ? (
          <div className="grid gap-x-6 gap-y-2 rounded-md border border-border/60 bg-foreground/[0.02] px-4 py-3 text-[12px] text-muted-foreground sm:grid-cols-2 lg:grid-cols-3">
            <div className="flex items-center justify-between gap-3">
              <span>后台同步</span>
              <span className={cfg?.enabled ? "text-[var(--signal-ok)]" : "text-foreground/80"}>
                {cfg?.enabled ? "已开启" : "已关闭"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span>近期高危快通道</span>
              <span className={cfg?.fast_lane_enabled ? "text-[var(--signal-ok)]" : "text-foreground/80"}>
                {cfg?.fast_lane_enabled
                  ? `已开启 · 每 ${cfg.fast_lane_interval_minutes ?? 30} 分钟`
                  : "已关闭"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span>PoC 聚合</span>
              <span className={cfg?.poc_enabled ? "text-[var(--signal-ok)]" : "text-foreground/80"}>
                {cfg?.poc_enabled ? "已开启" : "已关闭"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span>NVD API Key</span>
              <span className={cfg?.nvd_key_set ? "text-foreground/80" : "text-[var(--signal-warn)]"}>
                {cfg?.nvd_key_set ? `已配置 ${cfg.nvd_api_key}` : "未配置"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span>GitHub Token</span>
              <span className={cfg?.github_token_set ? "text-foreground/80" : "text-[var(--signal-warn)]"}>
                {cfg?.github_token_set ? `已配置 ${cfg.github_token}` : "未配置"}
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span>出网代理</span>
              <span className="max-w-[60%] truncate font-mono text-foreground/80" title={cfg?.effective_proxy || "直连"}>
                {cfg?.effective_proxy || "直连"}
              </span>
            </div>
          </div>
        ) : (
          <>
        <FieldRow
          label="后台同步总开关"
          htmlFor="vulnintel-enabled"
          description={status?.next_tick_hint ?? "默认开启：按计划自动同步公开漏洞情报；关闭后不再自动拉取，仍可手动同步。"}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-[13px] text-muted-foreground">
              {enabled ? "已开启 · 按计划自动同步主库与快通道" : "已关闭 · 不自动拉取，仍可手动同步"}
            </span>
            <Switch id="vulnintel-enabled" checked={enabled} disabled={saving} onCheckedChange={setEnabled} />
          </div>
        </FieldRow>

        <FieldRow
          label="NVD API Key"
          htmlFor="vulnintel-nvd-key"
          description="可选。有 Key 时限速约 50 次/30 秒（每页间隔 0.7 秒）；不填约 5 次/30 秒（间隔 6.5 秒），全量回填会慢很多。"
        >
          <div className="flex flex-wrap items-center gap-2">
            <Input
              id="vulnintel-nvd-key"
              type="password"
              autoComplete="new-password"
              className="h-9 max-w-md flex-1"
              disabled={saving || clearNvdKey}
              value={nvdKey}
              onChange={(e) => setNvdKey(e.target.value)}
              placeholder={cfg?.nvd_key_set ? `已保存 ${cfg.nvd_api_key}，留空保持` : "未设置，输入 NVD API Key"}
            />
            {cfg?.nvd_key_set && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={saving}
                onClick={() => setClearNvdKey((v) => !v)}
              >
                {clearNvdKey ? "撤销清除" : "清除已保存"}
              </Button>
            )}
          </div>
          {clearNvdKey && (
            <p className="mt-1.5 text-[12px] text-[var(--signal-warn)]">保存后将清除已保存的 NVD API Key。</p>
          )}
        </FieldRow>

        <FieldRow
          label="GitHub Token"
          htmlFor="vulnintel-github-token"
          description="可选。GitHub Advisory（GHSA）增量补版本区间与 PoC 聚合共用；不填会受匿名接口配额限制。"
        >
          <div className="flex flex-wrap items-center gap-2">
            <Input
              id="vulnintel-github-token"
              type="password"
              autoComplete="new-password"
              className="h-9 max-w-md flex-1"
              disabled={saving || clearGhToken}
              value={ghToken}
              onChange={(e) => setGhToken(e.target.value)}
              placeholder={cfg?.github_token_set ? `已保存 ${cfg.github_token}，留空保持` : "未设置，输入 GitHub Token"}
            />
            {cfg?.github_token_set && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={saving}
                onClick={() => setClearGhToken((v) => !v)}
              >
                {clearGhToken ? "撤销清除" : "清除已保存"}
              </Button>
            )}
          </div>
          {clearGhToken && (
            <p className="mt-1.5 text-[12px] text-[var(--signal-warn)]">保存后将清除已保存的 GitHub Token。</p>
          )}
        </FieldRow>

        <FieldRow
          label="同步出网代理"
          htmlFor="vulnintel-proxy"
          description="留空则跟随全局出口代理；全局代理也为空时直连。支持 http/https/socks5。"
        >
          <Input
            id="vulnintel-proxy"
            className="h-9 max-w-md"
            disabled={saving}
            value={proxy}
            onChange={(e) => setProxy(e.target.value)}
            placeholder="如 http://127.0.0.1:7890，留空跟随全局代理"
          />
          <p className="mt-1.5 text-[12px] text-muted-foreground">
            当前生效代理：{cfg?.effective_proxy ? <span className="font-mono">{cfg.effective_proxy}</span> : "直连"}
          </p>
        </FieldRow>

        <FieldRow
          label="PoC 聚合"
          htmlFor="vulnintel-poc"
          description="开启后每轮同步会为 KEV 与近 30 天高危 CVE 搜索 GitHub 仓库，写入 vuln_pocs。"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-[13px] text-muted-foreground">
              {pocEnabled ? "已开启 · 同步后自动聚合 PoC" : "已关闭 · 不检索 GitHub"}
            </span>
            <Switch id="vulnintel-poc" checked={pocEnabled} disabled={saving} onCheckedChange={setPocEnabled} />
          </div>
        </FieldRow>

        <FieldRow
          label="回填天数与单轮上限"
          description="回填天数 0=从 1988 年起的全量目录（约 40 万条，按游标跨轮完成）；单轮上限到点后保留进度，下轮续跑。"
        >
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2">
              <Label htmlFor="vulnintel-backfill" className="text-[12.5px] text-muted-foreground">
                回填天数
              </Label>
              <Input
                id="vulnintel-backfill"
                type="number"
                min={0}
                className="h-9 w-28"
                disabled={saving}
                value={backfillDays}
                onChange={(e) => setBackfillDays(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-2">
              <Label htmlFor="vulnintel-runtime" className="text-[12.5px] text-muted-foreground">
                单轮上限（分钟）
              </Label>
              <Input
                id="vulnintel-runtime"
                type="number"
                min={5}
                className="h-9 w-28"
                disabled={saving}
                value={maxRuntime}
                onChange={(e) => setMaxRuntime(e.target.value)}
              />
            </div>
          </div>
        </FieldRow>

        <FieldRow
          label="近期高危快通道"
          htmlFor="vulnintel-fastlane"
          description="按发布日小窗口扫描 CVSS≥9.0 或 KEV 的新披露漏洞，使用独立游标，单轮最多 20 页。"
        >
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-[13px] text-muted-foreground">
                {fastLaneEnabled ? "已开启 · 与主同步独立调度" : "已关闭 · 只跑主同步"}
              </span>
              <Switch
                id="vulnintel-fastlane"
                checked={fastLaneEnabled}
                disabled={saving}
                onCheckedChange={setFastLaneEnabled}
              />
            </div>
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex items-center gap-2">
                <Label htmlFor="vulnintel-fastlane-interval" className="text-[12.5px] text-muted-foreground">
                  间隔（分钟）
                </Label>
                <Input
                  id="vulnintel-fastlane-interval"
                  type="number"
                  min={5}
                  className="h-9 w-28"
                  disabled={saving || !fastLaneEnabled}
                  value={fastLaneInterval}
                  onChange={(e) => setFastLaneInterval(e.target.value)}
                />
              </div>
              <div className="flex items-center gap-2">
                <Label htmlFor="vulnintel-fastlane-window" className="text-[12.5px] text-muted-foreground">
                  回看窗口（天，最小 7）
                </Label>
                <Input
                  id="vulnintel-fastlane-window"
                  type="number"
                  min={7}
                  className="h-9 w-28"
                  disabled={saving || !fastLaneEnabled}
                  value={fastLaneWindow}
                  onChange={(e) => setFastLaneWindow(e.target.value)}
                />
              </div>
            </div>
          </div>
        </FieldRow>

            <div className="flex justify-end py-4">
              <Button size="sm" disabled={saving || !cfg} onClick={() => void save()}>
                {saving && <Loader2Icon className="size-3.5 animate-spin" />}
                保存配置
              </Button>
            </div>
          </>
        )}
      </Deck>

      <Deck
        title="连通性自检"
        hint="分别探测 NVD、CISA KEV、GitHub Advisory 与 GitHub API，用来区分数据源、代理与网络问题"
        actions={
          <Button size="sm" variant="outline" disabled={probing} onClick={() => void runProbe()}>
            {probing ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlugZapIcon className="size-3.5" />}
            {probing ? "探测中" : "测试连通性"}
          </Button>
        }
        bodyClassName="border-border/60 border-t"
      >
        {!probe ? (
          <p className="py-8 text-center text-[13px] text-muted-foreground">
            尚未测试。会用当前填写/已保存的代理发起真实请求，不会写入同步游标。
          </p>
        ) : (
          <div className="space-y-3 py-3">
            <p className="text-[12px] text-muted-foreground">
              探测出口：{probe.effective ? "直连（未使用代理）" : <span className="font-mono">{probe.proxy}</span>}
            </p>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse text-left">
                <thead>
                  <tr className="border-border/50 border-b bg-foreground/[0.02] text-[11px] text-muted-foreground uppercase tracking-[0.08em]">
                    <th className="px-3 py-2 font-normal">数据源</th>
                    <th className="px-3 py-2 font-normal">结果</th>
                    <th className="px-3 py-2 font-normal">目标</th>
                    <th className="px-3 py-2 text-right font-normal">HTTP / 耗时</th>
                    <th className="px-3 py-2 font-normal">说明</th>
                  </tr>
                </thead>
                <tbody>
                  {probe.results.map((r) => (
                    <tr key={r.source} className="border-border/40 border-b align-top last:border-0">
                      <td className="px-3 py-2.5 text-[13px]">{PROBE_LABEL[r.source] ?? r.source}</td>
                      <td className="px-3 py-2.5">
                        <Signal tone={r.ok ? "ok" : "bad"} label={r.ok ? "通过" : "失败"} />
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[12px] text-muted-foreground">{hostOf(r.target)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-[12px] tabular-nums">
                        {r.status > 0 ? `HTTP ${r.status}` : "—"} / {r.latency_ms}ms
                      </td>
                      <td className="max-w-[360px] px-3 py-2.5">
                        {r.error ? (
                          <>
                            <p className="break-words text-[12px] text-[var(--signal-bad)]">{r.error}</p>
                            {r.hint && <p className="mt-1 text-[12px] text-[var(--signal-warn)]">{r.hint}</p>}
                          </>
                        ) : (
                          <span className="text-[12px] text-muted-foreground">可达</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Deck>
    </div>
  );
}
