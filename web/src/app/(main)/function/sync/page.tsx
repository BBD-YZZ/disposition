"use client";

import * as React from "react";

import { DownloadIcon, PlugZapIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Deck, DeckCell, DeckGrid, PageHeader, Signal, Toolbar } from "@/components/instrument";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { SSProject, SSTask } from "@/lib/types";

type SSStatus = {
  exists: boolean;
  configured: boolean;
  enabled: boolean;
  reachable: boolean;
  url?: string;
  tools: string[];
};

type Dimension = "project" | "task";

const ASSET_TYPES: { key: string; label: string }[] = [
  { key: "subdomain", label: "子域名" },
  { key: "service", label: "服务" },
  { key: "app", label: "App" },
];

export default function AssetSyncPage() {
  const [status, setStatus] = React.useState<SSStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);

  const loadStatus = React.useCallback(() => {
    setLoadingStatus(true);
    api
      .ssStatus()
      .then(setStatus)
      .catch((e) => toast.error(`读取数据源状态失败：${e.message}`))
      .finally(() => setLoadingStatus(false));
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const ready = !!status && status.exists && status.configured && status.enabled;
  // 读数格里的短状态用赋值而不是嵌套三元，保持 JSX 扁平。
  let linkLabel = "…";
  if (!loadingStatus && status) linkLabel = status.reachable ? "在线" : "离线";

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        index="06"
        channel="SYNC / SOURCES"
        title="资产同步"
        subtitle="从外部数据源同步资产入库"
        meta={
          <>
            <StatusBadge status={status} loading={loadingStatus} />
            <span className="tech text-[12px] text-muted-foreground tabular-nums">
              tools {status?.tools.length ?? 0}
            </span>
          </>
        }
        actions={
          <Button variant="ghost" size="sm" onClick={loadStatus} disabled={loadingStatus}>
            <RefreshCwIcon className={loadingStatus ? "size-4 animate-spin" : "size-4"} /> 刷新状态
          </Button>
        }
      />

      <DeckGrid cols={3}>
        <DeckCell label="数据源" value={status?.exists ? 1 : 0} unit="个" hint="已登记数据源" tone="primary" />
        <DeckCell
          label="工具"
          value={status?.tools.length ?? 0}
          unit="个"
          hint={status?.enabled ? "MCP 已启用" : "MCP 未启用"}
          tone={status?.enabled ? "ok" : "warn"}
        />
        <DeckCell
          label="连接状态"
          value={linkLabel}
          hint={status?.url || "未配置 MCP 地址"}
          tone={status?.reachable ? "ok" : "bad"}
        />
      </DeckGrid>

      <Deck index="02" title="同步源" hint="1 个注册表">
        <div className="divide-y divide-border/50 border border-border/65">
          <div className="flex items-start gap-3 px-3 py-3">
            <PlugZapIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-[13.5px]">ScopeSentry</span>
                <StatusBadge status={status} loading={loadingStatus} />
              </div>
              <p className="tech mt-0.5 truncate text-[12px] text-muted-foreground">
                {status?.url || "未配置 MCP 地址"}
              </p>
            </div>
            <span className="flex shrink-0 flex-col items-end" title="该数据源暴露的 MCP 工具数">
              <span className="mono-label text-[12px]">工具</span>
              <span className="readout text-[13px]">{status?.tools.length ?? 0}</span>
            </span>
          </div>
        </div>
      </Deck>

      <DataSourcePanel status={status} loading={loadingStatus} onChanged={loadStatus} />

      {ready ? (
        <SyncWorkbench />
      ) : (
        <div className="border border-border/65 py-10 text-center">
          <p className="tech text-[12.5px] text-muted-foreground">数据源就绪后即可选择项目 / 任务进行同步。</p>
        </div>
      )}
    </div>
  );
}

// ── 数据源配置 ───────────────────────────────────────────────────────────────

function DataSourcePanel({
  status,
  loading,
  onChanged,
}: {
  status: SSStatus | null;
  loading: boolean;
  onChanged: () => void;
}) {
  const [url, setUrl] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  let sourceHint = "未登记";
  if (loading) sourceHint = "读取中";
  else if (status?.exists) sourceHint = "已登记";

  React.useEffect(() => {
    if (status?.url) setUrl(status.url);
  }, [status?.url]);

  const create = async () => {
    setBusy(true);
    try {
      await api.ssDatasource({});
      toast.success("已创建 ScopeSentry 数据源，请填写地址与密钥");
      onChanged();
    } catch (e) {
      toast.error(`创建失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    if (!url.trim()) return toast.error("请填写 MCP 地址");
    setBusy(true);
    try {
      const r = await api.ssDatasource({ url: url.trim(), api_key: apiKey.trim() });
      toast.success(r.enabled ? "已保存并启用数据源" : "已保存（尚未满足启用条件）");
      setApiKey("");
      onChanged();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Deck
      index="03"
      title="数据源"
      hint={sourceHint}
      bodyClassName="divide-y divide-border/40 border-border/60 border-t"
    >
      {!status?.exists ? (
        <div className="flex flex-wrap items-center justify-between gap-4 py-3.5">
          <p className="text-[13px] text-muted-foreground leading-relaxed">
            尚未创建 ScopeSentry 数据源。创建后会新增一个占位 MCP（地址/密钥为空、未启用）。
          </p>
          <Button variant="outline" onClick={create} disabled={busy}>
            创建数据源
          </Button>
        </div>
      ) : (
        <>
          {!status.configured && (
            <p className="py-2.5 text-[12.5px]" style={{ color: "var(--signal-warn)" }}>
              数据源已创建但未配置，请填写 MCP 地址与 API Key 后启用。
            </p>
          )}
          {status.configured && !status.enabled && (
            <p className="py-2.5 text-[12.5px]" style={{ color: "var(--signal-warn)" }}>
              数据源已配置但未启用，保存后将自动启用。
            </p>
          )}
          <div className="grid grid-cols-1 gap-2 py-3.5 md:grid-cols-[8rem_minmax(0,1fr)] md:gap-5">
            <Label className="mono-label block pt-0.5 text-[12px]">MCP 地址</Label>
            <Input
              className="max-w-lg"
              placeholder="http://<主机>:8082/mcp"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </div>
          <div className="grid grid-cols-1 gap-2 py-3.5 md:grid-cols-[8rem_minmax(0,1fr)] md:gap-5">
            <Label className="mono-label block pt-0.5 text-[12px]" title="请求头 X-API-Key；留空则保留原密钥">
              API Key
            </Label>
            <div className="flex flex-col gap-1">
              <Input
                className="max-w-lg"
                type="password"
                placeholder="ssk_..."
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
              />
              <span className="text-[12px] text-muted-foreground">以 X-API-Key 请求头发送；留空则保留原密钥。</span>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 py-3.5">
            <Button onClick={save} disabled={busy}>
              保存并启用
            </Button>
            {status.enabled && status.tools.length > 0 && (
              <span className="tech text-[12px] text-muted-foreground">已发现 {status.tools.length} 个工具</span>
            )}
          </div>
        </>
      )}
    </Deck>
  );
}

function StatusBadge({ status, loading }: { status: SSStatus | null; loading: boolean }) {
  if (loading || !status) return <Signal tone="trace" label="检测中…" />;
  if (!status.exists) return <Signal tone="bad" label="未创建" pulse={false} />;
  if (!status.configured) return <Signal tone="warn" label="未配置" pulse={false} />;
  if (!status.enabled) return <Signal tone="warn" label="未启用" pulse={false} />;
  if (status.reachable) return <Signal tone="ok" label="已连接" pulse={false} />;
  return <Signal tone="bad" label="不可达" pulse={false} />;
}

// ── 同步工作区（项目 / 任务维度）────────────────────────────────────────────────

function SyncWorkbench() {
  const [dimension, setDimension] = React.useState<Dimension>("project");
  const [assetTypes, setAssetTypes] = React.useState<Record<string, boolean>>({
    subdomain: true,
    service: true,
    app: true,
  });
  const [createCompany, setCreateCompany] = React.useState(true);

  const [projects, setProjects] = React.useState<SSProject[]>([]);
  const [tasks, setTasks] = React.useState<SSTask[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());

  const [syncing, setSyncing] = React.useState(false);
  const [result, setResult] = React.useState<Awaited<ReturnType<typeof api.ssSync>> | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    setSelected(new Set());
    const fn =
      dimension === "project"
        ? api.ssProjects(page, 50, search).then((r) => setProjects(r.projects))
        : api.ssTasks(page, 50, search).then(setTasks);
    fn.catch((e) => toast.error(`加载列表失败：${e.message}`)).finally(() => setLoading(false));
  }, [dimension, page, search]);

  React.useEffect(() => {
    load();
  }, [load]);

  const rows = dimension === "project" ? projects : tasks;
  const idOf = (row: SSProject | SSTask) => (dimension === "project" ? (row as SSProject).id : (row as SSTask).name);

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const toggleAll = () => {
    setSelected((prev) => (prev.size === rows.length ? new Set() : new Set(rows.map(idOf))));
  };

  const chosenTypes = ASSET_TYPES.filter((t) => assetTypes[t.key]).map((t) => t.key);

  const runSync = async () => {
    if (selected.size === 0) return toast.error(`请至少选择一个${dimension === "project" ? "项目" : "任务"}`);
    if (chosenTypes.length === 0) return toast.error("请至少选择一种资产类型");
    setSyncing(true);
    setResult(null);
    try {
      const r = await api.ssSync({
        dimension,
        targets: [...selected],
        asset_types: chosenTypes,
        create_company: dimension === "project" ? createCompany : false,
      });
      setResult(r);
      const total = Object.values(r.synced ?? {}).reduce((a, b) => a + b, 0);
      toast.success(`同步完成，共入库 ${total} 条资产`);
    } catch (e) {
      toast.error(`同步失败：${(e as Error).message}`);
    } finally {
      setSyncing(false);
    }
  };

  const renderRows = () => {
    if (loading) {
      return (
        <TableRow>
          <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
            加载中…
          </TableCell>
        </TableRow>
      );
    }
    if (rows.length === 0) {
      return (
        <TableRow>
          <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
            无数据
          </TableCell>
        </TableRow>
      );
    }
    if (dimension === "project") {
      return projects.map((p) => (
        <TableRow key={p.id} className="cursor-pointer" onClick={() => toggle(p.id)}>
          <TableCell onClick={(e) => e.stopPropagation()}>
            <Checkbox checked={selected.has(p.id)} onCheckedChange={() => toggle(p.id)} />
          </TableCell>
          <TableCell className="font-medium">{p.name}</TableCell>
          <TableCell>{p.tag ? <span className="tech text-[12px] text-muted-foreground">{p.tag}</span> : "—"}</TableCell>
          <TableCell className="readout text-right">{p.AssetCount ?? 0}</TableCell>
        </TableRow>
      ));
    }
    return tasks.map((t) => (
      <TableRow key={t.id} className="cursor-pointer" onClick={() => toggle(t.name)}>
        <TableCell onClick={(e) => e.stopPropagation()}>
          <Checkbox checked={selected.has(t.name)} onCheckedChange={() => toggle(t.name)} />
        </TableCell>
        <TableCell className="font-medium">{t.name}</TableCell>
        <TableCell>
          <span className="tech text-[12px]" style={{ color: t.progress === 100 ? "var(--signal-ok)" : undefined }}>
            {t.progress != null ? `${t.progress}%` : "—"}
          </span>
        </TableCell>
        <TableCell className="tech text-[12.5px] text-muted-foreground">{t.endTime || t.creatTime || "—"}</TableCell>
      </TableRow>
    ));
  };

  return (
    <Deck
      index="04"
      title="选择数据同步"
      hint={dimension === "project" ? "项目" : "任务"}
      bodyClassName="border-border/60 border-t"
    >
      {/* 维度切换 + 资产类型 */}
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 py-3">
        <Tabs
          value={dimension}
          onValueChange={(v) => {
            setDimension(v as Dimension);
            setPage(1);
          }}
        >
          <TabsList>
            <TabsTrigger value="project">项目维度</TabsTrigger>
            <TabsTrigger value="task">任务维度</TabsTrigger>
          </TabsList>
        </Tabs>

        <div className="flex flex-wrap items-center gap-3">
          <span className="mono-label text-[12px]">同步资产</span>
          {ASSET_TYPES.map((t) => (
            <label key={t.key} htmlFor={`at-${t.key}`} className="flex items-center gap-1.5 text-[13px]">
              <Checkbox
                id={`at-${t.key}`}
                checked={!!assetTypes[t.key]}
                onCheckedChange={(c) => setAssetTypes((prev) => ({ ...prev, [t.key]: !!c }))}
              />
              {t.label}
            </label>
          ))}
          {dimension === "project" && (
            <label htmlFor="create-company" className="flex items-center gap-1.5 text-[13px]">
              <Checkbox id="create-company" checked={createCompany} onCheckedChange={(c) => setCreateCompany(!!c)} />
              按项目建立企业并写入资产范围
            </label>
          )}
        </div>
      </div>

      {/* 搜索 + 操作 */}
      <Toolbar className="py-2.5">
        <div className="relative max-w-xs flex-1">
          <SearchIcon className="absolute top-1/2 left-2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="pl-8"
            placeholder={dimension === "project" ? "搜索项目名" : "搜索任务名"}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                setPage(1);
                load();
              }
            }}
          />
        </div>
        <Button variant="ghost" size="sm" onClick={load} disabled={loading} title="刷新列表">
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
        </Button>
        <div className="flex-1" />
        <span className="tech text-[12px] text-muted-foreground tabular-nums">已选 {selected.size}</span>
        <Button variant="outline" size="sm" onClick={runSync} disabled={syncing || selected.size === 0}>
          <DownloadIcon className={syncing ? "size-4 animate-pulse" : "size-4"} /> 同步选中
        </Button>
      </Toolbar>

      {/* 列表 */}
      <div className="border border-border/65">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-10">
                <Checkbox checked={rows.length > 0 && selected.size === rows.length} onCheckedChange={toggleAll} />
              </TableHead>
              <TableHead>{dimension === "project" ? "项目名" : "任务名"}</TableHead>
              {dimension === "project" ? (
                <>
                  <TableHead>标签</TableHead>
                  <TableHead className="text-right">资产数</TableHead>
                </>
              ) : (
                <>
                  <TableHead>状态</TableHead>
                  <TableHead>时间</TableHead>
                </>
              )}
            </TableRow>
          </TableHeader>
          <TableBody>{renderRows()}</TableBody>
        </Table>
      </div>

      {/* 分页 */}
      <div className="flex items-center justify-end gap-2 py-2.5">
        <Button variant="ghost" size="sm" disabled={page <= 1 || loading} onClick={() => setPage((p) => p - 1)}>
          上一页
        </Button>
        <span className="tech text-[12px] text-muted-foreground tabular-nums">第 {page} 页</span>
        <Button variant="ghost" size="sm" disabled={rows.length < 50 || loading} onClick={() => setPage((p) => p + 1)}>
          下一页
        </Button>
      </div>

      {/* 结果 */}
      {result && <SyncResult result={result} />}
    </Deck>
  );
}

function SyncResult({ result }: { result: Awaited<ReturnType<typeof api.ssSync>> }) {
  const synced = result.synced ?? {};
  const labels: Record<string, string> = { subdomain: "子域名", service: "服务", app: "App", ip: "IP" };
  const total = Object.values(synced).reduce((a, b) => a + b, 0);
  return (
    <div className="flex flex-col gap-3 border-border/60 border-t pt-3">
      <div className="flex items-center gap-2">
        <span className="mono-label text-[12px]">结果</span>
        <span className="tech text-[12px] text-muted-foreground tabular-nums">入库 {total} 条</span>
      </div>

      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-2 border-border/40 border-b pb-2">
        {Object.entries(synced).map(([k, v]) => (
          <span key={k} className="flex items-baseline gap-1.5">
            <span className="mono-label text-[12px]">{labels[k] ?? k}</span>
            <span className="readout text-[15px]">{v}</span>
          </span>
        ))}
      </div>

      {result.companies && result.companies.length > 0 && (
        <p className="tech text-[12.5px] text-muted-foreground">新建/更新企业：{result.companies.join("、")}</p>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="flex flex-col">
          {result.warnings.map((wm) => (
            <li
              key={wm}
              className="flex items-baseline gap-2 border-l-2 py-1 pl-2"
              style={{ borderColor: "var(--signal-warn)" }}
            >
              <span className="tech text-[12px]" style={{ color: "var(--signal-warn)" }}>
                warn
              </span>
              <span className="text-[12.5px] text-muted-foreground">{wm}</span>
            </li>
          ))}
        </ul>
      )}
      {result.errors && result.errors.length > 0 && (
        <ul className="flex flex-col">
          {result.errors.slice(0, 20).map((em) => (
            <li
              key={em}
              className="flex items-baseline gap-2 border-l-2 py-1 pl-2"
              style={{ borderColor: "var(--signal-bad)" }}
            >
              <span className="tech text-[12px]" style={{ color: "var(--signal-bad)" }}>
                err
              </span>
              <span className="text-[12.5px] text-muted-foreground">{em}</span>
            </li>
          ))}
          {result.errors.length > 20 && (
            <li className="tech py-1 pl-2 text-[12px] text-muted-foreground">…共 {result.errors.length} 条错误</li>
          )}
        </ul>
      )}
    </div>
  );
}
