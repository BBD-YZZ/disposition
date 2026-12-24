"use client";

import * as React from "react";

import { PlusIcon, RefreshCwIcon, ServerIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Deck, DeckCell, DeckGrid, PageHeader, RailRow, SectionBand, Signal, Split } from "@/components/instrument";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, MCPServer, MCPTool } from "@/lib/types";

type Transport = "stdio" | "http" | "sse";
type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
};
const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
};

const mcpSecretRef = (name: string) => `\${DISPOSITION_MCP_SECRET_${name}}`;

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MCPServer | null>(null); // null = add mode
  const [tab, setTab] = React.useState<"config" | "tools">("config");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [presetDefaultDisabled, setPresetDefaultDisabled] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [detailTools, setDetailTools] = React.useState<MCPTool[]>([]);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailRefreshing, setDetailRefreshing] = React.useState(false);

  const load = React.useCallback(() => {
    api.agents().then(setAgents).catch(() => {});
    api
      .mcpServers()
      .then((ss) => {
        setServers(ss);
        ss.forEach((s) =>
          api
            .resourceVisibility("mcp", s.id)
            .then((ids) => setVisibility((v) => ({ ...v, [s.id]: ids })))
            .catch(() => {}),
        );
      })
      .catch(() => {});
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  const activeId = (selectedId && servers.some((s) => s.id === selectedId) ? selectedId : servers[0]?.id) ?? null;

  // 右栏工具清单：跟随左栏选中项取一次工具详情，只用于展示。
  React.useEffect(() => {
    if (!activeId) {
      setDetailTools([]);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    api
      .mcpTools(activeId)
      .then((t) => {
        if (!cancelled) setDetailTools(t);
      })
      .catch(() => {
        if (!cancelled) setDetailTools([]);
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeId]);

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    setEditing(null);
    setPresetDefaultDisabled(false);
    setForm(emptyForm);
    setTools([]);
    setTab("config");
    setOpen(true);
  }

  function openZAPPreset() {
    setEditing(null);
    setPresetDefaultDisabled(true);
    setTools([]);
    setTab("config");
    setForm({
      name: "OWASP ZAP",
      transport: "http",
      command: "",
      args: "",
      url: "http://127.0.0.1:8282",
      env: `Authorization=${mcpSecretRef("ZAP_KEY")}`,
      insecure: false,
    });
    setOpen(true);
  }

  function openEdit(s: MCPServer) {
    setEditing(s);
    setPresetDefaultDisabled(false);
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: (s.args ?? []).join(" "),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
    });
    setTab("config");
    setOpen(true);
    loadTools(s.id);
  }

  async function loadTools(id: number) {
    setToolsLoading(true);
    try {
      setTools(await api.mcpTools(id));
    } catch {
      setTools([]);
    } finally {
      setToolsLoading(false);
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error("请填写名称");
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error("请填写命令");
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error("请填写远程 URL");
      return;
    }
    setSaving(true);
    try {
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parseEnv(form.env), // 远程模式下 env 即请求头
              insecure: form.insecure,
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: form.args.trim() ? form.args.trim().split(/\s+/) : [],
              env: parseEnv(form.env),
              insecure: false,
            };
      await api.saveMcpServer({
        ...(editing ? { id: editing.id } : {}),
        name: form.name.trim(),
        enabled: editing ? editing.enabled : !presetDefaultDisabled,
        ...base,
      });
      toast.success(editing ? "已保存" : "已添加 MCP 服务器");
      if (!editing) setOpen(false);
      load();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!editing) return;
    setRefreshing(true);
    try {
      const t = await api.refreshMcpServer(editing.id);
      setTools(t);
      toast.success(`发现 ${t.length} 个工具`);
      load();
    } catch (e) {
      toast.error("刷新失败：" + (e as Error).message);
    } finally {
      setRefreshing(false);
    }
  }

  // 右栏「刷新工具」：重新握手这台服务器，拿一份最新的工具清单，不打开编辑面板。
  async function refreshDetail() {
    if (!activeId || detailRefreshing) return;
    setDetailRefreshing(true);
    try {
      const t = await api.refreshMcpServer(activeId);
      setDetailTools(t);
      toast.success(`发现 ${t.length} 个工具`);
      load();
    } catch (e) {
      toast.error("刷新失败：" + (e as Error).message);
    } finally {
      setDetailRefreshing(false);
    }
  }

  async function removeServer(s: MCPServer) {
    try {
      await api.deleteMcpServer(s.id);
      toast.success(`已删除：${s.name}`);
      setOpen(false);
      load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  async function toggleEnabled(s: MCPServer) {
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(`${on ? "取消" : "授予"}「${agentName}」可见`);
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>传输方式</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              stdio（本地）
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              http（远程）
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              sse（旧版）
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">名称</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">命令</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">参数（空格分隔）</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">远程 URL</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={form.insecure}
                onCheckedChange={(v) => setF({ insecure: v === true })}
              />
              跳过 TLS 证书校验（自签证书）
            </label>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? "请求头（每行 KEY=VALUE，如 Authorization=Bearer xxx）"
              : "环境变量（每行 KEY=VALUE）"}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={
              form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"
            }
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
      </div>
    );
  }

  function renderTools() {
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">{tools.length} 个工具</span>
          <Button size="sm" variant="outline" disabled={refreshing} onClick={refreshTools}>
            <RefreshCwIcon className={refreshing ? "animate-spin" : ""} /> 刷新列表
          </Button>
        </div>
        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">加载中…</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">尚未发现工具，点击刷新重新获取。</p>
        ) : (
          <div className="flex flex-col divide-y">
            {tools.map((t) => (
              <div key={t.name} className="py-2.5">
                <div className="flex items-center justify-between gap-3">
                  <code className="font-mono text-sm">{t.name}</code>
                  <span
                    className="text-muted-foreground shrink-0 text-xs"
                    title="已发起的调用次数，包括返回错误的调用"
                  >
                    调用 {t.calls ?? 0} 次
                  </span>
                </div>
                {t.description && (
                  <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">
                    {t.description}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  const connected = servers.filter((s) => s.enabled).length;
  const toolTotal = servers.reduce((n, s) => n + (s.tools?.length ?? 0), 0);
  const anomalies = servers.filter((s) => s.enabled && !s.tools?.length).length;
  const selected = servers.find((s) => s.id === activeId) ?? servers[0] ?? null;
  const railTone = (s: MCPServer): "ok" | "warn" | "bad" => (!s.enabled ? "warn" : s.tools?.length ? "ok" : "bad");
  const endpointOf = (s: MCPServer) =>
    s.transport === "stdio" ? [s.command, ...(s.args ?? [])].filter(Boolean).join(" ") : (s.url ?? "");

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        index="10"
        channel="MCP / SERVERS"
        title="协议扩展"
        subtitle="外部 MCP 工具服务器 · 按 Agent 授权可见"
        meta={
          <>
            <Signal tone={connected ? "ok" : "warn"} label={`${connected} 台已连接`} pulse={false} />
            <span className="tech text-[12px] text-muted-foreground">共 {servers.length} 台</span>
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" onClick={openAdd}>
              <PlusIcon /> 添加扩展
            </Button>
            {!servers.some((s) => s.name === "OWASP ZAP") && (
              <Button size="sm" variant="outline" onClick={openZAPPreset}>
                <PlusIcon /> OWASP ZAP 预设
              </Button>
            )}
          </div>
        }
      />

      <DeckGrid cols={4}>
        <DeckCell label="服务器" value={servers.length} unit="台" hint="已配置的 MCP 服务器" tone="primary" />
        <DeckCell
          label="已连接"
          value={connected}
          unit="台"
          hint={servers.length - connected ? `${servers.length - connected} 台未启用` : "全部启用"}
          tone="ok"
        />
        <DeckCell label="工具" value={toolTotal} unit="个" hint="已发现的工具总数" tone="trace" />
        <DeckCell
          label="异常"
          value={anomalies}
          unit="台"
          hint={anomalies ? "已启用但未发现工具" : "无异常"}
          tone={anomalies ? "bad" : "ok"}
        />
      </DeckGrid>

      <Deck index="02" title="服务器清单" hint={`${servers.length} 台`}>
        {servers.length === 0 ? (
          <p className="tech border border-border/65 py-10 text-center text-[12.5px] text-muted-foreground">
            （暂无 MCP 服务器 · 点击右上「添加扩展」接入）
          </p>
        ) : (
          <Split
            rail={
              <div className="flex flex-col">
                {servers.map((s, i) => (
                  <RailRow
                    key={s.id}
                    index={String(i + 1).padStart(2, "0")}
                    title={s.name}
                    tone={railTone(s)}
                    active={selected?.id === s.id}
                    onClick={() => setSelectedId(s.id)}
                    meta={
                      <>
                        <span className="tech">{s.transport}</span>
                        <span className="truncate">{endpointOf(s) || "—"}</span>
                      </>
                    }
                  />
                ))}
              </div>
            }
          >
            {selected && (
              <div className="flex min-w-0 flex-col gap-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <ServerIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      <span className="truncate font-medium text-[15px]">{selected.name}</span>
                      <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
                        {selected.transport}
                      </Badge>
                      <Signal
                        tone={selected.enabled ? "ok" : "warn"}
                        label={selected.enabled ? "已启用" : "已停用"}
                        pulse={false}
                      />
                    </div>
                    <p className="tech mt-1 truncate text-[12px] text-muted-foreground">
                      {endpointOf(selected) || "—"}
                    </p>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">
                    <label className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
                      <Switch
                        checked={selected.enabled}
                        onCheckedChange={() => toggleEnabled(selected)}
                        aria-label="启用该扩展"
                      />
                      启用
                    </label>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={detailRefreshing}
                      onClick={() => void refreshDetail()}
                    >
                      <RefreshCwIcon className={detailRefreshing ? "animate-spin" : ""} /> 刷新工具
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => openEdit(selected)}>
                      编辑配置
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-muted-foreground hover:text-destructive"
                      onClick={() => void removeServer(selected)}
                    >
                      <Trash2Icon className="size-3.5" /> 删除扩展
                    </Button>
                  </div>
                </div>

                <SectionBand index="01" label="连接信息" note={`${detailTools.length} 个工具`} />
                <dl className="grid grid-cols-[96px_minmax(0,1fr)] gap-x-4 gap-y-2 text-[12.5px]">
                  <dt className="mono-label text-[12px]">传输方式</dt>
                  <dd className="tech">{selected.transport}</dd>
                  <dt className="mono-label text-[12px]">{selected.transport === "stdio" ? "COMMAND" : "URL"}</dt>
                  <dd className="tech truncate">
                    {selected.transport === "stdio" ? selected.command || "—" : selected.url || "—"}
                  </dd>
                  {selected.transport === "stdio" && (
                    <>
                      <dt className="mono-label text-[12px]">参数</dt>
                      <dd className="tech truncate">{(selected.args ?? []).join(" ") || "—"}</dd>
                    </>
                  )}
                  <dt className="mono-label text-[12px]">{selected.transport === "stdio" ? "环境变量" : "请求头"}</dt>
                  <dd className="tech">{Object.keys(selected.env ?? {}).length} 项</dd>
                  <dt className="mono-label text-[12px]">调用</dt>
                  <dd className="readout">{selected.calls ?? 0}</dd>
                  {selected.transport !== "stdio" && (
                    <>
                      <dt className="mono-label text-[12px]">TLS</dt>
                      <dd>{selected.insecure ? "跳过证书校验" : "校验证书"}</dd>
                    </>
                  )}
                </dl>

                <SectionBand index="02" label="可见范围" note="按 Agent 授权" />
                {agents.length === 0 ? (
                  <p className="tech text-[12.5px] text-muted-foreground">（暂无 Agent）</p>
                ) : (
                  <div className="flex flex-wrap gap-x-5 gap-y-2">
                    {agents.map((a) => (
                      <label key={a.key} className="flex cursor-pointer items-center gap-2 text-[12.5px]">
                        <Checkbox
                          checked={(visibility[selected.id] ?? []).includes(a.id)}
                          onCheckedChange={() => toggleVisibility(selected.id, a.id, a.name)}
                        />
                        {a.name}
                      </label>
                    ))}
                  </div>
                )}

                <SectionBand index="03" label="工具" note={detailLoading ? "读取中" : `${detailTools.length} 个`} />
                {detailLoading ? (
                  <p className="tech text-[12.5px] text-muted-foreground">加载中…</p>
                ) : detailTools.length === 0 ? (
                  <p className="tech border border-border/65 px-3 py-4 text-center text-[12.5px] text-muted-foreground">
                    尚未发现工具 · 点击上方「刷新工具」重新获取
                  </p>
                ) : (
                  <div className="divide-y divide-border/50 border border-border/65">
                    {detailTools.map((t, i) => (
                      <div key={t.name} className="flex items-baseline gap-3 px-3 py-2.5">
                        <span className="index-num w-6 shrink-0 text-[12px]">{String(i + 1).padStart(2, "0")}</span>
                        <code className="shrink-0 font-mono text-[13px]">{t.name}</code>
                        <span
                          className="min-w-0 flex-1 truncate text-[12.5px] text-muted-foreground"
                          title={t.description}
                        >
                          {t.description || "（无描述）"}
                        </span>
                        <span
                          className="flex shrink-0 items-baseline gap-1.5"
                          title="已发起的调用次数，包括返回错误的调用"
                        >
                          <span className="mono-label text-[12px]">调用</span>
                          <span className="readout text-[12.5px]">{t.calls ?? 0}</span>
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </Split>
        )}
      </Deck>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent
          side="right"
          className="w-full data-[side=right]:sm:max-w-lg"
        >
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : "添加协议扩展"}</SheetTitle>
            <SheetDescription>
              stdio 的 env 是子进程环境变量；http/sse 的 env 是请求头。使用 {mcpSecretRef("NAME")} 引用 Disposition
              进程环境变量中的凭据。
              {presetDefaultDisabled && " 此预设保存后默认关闭且不授权给任何 Agent。"}
            </SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as "config" | "tools")}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">连接配置</TabsTrigger>
                <TabsTrigger value="tools">
                  工具列表{tools.length ? `（${tools.length}）` : ""}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={saving}>
                    保存配置
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={saving}>
                  <PlusIcon /> 添加扩展
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
