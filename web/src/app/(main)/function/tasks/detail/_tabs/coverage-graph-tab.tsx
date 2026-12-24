"use client";

import * as React from "react";
import {
  AppWindow,
  Building2,
  Globe,
  Link2,
  type LucideIcon,
  Maximize2,
  Pause,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  Server,
  Waypoints,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import type { CoverageAssetRef, CoverageAssetRefs, CoverageGraphEdge, CoverageGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

import { NEBULA_DARK, NebulaCanvas, type NebulaNodeInput, type NebulaSceneNode } from "./coverage-nebula";

// 每个父节点下、同一类型的子节点默认展示的数量；超出折叠，"展示更多"每次再拉这么多。
const FOLD_LIMIT = 8;
const FOLD_STEP = 8;

type Kind = CoverageGraphNode["kind"];

type KindMeta = { label: string; icon: LucideIcon; iconBg: string; hex: string; size: number };

const kindMeta: Record<Kind, KindMeta> = {
  company: { label: "公司", icon: Building2, iconBg: "bg-slate-500", hex: "#64748b", size: 46 },
  root_domain: { label: "根域名", icon: Globe, iconBg: "bg-indigo-500", hex: "#6366f1", size: 38 },
  subdomain: { label: "子域名", icon: Waypoints, iconBg: "bg-blue-500", hex: "#3b82f6", size: 30 },
  ip: { label: "IP", icon: Server, iconBg: "bg-cyan-600", hex: "#0891b2", size: 28 },
  service: { label: "服务", icon: Radio, iconBg: "bg-amber-500", hex: "#f59e0b", size: 26 },
  app: { label: "App", icon: AppWindow, iconBg: "bg-fuchsia-500", hex: "#d946ef", size: 26 },
  endpoint: { label: "端点", icon: Link2, iconBg: "bg-rose-500", hex: "#f43f5e", size: 20 },
};

const kindHex = (kind: string) => kindMeta[kind as Kind]?.hex ?? "#64748b";

// ---------------------------------------------------------------------------
// Folding: full graph → currently-visible node/edge set (自顶向下级联折叠)。
// ---------------------------------------------------------------------------
type FoldNode = {
  fold: true;
  key: string;
  groupId: string;
  parentKey: string;
  kind: Kind;
  hidden: CoverageGraphNode[];
};
type AssetRenderNode = { fold: false; key: string; kind: Kind; node: CoverageGraphNode };
type RenderNode = AssetRenderNode | FoldNode;

function sortChildren(a: CoverageGraphNode, b: CoverageGraphNode): number {
  if (a.tested !== b.tested) return a.tested ? -1 : 1;
  return (a.label || "").localeCompare(b.label || "");
}

function computeVisible(
  nodes: CoverageGraphNode[],
  edges: CoverageGraphEdge[],
  expanded: Map<string, number>,
): { renderNodes: RenderNode[]; renderEdges: CoverageGraphEdge[] } {
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const parentOf = new Map<string, string>();
  const childrenOf = new Map<string, string[]>();
  for (const e of edges) {
    if (!byKey.has(e.src) || !byKey.has(e.dst)) continue;
    if (!parentOf.has(e.src)) parentOf.set(e.src, e.dst);
    const arr = childrenOf.get(e.dst);
    if (arr) arr.push(e.src);
    else childrenOf.set(e.dst, [e.src]);
  }

  const renderNodes: RenderNode[] = [];
  const visible = new Set<string>();
  const foldNodes: FoldNode[] = [];

  const queue: string[] = [];
  for (const n of nodes) {
    if (!parentOf.has(n.key)) {
      queue.push(n.key);
      visible.add(n.key);
    }
  }

  for (let qi = 0; qi < queue.length; qi++) {
    const parent = queue[qi];
    const kids = childrenOf.get(parent) ?? [];
    if (kids.length === 0) continue;
    const groups = new Map<Kind, CoverageGraphNode[]>();
    for (const ck of kids) {
      const cn = byKey.get(ck);
      if (!cn) continue;
      const g = groups.get(cn.kind);
      if (g) g.push(cn);
      else groups.set(cn.kind, [cn]);
    }
    for (const [kind, arr] of groups) {
      arr.sort(sortChildren);
      const groupId = `${parent}::${kind}`;
      const shown = expanded.get(groupId) ?? FOLD_LIMIT;
      const visibleChildren = arr.slice(0, shown);
      const hidden = arr.slice(shown);
      for (const c of visibleChildren) {
        if (!visible.has(c.key)) {
          visible.add(c.key);
          queue.push(c.key);
        }
      }
      if (hidden.length > 0) {
        foldNodes.push({ fold: true, key: `fold:${groupId}`, groupId, parentKey: parent, kind, hidden });
      }
    }
  }

  for (const n of nodes) {
    if (visible.has(n.key)) renderNodes.push({ fold: false, key: n.key, kind: n.kind, node: n });
  }
  const renderEdges: CoverageGraphEdge[] = edges.filter((e) => visible.has(e.src) && visible.has(e.dst));
  for (const f of foldNodes) {
    renderNodes.push(f);
    renderEdges.push({ src: f.key, dst: f.parentKey });
  }
  return { renderNodes, renderEdges };
}

// 图里的节点文案：服务不显示完整 URL，只显示 端口·标题·状态码；端点只显示 path。
function graphLabel(n: CoverageGraphNode): string {
  if (n.kind === "service") {
    const parts: string[] = [];
    if (n.port) parts.push(`:${n.port}`);
    if (n.page_title) parts.push(n.page_title);
    if (n.status_code) parts.push(String(n.status_code));
    return parts.length ? parts.join(" · ") : n.domain || n.ip || n.label;
  }
  if (n.kind === "endpoint" && n.url) {
    try {
      return new URL(n.url).pathname || "/";
    } catch {
      /* 非法 URL：回退到完整 label */
    }
  }
  return n.label;
}

// ---------------------------------------------------------------------------
// 抽屉：资产节点看详情；折叠节点看隐藏列表 + "展示更多"。
// ---------------------------------------------------------------------------
function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start gap-3 py-1 text-sm">
      <span className="text-muted-foreground w-16 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function RefList({ title, items }: { title: string; items: CoverageAssetRef[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <h4 className="text-muted-foreground mb-1 text-xs font-medium">
        {title}（{items.length}）
      </h4>
      <div className="flex flex-col gap-1">
        {items.map((r) => (
          <div
            key={`${r.kind}-${r.id}`}
            className="flex flex-wrap items-start gap-2 rounded-md bg-muted/50 px-2 py-1.5 text-xs"
          >
            <span className="shrink-0 font-mono text-muted-foreground">#{r.id}</span>
            {r.state && <span className="shrink-0 text-muted-foreground">{r.state}</span>}
            <span className="min-w-32 flex-1 break-words text-foreground">{r.summary || "—"}</span>
            {r.inherited && r.source_task_id && (
              <Badge variant="outline" className="shrink-0">
                来源 #{r.source_task_id} · 只读
              </Badge>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function AssetSheet({
  node,
  taskId,
  onOpenChange,
}: {
  node: CoverageGraphNode | null;
  taskId: string;
  onOpenChange: (open: boolean) => void;
}) {
  const meta = node ? kindMeta[node.kind] : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const [refs, setRefs] = React.useState<CoverageAssetRefs | null>(null);

  React.useEffect(() => {
    setRefs(null);
    if (!node?.asset_id) return;
    let cancelled = false;
    api
      .taskAssetRefs(taskId, node.asset_id)
      .then((r) => {
        if (!cancelled) setRefs(r);
      })
      .catch(() => {
        /* 无关联或出错：不展示该区块 */
      });
    return () => {
      cancelled = true;
    };
  }, [node, taskId]);
  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                  <span className="text-muted-foreground truncate font-mono text-xs" title={node.label}>
                    {node.label}
                  </span>
                </div>
              </div>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">属性</h4>
                  <DetailRow label="类型">{meta.label}</DetailRow>
                  <DetailRow label="测试状态">
                    {node.in_scope ? (
                      node.tested ? (
                        <span className="text-[var(--signal-ok)]">已测试</span>
                      ) : (
                        <span className="text-muted-foreground">未测试</span>
                      )
                    ) : (
                      <span className="text-muted-foreground">范围外（连接节点）</span>
                    )}
                  </DetailRow>
                  <DetailRow label="域名">{node.domain}</DetailRow>
                  <DetailRow label="根域名">{node.root_domain}</DetailRow>
                  <DetailRow label="IP">{node.ip}</DetailRow>
                  <DetailRow label="端口">{node.port ? node.port : undefined}</DetailRow>
                  <DetailRow label="URL">
                    {node.url ? <span className="font-mono text-xs break-all">{node.url}</span> : undefined}
                  </DetailRow>
                  <DetailRow label="标题">{node.page_title}</DetailRow>
                  <DetailRow label="状态码">{node.status_code ? node.status_code : undefined}</DetailRow>
                  <DetailRow label="App">{node.app_name}</DetailRow>
                  <DetailRow label="资产ID">
                    {node.asset_id ? <span className="font-mono text-xs">{node.asset_id}</span> : undefined}
                  </DetailRow>
                </section>
                {refs && (refs.intents.length > 0 || refs.facts.length > 0 || refs.findings.length > 0) && (
                  <section className="flex flex-col gap-3 border-t pt-3">
                    <RefList title="关联意图" items={refs.intents} />
                    <RefList title="关联事实" items={refs.facts} />
                    <RefList title="关联发现" items={refs.findings} />
                  </section>
                )}
                <section className="border-t pt-3">
                  <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">原始数据</h4>
                  <pre className="bg-muted/50 text-foreground max-w-full overflow-hidden rounded-md border p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                    {raw}
                  </pre>
                </section>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function FoldSheet({
  fold,
  onOpenChange,
  onShowMore,
  onPick,
}: {
  fold: FoldNode | null;
  onOpenChange: (open: boolean) => void;
  onShowMore: (groupId: string) => void;
  onPick: (n: CoverageGraphNode) => void;
}) {
  const meta = fold ? kindMeta[fold.kind] : null;
  const Icon = meta?.icon;
  return (
    <Sheet open={fold !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {fold && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <SheetTitle className="text-base">
                未展示的{meta.label}（{fold.hidden.length}）
              </SheetTitle>
              <p className="text-muted-foreground text-xs">已测优先展示。点「展示更多」把下一批拉进星云。</p>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex flex-col gap-1 p-3">
                {fold.hidden.map((n) => (
                  <button
                    key={n.key}
                    type="button"
                    onClick={() => onPick(n)}
                    className="hover:bg-accent flex items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm"
                  >
                    <span
                      className={cn(
                        "flex size-5 shrink-0 items-center justify-center rounded",
                        n.tested ? meta.iconBg : "bg-neutral-400 dark:bg-neutral-600",
                      )}
                    >
                      <Icon className="size-3 text-white" />
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs" title={n.label}>
                      {n.label}
                    </span>
                    {n.tested && <span className="size-1.5 shrink-0 rounded-full bg-emerald-500" />}
                  </button>
                ))}
              </div>
            </ScrollArea>
            <div className="border-t p-3">
              <Button className="w-full" variant="outline" onClick={() => onShowMore(fold.groupId)}>
                展示更多（+{FOLD_STEP}）
              </Button>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

/** 底部读数格：标签 + 数字，用于星云下方的覆盖概览条（面板恒为深空底，故固定浅色字）。 */
function Readout({ label, value, tone }: { label: string; value: React.ReactNode; tone?: "ok" | "warn" }) {
  return (
    <div className="flex min-w-[74px] flex-col items-center gap-1 px-4 py-0.5">
      <span className="text-[10px] tracking-[0.16em] text-slate-500 uppercase">{label}</span>
      <span
        className={cn(
          "readout text-lg leading-none tabular-nums text-slate-100",
          tone === "ok" && "text-emerald-400",
          tone === "warn" && "text-amber-400",
        )}
      >
        {value}
      </span>
    </div>
  );
}

// ---------------------------------------------------------------------------
function GraphInner({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  const [data, setData] = React.useState<{ nodes: CoverageGraphNode[]; edges: CoverageGraphEdge[] } | null>(null);
  const [expanded, setExpanded] = React.useState<Map<string, number>>(new Map());
  const [selectedAsset, setSelectedAsset] = React.useState<CoverageGraphNode | null>(null);
  const [selectedFoldId, setSelectedFoldId] = React.useState<string | null>(null);
  const [hover, setHover] = React.useState<{ node: NebulaSceneNode; x: number; y: number } | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [autoRotate, setAutoRotate] = React.useState(true);
  const [zoomSignal, setZoomSignal] = React.useState(0);
  const [resetSignal, setResetSignal] = React.useState(0);
  const wrapRef = React.useRef<HTMLDivElement>(null);

  const fetchGraph = React.useCallback(() => {
    setLoading(true);
    api
      .taskCoverageGraph(taskId)
      .then((g) => {
        // 资产覆盖度功能关闭(B1)：仍出图，但抹平 tested 状态——不显示测试进度、不做已测高亮。
        const nodes = coverageEnabled ? (g.nodes ?? []) : (g.nodes ?? []).map((n) => ({ ...n, tested: false }));
        setData({ nodes, edges: g.edges ?? [] });
      })
      .catch(() => {
        /* 保留上一次数据 */
      })
      .finally(() => setLoading(false));
  }, [taskId, coverageEnabled]);

  React.useEffect(() => {
    fetchGraph();
  }, [fetchGraph]);

  const { renderNodes, renderEdges } = React.useMemo(
    () =>
      data
        ? computeVisible(data.nodes, data.edges, expanded)
        : { renderNodes: [] as RenderNode[], renderEdges: [] as CoverageGraphEdge[] },
    [data, expanded],
  );

  const nebulaNodes = React.useMemo<NebulaNodeInput[]>(() => {
    const parentOf = new Map<string, string>();
    for (const e of renderEdges) if (!parentOf.has(e.src)) parentOf.set(e.src, e.dst);
    return renderNodes.map((rn) => {
      const label = rn.fold ? `还有 ${rn.hidden.length} 个${kindMeta[rn.kind].label}` : graphLabel(rn.node) || kindMeta[rn.kind].label;
      return {
        key: rn.key,
        label,
        kind: rn.kind,
        tested: rn.fold ? false : rn.node.tested,
        inScope: rn.fold ? false : rn.node.in_scope,
        fold: rn.fold,
        count: rn.fold ? rn.hidden.length : undefined,
        parentKey: parentOf.get(rn.key) ?? null,
      };
    });
  }, [renderNodes, renderEdges]);

  const renderMap = React.useMemo(() => {
    const m = new Map<string, RenderNode>();
    for (const rn of renderNodes) m.set(rn.key, rn);
    return m;
  }, [renderNodes]);

  const handleHover = React.useCallback((node: NebulaSceneNode | null, pos?: { x: number; y: number }) => {
    setHover(node && pos ? { node, x: pos.x, y: pos.y } : null);
  }, []);

  const handlePick = React.useCallback(
    (node: NebulaSceneNode) => {
      const rn = renderMap.get(node.key);
      if (!rn) return;
      setHover(null);
      if (rn.fold) setSelectedFoldId(rn.key);
      else setSelectedAsset(rn.node);
    },
    [renderMap],
  );

  const showMore = React.useCallback((groupId: string) => {
    setExpanded((prev) => {
      const m = new Map(prev);
      m.set(groupId, (m.get(groupId) ?? FOLD_LIMIT) + FOLD_STEP);
      return m;
    });
  }, []);

  const selectedFold =
    selectedFoldId != null
      ? ((renderNodes.find((n) => n.fold && n.key === selectedFoldId) as FoldNode | undefined) ?? null)
      : null;
  React.useEffect(() => {
    if (selectedFoldId != null && !selectedFold) setSelectedFoldId(null);
  }, [selectedFoldId, selectedFold]);

  const total = data?.nodes.length ?? 0;
  const tested = data?.nodes.filter((n) => n.in_scope && n.tested).length ?? 0;
  const inScope = data?.nodes.filter((n) => n.in_scope).length ?? 0;
  const pct = inScope > 0 ? Math.round((tested / inScope) * 100) : 0;

  const hoverMeta = hover ? kindMeta[hover.node.kind as Kind] : null;

  return (
    <div ref={wrapRef} className="relative h-full w-full overflow-hidden bg-[#020617]">
      {/* 深空底色 + 网格 + 角落准星：这块可视化恒为深空，避免浅色主题下星云发灰。 */}
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0"
        style={{
          background: "radial-gradient(ellipse 58% 56% at 50% 50%, rgba(14,116,144,0.3), #020617 74%)",
        }}
      />
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0"
        style={{
          backgroundImage:
            "linear-gradient(rgba(56,189,248,0.07) 1px, transparent 1px), linear-gradient(90deg, rgba(56,189,248,0.07) 1px, transparent 1px)",
          backgroundSize: "56px 56px",
          maskImage: "radial-gradient(ellipse at center, black 22%, transparent 74%)",
          WebkitMaskImage: "radial-gradient(ellipse at center, black 22%, transparent 74%)",
        }}
      />
      <span aria-hidden className="pointer-events-none absolute top-1 left-1 size-3 border-cyan-400/50 border-t border-l" />
      <span aria-hidden className="pointer-events-none absolute top-1 right-1 size-3 border-cyan-400/50 border-t border-r" />
      <span aria-hidden className="pointer-events-none absolute bottom-1 left-1 size-3 border-cyan-400/50 border-b border-l" />
      <span aria-hidden className="pointer-events-none absolute right-1 bottom-1 size-3 border-cyan-400/50 border-r border-b" />

      {nebulaNodes.length > 0 && (
        <NebulaCanvas
          nodes={nebulaNodes}
          palette={NEBULA_DARK}
          kindHex={kindHex}
          selectedKey={selectedAsset?.key ?? selectedFoldId}
          onPick={handlePick}
          onHover={handleHover}
          autoRotate={autoRotate}
          zoomSignal={zoomSignal}
          resetSignal={resetSignal}
        />
      )}

      {nebulaNodes.length === 0 && (
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 text-center">
          <span className="tech text-[11px] tracking-[0.24em] text-slate-500">ASSET COVERAGE</span>
          <p className="text-sm text-slate-400">{loading ? "正在构建覆盖星云…" : "暂无范围内资产（先锚定任务范围）"}</p>
        </div>
      )}

      {/* 左上标题 + 图例 */}
      <div className="pointer-events-none absolute top-4 left-4 flex max-w-[340px] flex-col gap-2">
        <div>
          <span className="tech text-[10px] tracking-[0.28em] text-cyan-300/80">ASSET COVERAGE</span>
          <div className="mt-0.5 flex items-center gap-2">
            <h3 className="text-base font-semibold tracking-tight text-slate-100">资产覆盖星云</h3>
            <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
              <span className={cn("size-1.5 rounded-full", loading ? "animate-pulse bg-amber-400" : "bg-emerald-400")} />
              {loading ? "同步中" : "已同步"}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400">
          {(Object.keys(kindMeta) as Kind[]).map((k) => (
            <span key={k} className="inline-flex items-center gap-1.5">
              <span className="size-1.5 rounded-full" style={{ background: kindMeta[k].hex, boxShadow: `0 0 6px ${kindMeta[k].hex}` }} />
              {kindMeta[k].label}
            </span>
          ))}
          {coverageEnabled && (
            <>
              <span className="inline-flex items-center gap-1.5">
                <span className="size-1.5 rounded-full bg-emerald-400 shadow-[0_0_6px_#34d399]" /> 已测
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="size-1.5 rounded-full bg-slate-500" /> 未测
              </span>
            </>
          )}
          <span className="inline-flex items-center gap-1.5">
            <span className="size-1.5 rounded-full border border-dashed border-cyan-400/60" /> 范围外
          </span>
        </div>
      </div>

      {/* 右上视角控制 */}
      <div className="absolute top-3 right-3 flex items-center gap-1.5">
        <Button
          variant="outline"
          size="sm"
          className="h-7 gap-1 border-cyan-400/25 bg-slate-950/55 px-2 text-[11px] text-slate-200 backdrop-blur hover:bg-slate-900/70 hover:text-white"
          onClick={() => setAutoRotate((v) => !v)}
        >
          {autoRotate ? <Pause className="size-3" /> : <Play className="size-3" />}
          {autoRotate ? "暂停旋转" : "自动旋转"}
        </Button>
        <Button
          variant="outline"
          size="sm"
          className="h-7 gap-1 border-cyan-400/25 bg-slate-950/55 px-2 text-[11px] text-slate-200 backdrop-blur hover:bg-slate-900/70 hover:text-white"
          onClick={() => setZoomSignal((v) => v + 1)}
        >
          <Maximize2 className="size-3" /> 适配视图
        </Button>
        <Button
          variant="outline"
          size="sm"
          className="h-7 gap-1 border-cyan-400/25 bg-slate-950/55 px-2 text-[11px] text-slate-200 backdrop-blur hover:bg-slate-900/70 hover:text-white"
          onClick={() => setResetSignal((v) => v + 1)}
        >
          <RotateCcw className="size-3" /> 重置视角
        </Button>
        <Button
          variant="outline"
          size="sm"
          className="h-7 gap-1 border-cyan-400/25 bg-slate-950/55 px-2 text-[11px] text-slate-200 backdrop-blur hover:bg-slate-900/70 hover:text-white"
          onClick={fetchGraph}
          disabled={loading}
        >
          <RefreshCw className={cn("size-3", loading && "animate-spin")} /> 刷新图谱
        </Button>
      </div>

      {/* 底部覆盖读数条 */}
      {total > 0 && (
        <div className="absolute bottom-3 left-1/2 -translate-x-1/2">
          <div className="flex items-stretch divide-x divide-cyan-400/15 rounded-lg border border-cyan-400/20 bg-slate-950/70 shadow-[0_16px_40px_-22px_rgba(34,211,238,0.55)] backdrop-blur-md">
            <Readout label="总资产" value={total} />
            <Readout label="范围内" value={inScope} />
            <Readout label="已测" value={coverageEnabled ? tested : "—"} tone="ok" />
            <Readout label="覆盖" value={coverageEnabled ? `${pct}%` : "—"} />
            <Readout label="未测" value={coverageEnabled ? Math.max(0, inScope - tested) : "—"} tone="warn" />
          </div>
        </div>
      )}

      <p className="tech pointer-events-none absolute top-12 right-3 text-[10px] tracking-wider text-slate-500">
        拖拽旋转 · 滚轮缩放 · 点击查看
      </p>

      {/* 悬停信息卡：贴在被 hover 的节点上方 */}
      {hover && hoverMeta && (
        <div
          className="pointer-events-none absolute z-10 w-[220px] -translate-x-1/2 rounded-lg border border-cyan-400/25 bg-slate-950/85 p-2.5 text-slate-200 shadow-[0_12px_32px_-16px_rgba(8,145,178,0.6)] backdrop-blur-md"
          style={{
            left: Math.min(Math.max(hover.x, 118), Math.max(118, (wrapRef.current?.clientWidth ?? 9999) - 118)),
            top: Math.max(12, hover.y - 96),
          }}
        >
          <div className="flex items-center gap-2">
            <span
              className="flex size-5 shrink-0 items-center justify-center rounded"
              style={{ background: hoverMeta.hex }}
            >
              <hoverMeta.icon className="size-3 text-white" />
            </span>
            <span className="text-[11px] text-slate-400">{hoverMeta.label}</span>
            <span className="ml-auto text-[10px]">
              {hover.node.fold ? (
                <span className="text-slate-400">折叠 {hover.node.count ?? 0} 个</span>
              ) : hover.node.tested ? (
                <span className="text-emerald-400">已测</span>
              ) : hover.node.inScope ? (
                <span className="text-slate-400">未测</span>
              ) : (
                <span className="text-slate-500">范围外</span>
              )}
            </span>
          </div>
          <p className="mt-1.5 line-clamp-2 font-mono text-[11px] leading-snug break-all text-slate-100">{hover.node.label}</p>
          <p className="mt-1 text-[10px] text-slate-500">{hover.node.fold ? "点击查看未展示列表" : "点击查看资产详情"}</p>
        </div>
      )}

      <AssetSheet node={selectedAsset} taskId={taskId} onOpenChange={(o) => !o && setSelectedAsset(null)} />
      <FoldSheet
        fold={selectedFold}
        onOpenChange={(o) => !o && setSelectedFoldId(null)}
        onShowMore={showMore}
        onPick={(n) => {
          setSelectedFoldId(null);
          setSelectedAsset(n);
        }}
      />
    </div>
  );
}

export function CoverageGraphTab({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  return (
    <Card className="border-cyan-400/15 bg-[#020617] py-0 shadow-[0_24px_60px_-32px_rgba(34,211,238,0.45)]">
      <CardContent className="p-0">
        <div className="h-[72vh] w-full overflow-hidden rounded-xl">
          <GraphInner taskId={taskId} coverageEnabled={coverageEnabled} />
        </div>
      </CardContent>
    </Card>
  );
}
