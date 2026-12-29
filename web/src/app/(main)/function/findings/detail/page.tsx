"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Deck, DeckCell, DeckGrid, PageHeader, SectionBand } from "@/components/instrument";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, Severity } from "@/lib/types";

import { DeliveryReportSection } from "./_components/delivery-report-section";
import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
// 原始文本块底板：比页面底色略亮一点，不放圆角，像贴在图纸上的读数条。
const MONO_BG = { background: "color-mix(in oklch, var(--foreground) 4%, transparent)" };
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN");
}

function evidenceCheckLabel(status: Finding["evidence_check_status"]) {
  switch (status) {
    case "matched":
      return "引用原文已匹配";
    case "unmatched":
      return "存在未匹配引用";
    default:
      return "尚未核验";
  }
}

function evidenceCheckTone(status: Finding["evidence_check_status"]) {
  switch (status) {
    case "matched":
      return "ok" as const;
    case "unmatched":
      return "bad" as const;
    default:
      return "warn" as const;
  }
}

function severityTone(severity: Severity) {
  switch (severity) {
    case "critical":
    case "high":
      return "bad" as const;
    case "medium":
      return "warn" as const;
    default:
      return "ok" as const;
  }
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="mono-label shrink-0 pt-0.5 text-[12px]">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-[13px]">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const backHref = contextTaskId
    ? `/function/tasks/detail?id=${encodeURIComponent(contextTaskId)}&tab=findings`
    : "/function/findings";
  const backLabel = contextTaskId ? "返回任务发现" : "返回发现列表";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);
  React.useEffect(() => {
    if (loaded && finding && tab === "overview" && window.location.hash === "#detailed-report") {
      document.getElementById("detailed-report")?.scrollIntoView();
    }
  }, [finding, loaded, tab]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `未找到发现 ${id}` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href={backHref}>
              <ArrowLeftIcon /> {backLabel}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || "未分类";
  const evidenceQuotes = Array.from(
    new Map(
      (finding.evidence_quotes ?? []).map((quote) => [
        JSON.stringify([quote.snapshot_id, quote.traffic_id, quote.side, quote.quote]),
        quote,
      ]),
    ).values(),
  );

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2.5 border-b bg-background/95 px-4 pt-2 pb-2.5 backdrop-blur lg:px-6">
        <div className="flex items-start gap-2.5">
          <SidebarTrigger className="-ml-1 mt-1.5" />
          <PageHeader
            className="min-w-0 flex-1"
            index="03"
            channel="FINDINGS / DETAIL"
            title={title}
            subtitle={<span className="line-clamp-2">{finding.summary || "（无摘要）"}</span>}
            meta={
              <>
                <StatusBadge domain="severity" value={finding.severity} dot />
                <StatusBadge domain="finding" value={finding.status} dot />
                {finding.inherited && finding.source_task_id && (
                  <Badge variant="outline">来源任务 #{finding.source_task_id} · 只读</Badge>
                )}
              </>
            }
            actions={
              <Button asChild variant="outline" size="sm" className="h-8 gap-1.5 px-2.5" title={backLabel}>
                <Link href={backHref}>
                  <ArrowLeftIcon className="size-4" />
                  <span>返回发现</span>
                </Link>
              </Button>
            }
          />
        </div>
        <TabsList>
          <TabsTrigger value="overview">发现概览</TabsTrigger>
          <TabsTrigger value="lineage">攻击链路</TabsTrigger>
          <TabsTrigger value="delivery-report">交付报告</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="flex flex-col gap-5">
            {/* 01 概览读数：四格共用一张母板 */}
            <SectionBand index="01" label="概览" note={`finding #${finding.id}`} />
            <DeckGrid cols={4}>
              <DeckCell
                label="等级"
                value={statusMeta("severity", finding.severity).label}
                hint="当前严重等级"
                tone={severityTone(finding.severity)}
              />
              <DeckCell
                label="状态"
                value={statusMeta("finding", finding.status).label}
                hint={finding.inherited ? "继承自来源任务，只读" : "当前处理状态"}
                tone="primary"
              />
              <DeckCell
                label="证据"
                value={evidenceCheckLabel(finding.evidence_check_status)}
                hint="引用原文匹配核验"
                tone={evidenceCheckTone(finding.evidence_check_status)}
              />
              <DeckCell
                label="关联流量"
                value={finding.traffic_count ?? 0}
                unit="条"
                hint={finding.assets?.length ? `涉及 ${finding.assets.length} 个资产` : "未关联资产"}
                tone="trace"
              />
            </DeckGrid>

            <div className="grid gap-5 lg:grid-cols-3">
              {/* 左栏：证据链 → 流量 → 报告 */}
              <div className="flex flex-col gap-5 lg:col-span-2">
                <SectionBand index="02" label="证据" note="摘要 / PoC / 原文引用" />
                <Deck title="摘要">
                  <p className="text-[13.5px] leading-relaxed whitespace-pre-wrap">{finding.summary || "（无摘要）"}</p>
                </Deck>
                <FindingRetestPanel
                  key={`retests-${id}`}
                  findingId={id}
                  readOnly={finding.inherited}
                  onCompleted={load}
                />
                <Deck title="证据 / PoC">
                  {finding.evidence ? (
                    <pre
                      className="max-h-[46vh] overflow-auto p-3 font-mono text-[13px] whitespace-pre-wrap"
                      style={MONO_BG}
                    >
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-[13px] text-muted-foreground">（无证据）</p>
                  )}
                </Deck>
                <Deck title="证据原文引用">
                  <div className="flex flex-col gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">{evidenceCheckLabel(finding.evidence_check_status)}</Badge>
                      <span className="text-muted-foreground text-[12.5px]">
                        原文匹配仅用于定位证据，不代表漏洞已确认。
                      </span>
                    </div>
                    {finding.evidence_check_note && (
                      <p className="text-muted-foreground text-[13px]">{finding.evidence_check_note}</p>
                    )}
                    {evidenceQuotes.map((quote) => (
                      <div
                        key={JSON.stringify([quote.snapshot_id, quote.traffic_id, quote.side, quote.quote])}
                        className="flex flex-col gap-1"
                      >
                        <p className="mono-label text-[12px]">
                          {quote.side === "request" ? "请求" : "响应"}
                          {quote.traffic_id ? ` · 流量 ${quote.traffic_id}` : ""}
                        </p>
                        <pre className="overflow-auto p-3 font-mono text-[13px] whitespace-pre-wrap" style={MONO_BG}>
                          {quote.quote}
                        </pre>
                      </div>
                    ))}
                    {finding.counterevidence && (
                      <div className="flex flex-col gap-1 border-border/40 border-t pt-3">
                        <p className="mono-label text-[12px]">反证与未成立路径</p>
                        <p className="whitespace-pre-wrap text-[13.5px]">{finding.counterevidence}</p>
                      </div>
                    )}
                  </div>
                </Deck>

                <SectionBand index="03" label="关联流量" note="关联流量证据" />
                <FindingTrafficPanel
                  key={`traffic-${id}`}
                  findingId={id}
                  contextTask={contextTaskId || undefined}
                  readOnly={finding.inherited}
                  onChanged={load}
                />

                <SectionBand index="04" label="详细报告" note="Markdown 详细报告" />
                {/* 证据下方：详细报告(Markdown 渲染) */}
                <div id="detailed-report" className="scroll-mt-44">
                  <Deck
                    title="详细报告"
                    actions={
                      finding.report ? <CopyButton text={finding.report} successMessage="已复制详细报告" /> : undefined
                    }
                  >
                    {finding.report_stale ? (
                      <Alert className="mb-3">
                        <AlertDescription>流量证据已变更，详细报告待更新。</AlertDescription>
                      </Alert>
                    ) : null}
                    {finding.report ? (
                      <Markdown text={finding.report} />
                    ) : (
                      <p className="text-[13px] text-muted-foreground">暂无详细报告。</p>
                    )}
                  </Deck>
                </div>
              </div>

              {/* 右栏：状态区 */}
              <Deck index="05" title="状态" className="h-fit lg:sticky lg:top-24">
                <div className="divide-y divide-border/40">
                  {/* 漏洞 ID */}
                  <FieldRow label="漏洞 ID">
                    <code className="bg-foreground/[0.06] px-1.5 py-0.5 font-mono text-[12.5px] text-muted-foreground">
                      #{finding.id}
                    </code>
                  </FieldRow>

                  {/* 严重等级 */}
                  <FieldRow label="严重等级">
                    {finding.inherited ? (
                      <StatusBadge domain="severity" value={finding.severity} dot />
                    ) : (
                      <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                        <SelectTrigger
                          size="sm"
                          className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0"
                        >
                          <StatusBadge domain="severity" value={finding.severity} dot />
                        </SelectTrigger>
                        <SelectContent position="popper" align="end">
                          <SelectGroup>
                            {SEVERITIES.map((sv) => (
                              <SelectItem key={sv} value={sv}>
                                {statusMeta("severity", sv).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                  </FieldRow>

                  {/* 处理状态 */}
                  <FieldRow label="处理状态">
                    {finding.inherited ? (
                      <StatusBadge domain="finding" value={finding.status} dot />
                    ) : (
                      <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                        <SelectTrigger
                          size="sm"
                          className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0"
                        >
                          <StatusBadge domain="finding" value={finding.status} dot />
                        </SelectTrigger>
                        <SelectContent position="popper" align="end">
                          <SelectGroup>
                            {FINDING_STATUSES.map((st) => (
                              <SelectItem key={st} value={st}>
                                {statusMeta("finding", st).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                  </FieldRow>

                  {/* 漏洞类型 */}
                  <FieldRow label="漏洞类型">
                    {finding.vulnclass ? (
                      <code className="bg-foreground/[0.06] px-1.5 py-0.5 font-mono text-[12.5px]">
                        {finding.vulnclass}
                      </code>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </FieldRow>

                  {/* 涉及资产 */}
                  <FieldRow label="涉及资产">
                    {finding.assets && finding.assets.length > 0 ? (
                      <div className="flex flex-wrap justify-end gap-1">
                        {finding.assets.map((a) => (
                          <code
                            key={a.id}
                            className="max-w-[16rem] truncate bg-foreground/[0.06] px-1.5 py-0.5 font-mono text-[12.5px]"
                            title={`${a.type} · ${a.label}`}
                          >
                            {a.label}
                          </code>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </FieldRow>

                  {/* 所属任务 */}
                  <FieldRow label="所属任务">
                    {finding.task_id ? (
                      <Link
                        href={`/function/tasks/detail?id=${finding.task_id}`}
                        className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                        title={finding.task_description}
                      >
                        <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                        <ArrowUpRightIcon className="size-3 shrink-0" />
                      </Link>
                    ) : (
                      <span className="text-muted-foreground">—（任务已删除）</span>
                    )}
                  </FieldRow>

                  {/* 发现时间 */}
                  <FieldRow label="发现时间">
                    <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                  </FieldRow>
                </div>
              </Deck>
            </div>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>

        <TabsContent value="delivery-report" className="mt-0">
          <DeliveryReportSection
            content={finding.delivery_report}
            name={finding.name}
            category={finding.vulnclass}
            summary={finding.summary}
            findingId={finding.finding_id}
            trafficCount={finding.traffic_count}
            cvssVector={finding.delivery_report_cvss_vector}
            reportEvidenceVersion={finding.delivery_report_evidence_version}
            currentEvidenceVersion={finding.delivery_report_current_evidence_version}
            stale={finding.delivery_report_stale}
            hasDetailedReport={Boolean(finding.report)}
          />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
