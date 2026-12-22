"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { cyberspaceSourceLabels } from "@/lib/cyberspace-source-labels";
import type {
  CyberspaceCandidateEvidence,
  CyberspaceDiscoveryRun,
  CyberspaceTaskCandidate,
  CyberspaceTaskCandidatePage,
} from "@/lib/types";

const ownership: Record<string, string> = {
  same_root_domain: "同根域",
  dns_a_record: "同根域直连 A/AAAA",
  dns_cname: "CNAME 解析链",
  dns_associated_ip: "DNS 关联地址",
  icp_match: "ICP备案匹配",
  certificate_subject_org_match: "证书持有者组织匹配",
  authorized_target_ip: "起始 IP 位于已确认授权范围",
  human_confirmed_ownership: "已人工确认归属",
	task_egress_unverified: "网络出口发现，归属待核实",
};

const changeLabels = { sources: "搜索来源", ownership: "归属依据", service_hints: "被动服务线索" };
const priorities: Record<string, string> = { high: "高", medium: "中", low: "低" };
const relations: Record<string, string> = {
  subdomain: "子域名",
  icp: "ICP备案",
  certificate_subject_org: "证书组织",
  passive_service: "被动服务记录",
  shared_infrastructure: "CDN/WAF/共享入口地址",
  cdn_waf_or_shared_edge: "CDN/WAF/共享入口地址",
  direct_dns_address: "直连 A/AAAA 地址",
  cname_resolution: "CNAME 解析",
  cname_owned_address: "CNAME 终点归属已确认",
  dns_passive_service: "DNS 地址的被动服务记录",
  human_review: "人工复核",
  human_member_review: "人工复核",
};
const handlingStatuses: Record<string, string> = {
  pending: "待人工复核",
  auto_accepted: "已自动纳入测试",
  approved: "已人工确认",
  rejected: "已排除",
};
const testStates: Record<string, string> = {
  not_scheduled: "尚未入队",
  queued: "等待测试",
  running: "测试中",
  paused: "测试已暂停",
  waf_paused: "因 WAF 拦截已暂停",
  completed: "测试已完成",
  needs_review: "测试需复核",
};
const executionModes = {
  full_asset: "完整资产测试",
  approved_services: "仅批准服务",
} as const;
const wafStatuses: Record<string, string> = {
  detected: "已识别，已降噪",
  not_detected: "未识别",
  blocked: "确认拦截，已暂停",
  unavailable: "预检不可用",
  not_applicable: "画像不适用",
};

type ExecutionMode = keyof typeof executionModes;
type ServiceProfile = {
  index: number;
  http_host: string;
  tls_mode: "auto" | "none" | "explicit";
  tls_server_name: string;
  allow_insecure_tls: boolean;
};

function defaultServiceProfile(index: number): ServiceProfile {
  return { index, http_host: "", tls_mode: "auto", tls_server_name: "", allow_insecure_tls: false };
}

function isHTTPSService(protocol?: string, port?: string): boolean {
  return protocol?.toLowerCase().includes("https") === true || port === "443" || port === "8443" || port === "9443";
}

function listLabels(values: string[], labels: Record<string, string>): string {
  return values.map((value) => (Object.hasOwn(labels, value) ? labels[value] : value)).join("、") || "未记录";
}

function legacyWAFStatus(evidence: NonNullable<CyberspaceTaskCandidate["waf_evidence"]>): "detected" | "not_detected" | "blocked" {
  if (evidence.confirmed) return "blocked";
  if (evidence.detected) return "detected";
  return "not_detected";
}

function wafObservations(item: CyberspaceTaskCandidate) {
  const evidence = item.waf_evidence;
  if (!evidence) return [];
  if (evidence.observations?.length) return evidence.observations;
  return [{
    target: evidence.target,
    status: evidence.status ?? legacyWAFStatus(evidence),
    source: evidence.source,
    detected: evidence.detected,
    confirmed: evidence.confirmed,
    fingerprints: evidence.fingerprints,
    detail: evidence.detail,
    observed_at: evidence.observed_at,
  }];
}

function hasWAFRisk(item: CyberspaceTaskCandidate): boolean {
  return item.test_state === "waf_paused" || wafObservations(item).some((observation) => observation.detected || observation.confirmed);
}

function canReviewResult(item: CyberspaceTaskCandidate): boolean {
  return ["completed", "needs_review", "waf_paused"].includes(item.test_state);
}

function displayTime(value?: string): string {
  return value ? new Date(value).toLocaleString() : "未知";
}

function discoveryRunStateLabel(state: string): string {
  const labels: Record<string, string> = {
    completed: "完成",
    partial: "部分完成，等待重试或人工重试",
    failed: "失败",
    running: "执行中",
  };
  return labels[state] ?? "执行中";
}

function EvidenceDetails({ evidence }: { evidence: CyberspaceCandidateEvidence }) {
  return (
    <dl className="space-y-1.5">
      <div>
        <dt className="inline font-medium">来源 </dt>
        <dd className="inline">{listLabels(evidence.sources, cyberspaceSourceLabels)}</dd>
      </div>
      <div>
        <dt className="inline font-medium">归属依据 </dt>
        <dd className="inline">{listLabels(evidence.ownership_evidence, ownership)}</dd>
      </div>
      {evidence.relation && (
        <div>
          <dt className="inline font-medium">来源关系 </dt>
          <dd className="inline">{listLabels(evidence.relation.split(","), relations)}</dd>
        </div>
      )}
      {evidence.icp && (
        <div>
          <dt className="inline font-medium">ICP备案 </dt>
          <dd className="inline">{evidence.icp}</dd>
        </div>
      )}
      <div>
        <dt className="font-medium">被动服务线索</dt>
        <dd>
          {evidence.service_hints?.length ? (
            <ul className="space-y-1">
              {evidence.service_hints.map((hint) => (
                <li key={JSON.stringify(hint)}>
                  {[
                    listLabels([hint.source], cyberspaceSourceLabels),
                    hint.host,
                    hint.connect_address && `连接地址 ${hint.connect_address}`,
                    hint.protocol,
                    hint.port,
                    hint.title,
                    hint.server,
                    hint.organization && `网络组织 ${hint.organization}`,
                    hint.asn && `ASN ${hint.asn}`,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </li>
              ))}
            </ul>
          ) : (
            "未记录"
          )}
        </dd>
      </div>
      {!!evidence.related_addresses?.length && (
        <div>
          <dt className="inline font-medium">关联地址 / CNAME 目标 </dt>
          <dd className="inline font-mono">{evidence.related_addresses.join("、")}</dd>
          <p className="text-muted-foreground text-xs">
            仅记录 DNS、CNAME 或被动记录中的关联关系；共享入口地址不会因此自动纳入测试范围。
          </p>
        </div>
      )}
      {!!evidence.dns_evidence?.length && (
        <div>
          <dt className="font-medium">DNS 解析证据</dt>
          <dd>
            <ul className="space-y-1">
              {evidence.dns_evidence.map((record) => (
                <li key={`${record.domain}-${record.resolved_at ?? ""}`}>
                  <span className="font-mono">{record.domain}</span>
                  {record.cname_chain?.length ? ` → ${record.cname_chain.join(" → ")}` : " · 直连 A/AAAA"}
                  {record.addresses?.length ? ` · ${record.addresses.join("、")}` : ""}
                  {record.edge_signals?.length ? ` · 边缘识别：${record.edge_signals.join("、")}` : ""}
                  {record.resolved_at ? ` · ${displayTime(record.resolved_at)}` : ""}
                </li>
              ))}
            </ul>
          </dd>
        </div>
      )}
    </dl>
  );
}

function ServiceProfileFields({
  profile,
	profileID,
  https,
  disabled,
  onChange,
}: {
  profile: ServiceProfile;
	profileID: string;
  https: boolean;
  disabled: boolean;
  onChange: (patch: Partial<ServiceProfile>) => void;
}) {
	const httpHostID = `${profileID}-http-host`;
	const tlsModeID = `${profileID}-tls-mode`;
	const tlsServerNameID = `${profileID}-tls-server-name`;
	const insecureTLSID = `${profileID}-allow-insecure-tls`;
  return (
    <div className="space-y-2 border-t pt-2 text-xs">
      <p className="text-muted-foreground">连接画像仅限定本服务。空值表示沿用服务主机；不会因证书异常或缺失 SNI 拒绝测试。</p>
		<label className="block space-y-1" htmlFor={httpHostID}>
        <span>HTTP Host（可选）</span>
        <Input
		  id={httpHostID}
          value={profile.http_host}
          disabled={disabled}
          onChange={(event) => onChange({ http_host: event.target.value })}
          placeholder="留空则使用服务主机"
        />
      </label>
      {https && (
        <>
		  <label className="block space-y-1" htmlFor={tlsModeID}>
            <span>TLS SNI</span>
            <select
			  id={tlsModeID}
              value={profile.tls_mode}
              disabled={disabled}
              onChange={(event) => onChange({ tls_mode: event.target.value as ServiceProfile["tls_mode"] })}
              className="h-9 w-full rounded-md border bg-background px-3 text-sm"
            >
              <option value="auto">由测试工具决定，可不发送</option>
              <option value="none">明确不发送 SNI</option>
              <option value="explicit">指定 SNI</option>
            </select>
          </label>
          {profile.tls_mode === "explicit" && (
			<label className="block space-y-1" htmlFor={tlsServerNameID}>
              <span>指定 SNI 域名</span>
              <Input
				id={tlsServerNameID}
                value={profile.tls_server_name}
                disabled={disabled}
                onChange={(event) => onChange({ tls_server_name: event.target.value })}
                placeholder="例如 legacy.example.com"
              />
            </label>
          )}
		  <label className="flex items-center gap-2" htmlFor={insecureTLSID}>
            <Checkbox
			  id={insecureTLSID}
              checked={profile.allow_insecure_tls}
              disabled={disabled}
              onCheckedChange={(checked) => onChange({ allow_insecure_tls: checked === true })}
            />
            <span>允许记录证书校验异常后继续测试</span>
          </label>
        </>
      )}
    </div>
  );
}

function CandidateRow({
  item,
  taskId,
  onDecided,
  resultReviewSelected,
  onResultReviewSelectionChange,
}: {
  item: CyberspaceTaskCandidate;
  taskId: string;
  onDecided: () => void;
  resultReviewSelected: boolean;
  onResultReviewSelectionChange: (selected: boolean) => void;
}) {
  const [reason, setReason] = React.useState("");
  const [executionMode, setExecutionMode] = React.useState<ExecutionMode>("approved_services");
  const [selectedServiceHints, setSelectedServiceHints] = React.useState<number[]>([]);
  const [serviceProfiles, setServiceProfiles] = React.useState<Record<number, ServiceProfile>>({});
  const [saving, setSaving] = React.useState(false);
  const [resultReviewReason, setResultReviewReason] = React.useState(item.result_review_reason ?? "");
  const [reviewingResult, setReviewingResult] = React.useState(false);
  const resultReviewHistory = item.result_review_history ?? [];
  const review = item.last_review;
  const changed = item.changed_fields ?? [];
  const needsReview = changed.length > 0;
  const canUseFullAsset = item.authorization_matched;
  const updateServiceProfile = (index: number, patch: Partial<ServiceProfile>) => {
    setServiceProfiles((current) => ({ ...current, [index]: { ...(current[index] ?? defaultServiceProfile(index)), ...patch } }));
  };
  const selectService = (index: number, checked: boolean) => {
    setSelectedServiceHints((current) => (checked ? [...current, index] : current.filter((selected) => selected !== index)));
    if (checked) updateServiceProfile(index, {});
  };
  async function decide(decision: "approve" | "reject") {
    const explanation = reason.trim();
    if (explanation.length < 2) {
      toast.error("请填写人工复核依据");
      return;
    }
    setSaving(true);
    try {
      await api.decideTaskCyberspaceCandidate(
        taskId,
        item.candidate_id,
        decision,
        explanation,
        selectedServiceHints,
        executionMode,
        selectedServiceHints.map((index) => serviceProfiles[index] ?? defaultServiceProfile(index)),
      );
      toast.success(decision === "approve" ? "候选已批准并加入测试队列" : "候选已排除");
      onDecided();
    } catch (error) {
      toast.error(`候选处理失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }
  async function reviewResult(decision: "confirmed" | "follow_up") {
    const explanation = resultReviewReason.trim();
    if (explanation.length < 2) {
      toast.error("请填写测试结果复核依据");
      return;
    }
    setReviewingResult(true);
    try {
      await api.reviewTaskCyberspaceCandidateResult(taskId, item.candidate_id, decision, explanation);
      toast.success(decision === "confirmed" ? "测试结果已复核" : "已标记需要跟进");
      onDecided();
    } catch (error) {
      toast.error(`结果复核失败：${(error as Error).message}`);
    } finally {
      setReviewingResult(false);
    }
  }
  return (
    <li className="rounded-lg border">
      <details>
        <summary className="cursor-pointer rounded-lg px-3 py-2.5 text-sm focus-visible:outline-ring">
          <span className="break-all font-medium">{item.domain}</span>{" "}
          <Badge variant={needsReview || item.handling_status === "pending" ? "secondary" : "outline"}>
            {needsReview ? "证据有变化" : (handlingStatuses[item.handling_status] ?? item.handling_status)}
          </Badge>
          <span className="block break-words pl-4 text-muted-foreground text-xs">
            {listLabels(item.evidence.sources, cyberspaceSourceLabels)} · {listLabels(item.evidence.ownership_evidence, ownership)}
          </span>
        </summary>
        <div className="space-y-3 break-words border-t p-3 text-sm">
          <div className="text-muted-foreground text-xs">
            <p>Disposition 最近获取时间 {displayTime(item.collected_at)}</p>
            <p>
              授权匹配：{item.authorization_matched ? "是" : "否"} · {item.authorization_reason}
            </p>
            <p>
              处理状态：{handlingStatuses[item.handling_status] ?? item.handling_status} · 测试状态：
              {testStates[item.test_state] ?? item.test_state}
            </p>
			{item.test_reason && <p>状态说明：{item.test_reason === "waf_confirmed_block" ? "已确认 WAF 拦截" : item.test_reason}</p>}
            {item.waf_evidence && (
              <section className="space-y-1">
                <p>WAF 服务预检</p>
                <ul className="list-disc space-y-1 pl-5">
                  {wafObservations(item).map((observation) => (
                    <li key={`${observation.target ?? item.domain}-${observation.source}`}>
                      {observation.target ?? item.domain} · {wafStatuses[observation.status] ?? observation.status} · {observation.source}
                      {observation.fingerprints?.length ? ` · ${observation.fingerprints.join("、")}` : ""}
                      {observation.detail ? ` · ${observation.detail}` : ""}
                      {observation.observed_at ? ` · ${displayTime(observation.observed_at)}` : ""}
                    </li>
                  ))}
                </ul>
              </section>
            )}
            {item.execution_mode && <p>执行模式：{executionModes[item.execution_mode]}</p>}
            <p>关联发现数：{item.finding_count}</p>
            {!!item.finding_summaries?.length && (
              <ul className="list-disc space-y-1 pl-5 text-foreground">
                {item.finding_summaries.map((summary) => (
                  <li key={summary}>{summary}</li>
                ))}
              </ul>
            )}
            {(item.test_state === "completed" || item.test_state === "needs_review" || item.test_state === "waf_paused") && (
              <section className="mt-3 space-y-2 border-t pt-3 text-foreground">
                <h4 className="font-medium">测试结果复核</h4>
				<div className="flex items-center gap-2 text-muted-foreground text-xs">
				  <Checkbox
					checked={resultReviewSelected}
					onCheckedChange={(checked) => onResultReviewSelectionChange(checked === true)}
				  />
				  <span>加入本页批量复核</span>
				</div>
	                {(item.test_state === "needs_review" || item.test_state === "waf_paused") && (
                  <p className="text-muted-foreground text-xs">
	                    {item.test_state === "waf_paused"
	                      ? "检测到明确 WAF 拦截，已暂停当前测试；可记录后续跟进，其他独立资产不受影响。"
	                      : "测试未正常完成，只能标记需要跟进；确认结果需所有测试意图正常完成。"}
                  </p>
                )}
                {resultReviewHistory.length > 0 ? (
				  <details className="text-muted-foreground text-xs">
					<summary className="cursor-pointer font-medium">复核历史（{resultReviewHistory.length}）</summary>
					<ul className="mt-1 list-disc space-y-1 pl-5">
					  {[...resultReviewHistory].reverse().map((entry) => (
						<li key={`${entry.reviewed_at}-${entry.status}-${entry.reason}`}>
						  {entry.status === "confirmed" ? "已确认结果" : "需要跟进"} · {displayTime(entry.reviewed_at)} · {entry.reason}
						</li>
					  ))}
					</ul>
				  </details>
				) : item.result_review_status && (
                  <p className="text-muted-foreground text-xs">
                    {item.result_review_status === "confirmed" ? "已确认结果" : "需要跟进"} · 复核时间{" "}
                    {displayTime(item.result_reviewed_at)}
                    {item.result_review_reason ? ` · ${item.result_review_reason}` : ""}
                  </p>
                )}
                <Textarea
                  value={resultReviewReason}
                  disabled={reviewingResult}
                  onChange={(event) => setResultReviewReason(event.target.value)}
                  placeholder="记录对测试结论和发现的复核意见"
                  rows={2}
                />
                <div className="flex flex-wrap gap-2">
                  {item.test_state === "completed" && (
                    <Button
                      size="sm"
                      disabled={reviewingResult || resultReviewReason.trim().length < 2}
                      onClick={() => void reviewResult("confirmed")}
                    >
                      {reviewingResult && <Spinner data-icon="inline-start" />}
                      确认结果
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={reviewingResult || resultReviewReason.trim().length < 2}
                    onClick={() => void reviewResult("follow_up")}
                  >
                    标记需跟进
                  </Button>
                </div>
              </section>
            )}
            {item.handling_reason && <p>处理说明：{item.handling_reason}</p>}
          </div>
          <EvidenceDetails evidence={item.evidence} />
          {review && (
            <section className="space-y-2 border-t pt-3">
              <h4 className="font-medium">{needsReview ? "上次结论" : "评估结论"}</h4>
              <p className="text-muted-foreground text-xs">
                {listLabels([review.priority], priorities)}优先级 · 保存时间 {displayTime(review.recorded_at)}
              </p>
              <p className="whitespace-pre-wrap">{review.assessment}</p>
              {needsReview && (
                <>
                  <p className="text-muted-foreground text-xs">
                    有变化的证据 {changed.map((field) => changeLabels[field]).join("、")}
                  </p>
                  <details>
                    <summary className="cursor-pointer font-medium">上次评估保存时的证据</summary>
                    <div className="pt-2">
                      <EvidenceDetails evidence={review.evidence} />
                    </div>
                  </details>
                </>
              )}
            </section>
          )}
          {item.handling_status === "pending" && (
            <section className="space-y-2 border-t pt-3">
              <label htmlFor={`candidate-review-${item.candidate_id}`} className="font-medium">
                人工复核依据
              </label>
              <Textarea
                id={`candidate-review-${item.candidate_id}`}
                value={reason}
                disabled={saving}
                onChange={(event) => setReason(event.target.value)}
                placeholder="说明如何确认资产归属、服务价值及授权覆盖"
                rows={3}
              />
              <fieldset className="space-y-2">
                <legend className="font-medium text-sm">执行范围</legend>
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    type="button"
                    variant={executionMode === "full_asset" ? "default" : "outline"}
                    disabled={saving || !canUseFullAsset}
                    onClick={() => setExecutionMode("full_asset")}
                  >
                    完整资产测试
                  </Button>
                  <Button
                    size="sm"
                    type="button"
                    variant={executionMode === "approved_services" ? "default" : "outline"}
                    disabled={saving}
                    onClick={() => setExecutionMode("approved_services")}
                  >
                    仅批准服务
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {executionMode === "full_asset"
                    ? "资产已匹配创建任务时确认的授权范围，将保留完整测试能力；CDN/WAF 关联 IP 仍不会升级为可扫描 IP。"
                    : "只允许下方勾选的域名/IP、协议和端口，不能扩展到同主机其他服务。"}
                </p>
                {!canUseFullAsset && <p className="text-muted-foreground text-xs">该候选主机未直接匹配授权范围，只能批准经单项核验的服务。</p>}
              </fieldset>
              {!!item.evidence.service_hints?.length && (
                <fieldset className="space-y-2">
                  <legend className="font-medium text-sm">批准纳入测试的具体服务</legend>
                  {item.evidence.service_hints.map((hint, index) => (
                    <div key={JSON.stringify(hint)} className="space-y-2 rounded-md border p-2">
                      <label htmlFor={`candidate-service-${item.candidate_id}-${index}`} className="flex items-start gap-2 text-sm">
                        <Checkbox
                          id={`candidate-service-${item.candidate_id}-${index}`}
                          checked={selectedServiceHints.includes(index)}
                          disabled={saving || executionMode === "full_asset"}
                          onCheckedChange={(checked) => selectService(index, checked === true)}
                        />
                        <span>
                          {[
                            hint.host,
                            hint.connect_address && `连接地址 ${hint.connect_address}`,
                            hint.protocol,
                            hint.port && `端口 ${hint.port}`,
                            hint.title,
                            hint.server,
                            hint.organization && `网络组织 ${hint.organization}`,
                            hint.asn && `ASN ${hint.asn}`,
                          ]
                            .filter(Boolean)
                            .join(" · ")}
                        </span>
                      </label>
                      {executionMode === "approved_services" && selectedServiceHints.includes(index) && (
                        <ServiceProfileFields
                          profile={serviceProfiles[index] ?? defaultServiceProfile(index)}
						  profileID={`candidate-service-${item.candidate_id}-${index}`}
                          https={isHTTPSService(hint.protocol, hint.port)}
                          disabled={saving}
                          onChange={(patch) => updateServiceProfile(index, patch)}
                        />
                      )}
                    </div>
                  ))}
                </fieldset>
              )}
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  disabled={
                    saving ||
                    reason.trim().length < 2 ||
                    (executionMode === "full_asset" && !canUseFullAsset) ||
                    (executionMode === "approved_services" && selectedServiceHints.length === 0)
                  }
                  onClick={() => void decide("approve")}
                >
                  {saving && <Spinner data-icon="inline-start" />}
                  批准并测试
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={saving || reason.trim().length < 2}
                  onClick={() => void decide("reject")}
                >
                  排除候选
                </Button>
              </div>
              {!item.authorization_matched && (
                <p className="text-muted-foreground text-xs">
                  候选主机本身未命中授权范围；只能选择主机或连接地址已命中授权范围的具体服务，服务会在提交时由后端再次校验。
                </p>
              )}
              {!canUseFullAsset && !item.evidence.service_hints?.length && (
                <p className="text-muted-foreground text-xs">
                  此候选需要具体服务线索才能批准，当前没有可核验的服务记录。
                </p>
              )}
            </section>
          )}
        </div>
      </details>
    </li>
  );
}

export function CyberspaceCandidates({ taskId, onClose }: { taskId: string; onClose: () => void }) {
  const [request, setRequest] = React.useState({ offset: 0 });
  const [page, setPage] = React.useState<CyberspaceTaskCandidatePage | null>(null);
	const [runs, setRuns] = React.useState<CyberspaceDiscoveryRun[]>([]);
	const [discoveryRefresh, setDiscoveryRefresh] = React.useState(0);
	const [filter, setFilter] = React.useState<"all" | "pending" | "result" | "waf" | "active">("all");
	const [retryingDiscovery, setRetryingDiscovery] = React.useState(false);
	const [selectedResultReviewIDs, setSelectedResultReviewIDs] = React.useState<string[]>([]);
	const [batchResultReviewReason, setBatchResultReviewReason] = React.useState("");
	const [reviewingResults, setReviewingResults] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const { offset } = request;

  React.useEffect(() => {
    let active = true;
    api.taskCyberspaceCandidates(taskId, request.offset).then(
      (result) => {
        if (active) setPage(result);
      },
      () => {
        if (active) setFailed(true);
      },
    );
    return () => {
      active = false;
    };
  }, [taskId, request]);

	React.useEffect(() => {
		let active = true;
		api.taskCyberspaceDiscoveryRuns(taskId, discoveryRefresh).then(
			(result) => {
				if (active) setRuns(result.items ?? []);
			},
			() => {
				if (active) setRuns([]);
			},
		);
		return () => {
			active = false;
		};
	}, [taskId, discoveryRefresh]);

  function load(nextOffset: number) {
    setPage(null);
    setFailed(false);
    setRequest({ offset: nextOffset });
		setSelectedResultReviewIDs([]);
		setDiscoveryRefresh((current) => current + 1);
  }

	const items = page?.items ?? [];
	const counts = {
		pending: items.filter((item) => item.handling_status === "pending" || (item.changed_fields?.length ?? 0) > 0).length,
		result: items.filter((item) => ["completed", "needs_review", "waf_paused"].includes(item.test_state)).length,
		waf: items.filter(hasWAFRisk).length,
		active: items.filter((item) => ["queued", "running", "paused"].includes(item.test_state)).length,
	};
	const visibleItems = items.filter((item) => {
		if (filter === "pending") return item.handling_status === "pending" || (item.changed_fields?.length ?? 0) > 0;
		if (filter === "result") return ["completed", "needs_review", "waf_paused"].includes(item.test_state);
		if (filter === "waf") return hasWAFRisk(item);
		if (filter === "active") return ["queued", "running", "paused"].includes(item.test_state);
		return true;
	});
		const reviewableItems = visibleItems.filter(canReviewResult);
		const selectedResultReviewItems = reviewableItems.filter((item) => selectedResultReviewIDs.includes(item.candidate_id));
		const canBatchConfirm = selectedResultReviewItems.length > 0 && selectedResultReviewItems.every((item) => item.test_state === "completed");
		function toggleResultReviewCandidate(candidateID: string, selected: boolean) {
			setSelectedResultReviewIDs((current) => {
				if (selected) return current.includes(candidateID) ? current : [...current, candidateID];
				return current.filter((id) => id !== candidateID);
			});
		}
		async function reviewSelectedResults(decision: "confirmed" | "follow_up") {
			const reason = batchResultReviewReason.trim();
			if (selectedResultReviewItems.length === 0 || reason.length < 2) {
				toast.error("请选择结果候选并填写复核依据");
				return;
			}
			if (decision === "confirmed" && !canBatchConfirm) {
				toast.error("只有测试已完成的候选可以批量确认结果");
				return;
			}
			setReviewingResults(true);
			try {
				await api.reviewTaskCyberspaceCandidateResults(
					taskId,
					selectedResultReviewItems.map((item) => ({ candidate_id: item.candidate_id, decision, reason })),
				);
				toast.success(decision === "confirmed" ? "已批量确认测试结果" : "已批量标记需要跟进");
				setBatchResultReviewReason("");
				load(offset);
			} catch (error) {
				toast.error(`批量结果复核失败：${(error as Error).message}`);
			} finally {
				setReviewingResults(false);
			}
		}
	const latestRun = runs[0];
	async function retryDiscovery() {
		setRetryingDiscovery(true);
		try {
			await api.retryTaskCyberspaceDiscovery(taskId);
			setDiscoveryRefresh((current) => current + 1);
			toast.success("已安排重新发现，完成后刷新候选队列查看结果");
		} catch (error) {
			toast.error(`重新发现安排失败：${(error as Error).message}`);
		} finally {
			setRetryingDiscovery(false);
		}
	}

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="flex flex-col gap-0 sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>搜索候选</SheetTitle>
          <SheetDescription>查看本任务已保存的被动发现证据与评估结论。</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          <div className="flex items-center justify-between gap-2">
	            <h3 className="font-medium text-sm">集中复核队列</h3>
	            <div className="flex gap-2">
				  <Button size="sm" variant="outline" disabled={retryingDiscovery} onClick={() => void retryDiscovery()}>
					{retryingDiscovery && <Spinner data-icon="inline-start" />}
					重新发现
				  </Button>
				  <Button size="sm" variant="outline" onClick={() => load(0)}>
					刷新
				  </Button>
				</div>
          </div>
		  {latestRun && (
			<div className="rounded-md border p-2 text-muted-foreground text-xs">
			  最近发现：{discoveryRunStateLabel(latestRun.state)}
			  · 第 {latestRun.attempt} 次 · {displayTime(latestRun.completed_at ?? latestRun.started_at)}
			  {latestRun.warnings?.length ? ` · ${latestRun.warnings.join("；")}` : ""}
			</div>
		  )}
		  <div className="flex flex-wrap gap-2">
			{([
			  ["all", `全部 ${items.length}`],
			  ["pending", `待复核 ${counts.pending}`],
			  ["result", `结果复核 ${counts.result}`],
			  ["waf", `WAF ${counts.waf}`],
			  ["active", `执行中 ${counts.active}`],
			] as const).map(([value, label]) => (
			  <Button key={value} size="sm" variant={filter === value ? "default" : "outline"} onClick={() => setFilter(value)}>
				{label}
			  </Button>
			))}
		  </div>
		  {reviewableItems.length > 0 && (
			<section className="space-y-2 rounded-md border p-3 text-sm">
			  <div className="flex flex-wrap items-center justify-between gap-2">
				<h4 className="font-medium">批量结果复核</h4>
				<div className="flex gap-2">
				  <Button
					size="sm"
					variant="outline"
					disabled={reviewingResults}
					onClick={() => setSelectedResultReviewIDs(reviewableItems.map((item) => item.candidate_id))}
				  >
					本页全选
				  </Button>
				  <Button size="sm" variant="outline" disabled={reviewingResults || selectedResultReviewIDs.length === 0} onClick={() => setSelectedResultReviewIDs([])}>
					清除
				  </Button>
				</div>
			  </div>
			  <p className="text-muted-foreground text-xs">
				已选择 {selectedResultReviewItems.length} 项。确认结果仅适用于测试已完成项；需要跟进可用于已暂停或需复核项。
			  </p>
			  <Textarea
				value={batchResultReviewReason}
				disabled={reviewingResults}
				onChange={(event) => setBatchResultReviewReason(event.target.value)}
				placeholder="填写本批次的集中复核依据"
				rows={2}
			  />
			  <div className="flex flex-wrap gap-2">
				<Button
				  size="sm"
				  disabled={reviewingResults || !canBatchConfirm || batchResultReviewReason.trim().length < 2}
				  onClick={() => void reviewSelectedResults("confirmed")}
				>
				  {reviewingResults && <Spinner data-icon="inline-start" />}
				  批量确认结果
				</Button>
				<Button
				  size="sm"
				  variant="outline"
				  disabled={reviewingResults || selectedResultReviewItems.length === 0 || batchResultReviewReason.trim().length < 2}
				  onClick={() => void reviewSelectedResults("follow_up")}
				>
				  批量标记需跟进
				</Button>
			  </div>
			</section>
		  )}
          {failed && (
            <p role="alert" className="text-destructive text-sm">
              无法读取搜索候选，请刷新重试。
            </p>
          )}
          {!failed && !page && (
            <div role="status" className="flex items-center gap-2 text-muted-foreground text-sm">
              <Spinner /> 正在读取搜索候选
            </div>
          )}
          {page && page.items.length === 0 && <p className="text-muted-foreground text-sm">当前任务暂无搜索候选。</p>}
	          {page && visibleItems.length > 0 && (
            <ul className="space-y-2">
	              {visibleItems.map((item) => (
                <CandidateRow
				  key={item.candidate_id}
				  item={item}
				  taskId={taskId}
				  onDecided={() => load(0)}
				  resultReviewSelected={selectedResultReviewIDs.includes(item.candidate_id)}
				  onResultReviewSelectionChange={(selected) => toggleResultReviewCandidate(item.candidate_id, selected)}
				/>
              ))}
            </ul>
          )}
		  {page && items.length > 0 && visibleItems.length === 0 && <p className="text-muted-foreground text-sm">当前筛选条件下没有候选。</p>}
          {page && (offset > 0 || page.has_more) && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={offset === 0}
                onClick={() => load(Math.max(0, offset - page.limit))}
              >
                上一页
              </Button>
              <Button size="sm" variant="outline" disabled={!page.has_more} onClick={() => load(offset + page.limit)}>
                下一页
              </Button>
            </div>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
