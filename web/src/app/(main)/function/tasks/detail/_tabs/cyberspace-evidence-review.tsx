"use client";

import { useEffect, useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { observationReasons, observationStatus } from "@/lib/cyberspace-observations";
import type { CyberspaceCitedText, CyberspaceTaskEvidence, CyberspaceTaskReview } from "@/lib/types";

export const maxSelectedEvidence = 12;

const kindLabel = { domain: "域名", ip: "公网 IP", certificate: "TLS 证书" };

function revealEvidence(id: string) {
  const item = document.getElementById(`task-evidence-${id}`);
  item?.scrollIntoView({ block: "nearest" });
  item?.focus({ preventScroll: true });
}

function EvidenceCitation({ id, evidence }: { id: string; evidence: ReadonlyMap<string, CyberspaceTaskEvidence> }) {
  const item = evidence.get(id);
  if (!item) return <span className="text-muted-foreground text-xs">证据已移出</span>;
  return (
    <button
      type="button"
      className="break-all text-left text-primary text-xs underline underline-offset-2"
      onClick={() => revealEvidence(id)}
    >
      {item.provider} · {item.asset}
    </button>
  );
}

function ReviewSection({
  label,
  items,
  evidence,
}: {
  label: string;
  items: CyberspaceCitedText[] | null;
  evidence: ReadonlyMap<string, CyberspaceTaskEvidence>;
}) {
  if (!items?.length) return null;
  return (
    <section className="space-y-2">
      <h4 className="font-medium">{label}</h4>
      <ul className="space-y-2">
        {items.map((item) => (
          <li key={JSON.stringify(item)} className="space-y-1">
            <p className="whitespace-pre-wrap break-words">{item.text}</p>
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              {[...new Set(item.evidence_ids)].map((id) => (
                <EvidenceCitation key={id} id={id} evidence={evidence} />
              ))}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

function ReviewCard({
  review,
  evidence,
  onOpenAsset,
}: {
  review: CyberspaceTaskReview;
  evidence: ReadonlyMap<string, CyberspaceTaskEvidence>;
  onOpenAsset: (item: CyberspaceTaskEvidence) => void;
}) {
  const { result } = review;
  const next = result.next;
  const nextEvidence = next && evidence.get(next.evidence_id);
  return (
    <div className="space-y-4 border-t p-3 text-sm">
      <section className="space-y-2">
        <h4 className="font-medium">本轮所用证据</h4>
        <div className="flex flex-wrap gap-x-3 gap-y-1">
          {review.evidence_ids.map((id) => (
            <EvidenceCitation key={id} id={id} evidence={evidence} />
          ))}
        </div>
      </section>
      {review.previous_id && (
        <section className="space-y-2">
          <h4 className="font-medium">本轮新增证据</h4>
          {review.new_evidence_ids.length > 0 ? (
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              {review.new_evidence_ids.map((id) => (
                <EvidenceCitation key={id} id={id} evidence={evidence} />
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground">本轮调整了所选证据。</p>
          )}
        </section>
      )}
      <ReviewSection label="已核验事实" items={review.facts ?? null} evidence={evidence} />
      <ReviewSection label="判断变化" items={result.change ? [result.change] : null} evidence={evidence} />
      <ReviewSection label="研判结论" items={result.conclusions} evidence={evidence} />
      <ReviewSection label="证据冲突" items={result.conflicts} evidence={evidence} />
      <ReviewSection label="证据缺口" items={result.gaps} evidence={evidence} />
      {next && nextEvidence && (
        <section className="space-y-2">
          <h4 className="font-medium">下一步建议</h4>
          {next.kind === "corroborate" ? (
            <Button size="sm" variant="outline" onClick={() => onOpenAsset(nextEvidence)}>
              换个来源核验 {nextEvidence.asset}
            </Button>
          ) : (
            <div className="space-y-1">
              <p>{next.kind === "review_ownership" ? "核实资产归属" : "核对该来源的观测时间"}</p>
              <EvidenceCitation id={next.evidence_id} evidence={evidence} />
            </div>
          )}
        </section>
      )}
    </div>
  );
}

export function CyberspaceEvidenceReview({
  taskId,
  selectedIDs,
  onSelectionChange,
  onClose,
  onOpenAsset,
}: {
  taskId: string;
  selectedIDs: string[];
  onSelectionChange: (ids: string[]) => void;
  onClose: () => void;
  onOpenAsset: (item: CyberspaceTaskEvidence) => void;
}) {
  const [evidence, setEvidence] = useState<CyberspaceTaskEvidence[]>([]);
  const [reviews, setReviews] = useState<CyberspaceTaskReview[]>([]);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [running, setRunning] = useState(false);
  const [reviewError, setReviewError] = useState("");
  const [openReviewID, setOpenReviewID] = useState<string>();

  const byID = new Map(evidence.map((item) => [item.id, item]));
  const activeIDs = selectedIDs.filter((id) => byID.has(id));
  const latest = reviews[0];
  const selectionUnchanged =
    latest &&
    latest.evidence_ids.length === activeIDs.length &&
    activeIDs.every((id) => latest.evidence_ids.includes(id));

  // biome-ignore lint/correctness/useExhaustiveDependencies: a retry reloads the same task.
  useEffect(() => {
    let active = true;
    setLoading(true);
    setLoadError("");
    api.taskCyberspaceEvidence(taskId).then(
      (result) => {
        if (!active) return;
        setEvidence(result.evidence);
        setReviews(result.reviews);
        setOpenReviewID(result.reviews[0]?.id);
        setLoading(false);
      },
      (reason: unknown) => {
        if (!active) return;
        setLoadError(reason instanceof Error ? reason.message : "无法读取任务证据");
        setLoading(false);
      },
    );
    return () => {
      active = false;
    };
  }, [taskId, loadAttempt]);

  async function runReview() {
    setRunning(true);
    setReviewError("");
    try {
      const result = await api.reviewTaskCyberspaceEvidence(taskId, activeIDs, latest?.id);
      setReviews((items) => [result, ...items.filter((item) => item.id !== result.id)]);
      setOpenReviewID(result.id);
    } catch (reason) {
      setReviewError(reason instanceof Error ? reason.message : "研判失败");
    } finally {
      setRunning(false);
    }
  }

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>证据研判</SheetTitle>
          <SheetDescription>选择任务证据，查看它们支持的结论、仍缺的证据和下一步核验建议。</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto px-4 pb-5">
          {loading && (
            <div className="flex items-center gap-2 text-muted-foreground text-sm" role="status">
              <Spinner /> 读取任务证据
            </div>
          )}
          {loadError && (
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-destructive text-sm" role="alert">
                {loadError}
              </p>
              <Button size="sm" variant="outline" onClick={() => setLoadAttempt((attempt) => attempt + 1)}>
                重试
              </Button>
            </div>
          )}
          {!loading && !loadError && (
            <>
              <section className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="font-medium text-sm">任务证据</h3>
                  {evidence.length > 0 && (
                    <span className="text-muted-foreground text-xs">
                      已选 {activeIDs.length} / {maxSelectedEvidence}
                    </span>
                  )}
                </div>
                {evidence.length === 0 && (
                  <p className="text-muted-foreground text-sm">在域名、IP 或证书核验结果中点击「加入证据」。</p>
                )}
                {evidence.length > 0 && (
                  <ul className="space-y-2">
                    {evidence.map((item) => {
                      const checked = activeIDs.includes(item.id);
                      return (
                        <li
                          key={item.id}
                          id={`task-evidence-${item.id}`}
                          tabIndex={-1}
                          className="rounded-lg border focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <label htmlFor={`select-evidence-${item.id}`} className="flex items-start gap-3 p-3 text-sm">
                            <Checkbox
                              id={`select-evidence-${item.id}`}
                              checked={checked}
                              disabled={running || (!checked && activeIDs.length >= maxSelectedEvidence)}
                              onCheckedChange={(value) =>
                                onSelectionChange(
                                  value === true ? [...activeIDs, item.id] : activeIDs.filter((id) => id !== item.id),
                                )
                              }
                            />
                            <div className="min-w-0 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="break-all font-medium">{item.asset}</span>
                                <span className="text-muted-foreground">
                                  {kindLabel[item.kind]} · {item.provider}
                                </span>
                                <Badge variant="outline">{observationStatus[item.status]}</Badge>
                              </div>
                              <p className="text-muted-foreground text-xs">
                                查询 {new Date(item.queried_at).toLocaleString()} · 观测{" "}
                                {item.observed_at ? new Date(item.observed_at).toLocaleString() : "未知"}
                              </p>
                              {item.reason && (
                                <p className="text-muted-foreground text-xs">
                                  {observationReasons[item.reason] ?? "供应商核验失败"}
                                </p>
                              )}
                              {item.count !== undefined && (
                                <p className="text-muted-foreground text-xs">DNS 数据集计数 {item.count}</p>
                              )}
                            </div>
                          </label>
                        </li>
                      );
                    })}
                  </ul>
                )}
                {evidence.length > 0 && (
                  <Button
                    size="sm"
                    disabled={running || activeIDs.length === 0 || selectionUnchanged}
                    onClick={() => void runReview()}
                  >
                    {running && <Spinner />}
                    {latest ? "重新研判" : "开始研判"}
                  </Button>
                )}
                {reviewError && (
                  <p className="text-destructive text-sm" role="alert">
                    {reviewError}
                  </p>
                )}
              </section>
              {reviews.length > 0 && (
                <section className="space-y-3">
                  <h3 className="font-medium text-sm">研判记录</h3>
                  {reviews.map((review, index) => (
                    <article key={review.id} className="rounded-lg border">
                      <button
                        type="button"
                        aria-expanded={openReviewID === review.id}
                        className="flex w-full flex-wrap items-center justify-between gap-2 p-3 text-left text-sm"
                        onClick={() => setOpenReviewID(openReviewID === review.id ? undefined : review.id)}
                      >
                        <span className="font-medium">第 {reviews.length - index} 轮</span>
                        <span className="text-muted-foreground text-xs">
                          {new Date(review.created_at).toLocaleString()}
                        </span>
                      </button>
                      {openReviewID === review.id && (
                        <ReviewCard review={review} evidence={byID} onOpenAsset={onOpenAsset} />
                      )}
                    </article>
                  ))}
                </section>
              )}
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
