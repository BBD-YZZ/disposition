import { ApprovalRecords } from "@/components/approval-records";
import { PageHeader, Signal } from "@/components/instrument";

export default function ApprovalsPage() {
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-5 p-4 sm:p-6">
      <PageHeader
        index="16"
        channel="APPROVALS / LEDGER"
        title="审批记录"
        subtitle="拦截审批的计算与裁决台账：待处理队列、历史记录与执行结果"
        meta={<Signal tone="trace" label="实时台账" pulse={false} />}
      />
      <div className="border border-border/65 px-4 py-4">
        <ApprovalRecords />
      </div>
    </div>
  );
}
