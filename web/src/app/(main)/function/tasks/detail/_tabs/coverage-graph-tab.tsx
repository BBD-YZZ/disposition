"use client";

import * as React from "react";

import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { CoverageGraphEdge, CoverageGraphNode } from "@/lib/types";

import { CoverageNeuralStage } from "./coverage-neural/CoverageNeuralStage";

// 覆盖图谱：视觉按 neural-creator-dashboard 1:1 复刻（光球 + 水母 + 触须 + 分析栏），
// 数据全部来自当前任务真实的 /api/tasks/{id}/coverage-graph 接口。
export function CoverageGraphTab({
  taskId,
  taskName,
  coverageEnabled = true,
}: {
  taskId: string;
  taskName?: string;
  coverageEnabled?: boolean;
}) {
  const [data, setData] = React.useState<{ nodes: CoverageGraphNode[]; edges: CoverageGraphEdge[] } | null>(null);
  const [loading, setLoading] = React.useState(true);

  const fetchGraph = React.useCallback(() => {
    setLoading(true);
    api
      .taskCoverageGraph(taskId)
      .then((g) => {
        // 资产覆盖度功能关闭(B1)：仍出图，但抹平 tested 状态——不显示测试进度、不做已测高亮。
        const nodes = coverageEnabled
          ? (g.nodes ?? [])
          : (g.nodes ?? []).map((n) => ({ ...n, tested: false }));
        setData({ nodes, edges: g.edges ?? [] });
      })
      .catch((err) => {
        console.warn("[coverage] 加载覆盖图谱失败", err);
      })
      .finally(() => setLoading(false));
  }, [taskId, coverageEnabled]);

  React.useEffect(() => {
    fetchGraph();
  }, [fetchGraph]);

  return (
    <Card className="border-border/60 bg-[#0d0e0e] py-0 shadow-sm">
      <CardContent className="p-0">
        <div className="h-[76vh] min-h-[640px] w-full overflow-hidden rounded-xl">
          <CoverageNeuralStage
            data={data}
            taskId={taskId}
            title={taskName || "资产覆盖空间"}
            subtitle={taskId}
            loading={loading}
            onRefresh={fetchGraph}
          />
        </div>
      </CardContent>
    </Card>
  );
}
