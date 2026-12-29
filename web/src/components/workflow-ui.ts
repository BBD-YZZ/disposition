import type {
  WorkflowEdge,
  WorkflowGraph,
  WorkflowNode,
  WorkflowNodeType,
  WorkflowRunStatus,
} from "@/lib/types";

// 工作流画布与运行记录共用的元数据/工具函数（纯数据，不含 React 组件）。

export const WORKFLOW_NODE_TYPES: { type: WorkflowNodeType; label: string; color: string; hint: string }[] = [
  { type: "start", label: "开始", color: "var(--signal-ok)", hint: "工作流入口，输出 inputs.message" },
  { type: "agent", label: "Agent", color: "var(--primary)", hint: "调用智能体执行节点指令，可引用 {{变量}}" },
  { type: "tool", label: "工具", color: "var(--signal-warn)", hint: "直接执行内置 / 自定义 / 领域 / MCP 工具" },
  { type: "condition", label: "条件", color: "var(--signal-trace)", hint: "按表达式判断，出边标记 是 / 否" },
  { type: "hitl", label: "人工审批", color: "var(--signal-bad)", hint: "运行暂停，等待人工批准或拒绝" },
  { type: "output", label: "输出", color: "var(--signal-ok)", hint: "登记输出变量（终点节点，不能有出边）" },
  { type: "end", label: "结束", color: "var(--muted-foreground)", hint: "结束路径（可选终点节点）" },
];

export const WORKFLOW_NODE_META: Record<WorkflowNodeType, { label: string; color: string; hint: string }> =
  Object.fromEntries(WORKFLOW_NODE_TYPES.map((n) => [n.type, { label: n.label, color: n.color, hint: n.hint }])) as Record<
    WorkflowNodeType,
    { label: string; color: string; hint: string }
  >;

export const WORKFLOW_RUN_STATUS: Record<WorkflowRunStatus, { label: string; color: string }> = {
  running: { label: "执行中", color: "var(--signal-trace)" },
  awaiting_hitl: { label: "待审批", color: "var(--signal-warn)" },
  completed: { label: "已完成", color: "var(--signal-ok)" },
  failed: { label: "失败", color: "var(--signal-bad)" },
  rejected: { label: "已拒绝", color: "var(--signal-bad)" },
  cancelled: { label: "已取消", color: "var(--muted-foreground)" },
  interrupted: { label: "已中断", color: "var(--signal-warn)" },
};

export const WORKFLOW_NODE_RUN_STATUS: Record<string, { label: string; color: string }> = {
  completed: { label: "完成", color: "var(--signal-ok)" },
  failed: { label: "失败", color: "var(--signal-bad)" },
  rejected: { label: "已拒绝", color: "var(--signal-bad)" },
  skipped: { label: "已跳过", color: "var(--muted-foreground)" },
  cancelled: { label: "已取消", color: "var(--muted-foreground)" },
};

export function blankWorkflowGraph(): WorkflowGraph {
  return {
    nodes: [
      { id: "start_1", type: "start", label: "开始", position: { x: 80, y: 200 }, config: {} },
      {
        id: "agent_2",
        type: "agent",
        label: "执行任务",
        position: { x: 300, y: 200 },
        config: {
          agent_key: "auto",
          instruction: "请完成以下目标并给出结论与证据：\n{{inputs.message}}",
          output_key: "agent_result",
          max_turns: 20,
          timeout_seconds: 300,
        },
      },
      {
        id: "output_3",
        type: "output",
        label: "结果输出",
        position: { x: 520, y: 200 },
        config: { output_key: "result", source_binding: { from: "outputs", field: "agent_result" } },
      },
    ],
    edges: [
      { id: "e1", source: "start_1", target: "agent_2", label: "", config: {} },
      { id: "e2", source: "agent_2", target: "output_3", label: "", config: {} },
    ],
    config: {},
  };
}

/** 给条件节点新加出边时推断下一个分支（先 是/true，再 否/false）。 */
export function nextConditionBranch(edges: WorkflowEdge[], sourceId: string): { label: string; branch: "true" | "false" } | null {
  const outs = edges.filter((e) => e.source === sourceId);
  if (outs.length >= 2) return null;
  const hasTrue = outs.some((e) => String(e.config?.branch ?? "") === "true" || e.label === "是" || e.label === "true");
  const hasFalse = outs.some((e) => String(e.config?.branch ?? "") === "false" || e.label === "否" || e.label === "false");
  if (!hasTrue) return { label: "是", branch: "true" };
  if (!hasFalse) return { label: "否", branch: "false" };
  return null;
}

/** 新节点的默认配置（与后端校验要求保持一致）。 */
export function defaultNodeConfig(type: WorkflowNodeType): Record<string, unknown> {
  switch (type) {
    case "agent":
      return {
        agent_key: "auto",
        instruction: "请基于上游输入继续处理：\n{{previous.output}}",
        output_key: "agent_result",
        max_turns: 20,
        timeout_seconds: 300,
      };
    case "tool":
      return {
        agent_key: "auto",
        tool_name: "Bash",
        arguments: '{"command":"echo {{inputs.message}}"}',
        output_key: "tool_result",
        timeout_seconds: 120,
      };
    case "condition":
      return { expression: '{{previous.output}} != ""' };
    case "hitl":
      return { prompt: "请确认是否继续执行：\n{{previous.output}}", reviewer: "human" };
    case "output":
      return { output_key: "result" };
    default:
      return {};
  }
}

export function workflowNodeLabel(node: WorkflowNode): string {
  return node.label?.trim() || node.id;
}

/** 简易分层自动排布：按拓扑层级横向排布，同层纵向错开。 */
export function autoLayoutGraph(graph: WorkflowGraph): WorkflowGraph {
  const ids = graph.nodes.map((n) => n.id);
  const incoming = new Map<string, string[]>();
  const outgoing = new Map<string, string[]>();
  for (const id of ids) {
    incoming.set(id, []);
    outgoing.set(id, []);
  }
  for (const e of graph.edges) {
    if (!incoming.has(e.target) || !outgoing.has(e.source)) continue;
    incoming.get(e.target)!.push(e.source);
    outgoing.get(e.source)!.push(e.target);
  }
  const level = new Map<string, number>();
  const visit = (id: string, stack: Set<string>): number => {
    const cached = level.get(id);
    if (cached !== undefined) return cached;
    if (stack.has(id)) return 0;
    stack.add(id);
    let lv = 0;
    for (const src of incoming.get(id) ?? []) lv = Math.max(lv, visit(src, stack) + 1);
    stack.delete(id);
    level.set(id, lv);
    return lv;
  };
  for (const id of ids) visit(id, new Set());
  const rows = new Map<number, string[]>();
  for (const id of ids) {
    const lv = level.get(id) ?? 0;
    if (!rows.has(lv)) rows.set(lv, []);
    rows.get(lv)!.push(id);
  }
  const pos = new Map<string, { x: number; y: number }>();
  for (const [lv, row] of [...rows.entries()].sort((a, b) => a[0] - b[0])) {
    row.sort();
    const offsetY = Math.max(0, (Math.max(...[...rows.values()].map((r) => r.length)) - row.length) / 2) * 140;
    row.forEach((id, idx) => {
      pos.set(id, { x: 80 + lv * 260, y: 120 + offsetY + idx * 140 });
    });
  }
  return {
    ...graph,
    nodes: graph.nodes.map((n) => ({ ...n, position: pos.get(n.id) ?? n.position })),
  };
}

export function fmtWorkflowTime(ts?: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

export function fmtWorkflowMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  return `${(ms / 60_000).toFixed(1)}m`;
}

export function workflowErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
