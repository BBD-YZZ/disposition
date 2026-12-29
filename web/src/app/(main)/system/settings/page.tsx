"use client";

import * as React from "react";

import { toast } from "sonner";

import { Deck, PageHeader, RailRow, Signal, Split } from "@/components/instrument";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { Settings } from "@/lib/types";

import { UpdateCard } from "./_components/update-card";

type SectionKey = "runtime" | "constraints" | "params" | "update";

// 左侧分区索引：只做导航与标题，条目顺序即面板编号。
// 「版本更新」入口暂时隐藏（组件/接口保留，RESTORE 时把条目加回即可）。
const SECTIONS: { key: SectionKey; index: string; title: string; meta: string }[] = [
  { key: "runtime", index: "01", title: "运行环境", meta: "RUNTIME" },
  { key: "constraints", index: "02", title: "操作约束", meta: "CONSTRAINT" },
  { key: "params", index: "03", title: "运行参数", meta: "PARAMS" },
];

/** 分区内的一行字段：左侧等宽标签（固定宽），右侧控件与说明，行与行之间只用发丝线。 */
function FieldRow({
  label,
  htmlFor,
  children,
  description,
}: {
  label: string;
  htmlFor?: string;
  children: React.ReactNode;
  description?: React.ReactNode;
}) {
  return (
    <div className="grid grid-cols-1 gap-2 py-3.5 md:grid-cols-[8rem_minmax(0,1fr)] md:gap-5">
      <Label htmlFor={htmlFor} className="mono-label block pt-0.5 text-[12px]">
        {label}
      </Label>
      <div className="min-w-0">
        {children}
        {description && <div className="mt-2 text-[12.5px] text-muted-foreground leading-relaxed">{description}</div>}
      </div>
    </div>
  );
}

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [toolDeferBuiltin, setToolDeferBuiltin] = React.useState(false);
  // 技能正文预算（M9-A）：单次注入的字数上限，0=不截断，默认 8000。
  const [skillInlineMax, setSkillInlineMax] = React.useState(8000);
  // 检索注入（M8-C）：历史同类漏洞自动注入 planner/worker 上下文，默认开。
  const [findingRecall, setFindingRecall] = React.useState(true);
  // 知识库 RAG 自动注入：对话/planner/worker 自动检索安全知识库并注入参考片段，默认开。
  const [knowledgeRecall, setKnowledgeRecall] = React.useState(true);
  // 审批作用域：off / chat / all。
  const [askScope, setAskScope] = React.useState("off");
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 计划执行 2.0：复盘与重规划。
  const [planReplan, setPlanReplan] = React.useState(true);
  const [planLoopMax, setPlanLoopMax] = React.useState(10);
  const [planStepRetry, setPlanStepRetry] = React.useState(1);
  const [planStepTimeout, setPlanStepTimeout] = React.useState(8);
  // 左侧分区索引的当前项，只影响渲染哪一个分区，不参与任何读写逻辑。
  const [section, setSection] = React.useState<SectionKey>("runtime");

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setToolDeferBuiltin(!!s.tool_defer_builtin);
    setSkillInlineMax(typeof s.skill_inline_max === "number" ? s.skill_inline_max : 8000);
    setFindingRecall(s.finding_recall_inject !== false);
    setKnowledgeRecall(s.knowledge_recall_inject !== false);
    setAskScope(s.intercept_ask_scope ?? "off");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setPlanReplan(s.plan_execute_replan_enabled !== false);
    setPlanLoopMax(typeof s.plan_execute_loop_max_iterations === "number" ? s.plan_execute_loop_max_iterations : 10);
    setPlanStepRetry(typeof s.plan_execute_step_retry === "number" ? s.plan_execute_step_retry : 1);
    setPlanStepTimeout(
      typeof s.plan_execute_step_timeout_minutes === "number" ? s.plan_execute_step_timeout_minutes : 8,
    );
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("并发数必须是大于 0 的整数");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("已保存并发工作 agent 数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("已保存 Python 解释器配置");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [apply]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 Agent 自动绑定流量" : "已关闭 Agent 自动绑定流量");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleToolDeferBuiltin = (v: boolean) => {    setToolDeferBuiltin(v);
    setSaving(true);
    api
      .setSettings({ tool_defer_builtin: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启按需注入工具" : "已关闭按需注入工具");
      })
      .catch((e) => {
        setToolDeferBuiltin(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const saveSkillInlineMax = (v: number) => {
    const prior = skillInlineMax;
    setSkillInlineMax(v); // optimistic
    setSaving(true);
    api
      .setSettings({ skill_inline_max: v })
      .then((s) => {
        apply(s);
        toast.success(v === 0 ? "已关闭技能正文截断（全量注入）" : `技能正文预算已设为 ${v} 字`);
      })
      .catch((e) => {
        setSkillInlineMax(prior);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const togglePlanReplan = (v: boolean) => {
    setPlanReplan(v);
    setSaving(true);
    api
      .setSettings({ plan_execute_replan_enabled: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启计划自动复盘重规划" : "已关闭自动复盘（回退线性计划执行）");
      })
      .catch((e) => {
        setPlanReplan(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const savePlanLoopMax = (v: number) => {
    const prior = planLoopMax;
    setPlanLoopMax(v);
    setSaving(true);
    api
      .setSettings({ plan_execute_loop_max_iterations: v })
      .then((s) => {
        apply(s);
        toast.success(`计划单轮复盘上限已设为 ${v} 轮`);
      })
      .catch((e) => {
        setPlanLoopMax(prior);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const savePlanStepRetry = (v: number) => {
    const prior = planStepRetry;
    setPlanStepRetry(v);
    setSaving(true);
    api
      .setSettings({ plan_execute_step_retry: v })
      .then((s) => {
        apply(s);
        toast.success(v === 0 ? "已关闭步骤失败自动重试" : `步骤失败自动重试已设为 ${v} 次`);
      })
      .catch((e) => {
        setPlanStepRetry(prior);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const savePlanStepTimeout = (v: number) => {
    const prior = planStepTimeout;
    setPlanStepTimeout(v);
    setSaving(true);
    api
      .setSettings({ plan_execute_step_timeout_minutes: v })
      .then((s) => {
        apply(s);
        toast.success(`计划单步时间预算已设为 ${v} 分钟`);
      })
      .catch((e) => {
        setPlanStepTimeout(prior);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleFindingRecall = (v: boolean) => {
    setFindingRecall(v);
    setSaving(true);
    api
      .setSettings({ finding_recall_inject: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启历史漏洞检索注入" : "已关闭历史漏洞检索注入");
      })
      .catch((e) => {
        setFindingRecall(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleKnowledgeRecall = (v: boolean) => {
    setKnowledgeRecall(v);
    setSaving(true);
    api
      .setSettings({ knowledge_recall_inject: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启知识库检索注入" : "已关闭知识库检索注入");
      })
      .catch((e) => {
        setKnowledgeRecall(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const saveAskScope = (v: string) => {
    const prior = askScope;
    setAskScope(v); // optimistic
    setSaving(true);
    api
      .setSettings({ intercept_ask_scope: v })
      .then((s) => {
        apply(s);
        toast.success(
          v === "off"
            ? "已关闭审批拦截（ask 规则直接放行）"
            : v === "chat"
              ? "审批仅在对话中生效，后台任务自动放行"
              : "审批在对话与后台任务中都生效",
        );
      })
      .catch((e) => {
        setAskScope(prior);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "已保存全局代理" : "已清除全局代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  return (
    <div className="flex flex-1 flex-col gap-5">
      <PageHeader
        index="18"
        channel="SETTINGS / SYSTEM"
        title="系统配置"
        subtitle="全局运行时开关"
        meta={
          <>
            <Signal tone={loaded ? "ok" : "warn"} label={loaded ? "已就绪" : "读取中"} pulse={!loaded} />
            <span className="tech text-[12px] text-muted-foreground tabular-nums">
              {saving || savingWorkers ? "保存中" : "空闲"}
            </span>
          </>
        }
      />

      <Split
        rail={
          <div className="flex flex-col">
            <div className="flex items-center justify-between border-border/60 border-b pb-2 pl-2">
              <span className="mono-label text-[12px]">索引</span>
              <span className="tech text-[12px] text-muted-foreground/70 tabular-nums">共 {SECTIONS.length} 项</span>
            </div>
            {SECTIONS.map((s) => (
              <RailRow
                key={s.key}
                title={s.title}
                active={section === s.key}
                onClick={() => setSection(s.key)}
              />
            ))}
          </div>
        }
      >
        {section === "runtime" && (
          <Deck
            index="01"
            title="运行环境"
            hint="流量与代理"
            bodyClassName="divide-y divide-border/40 border-border/60 border-t"
          >
            <FieldRow
              label="流量捕获"
              htmlFor="traffic-capture"
              description={
                <>
                  开启后，所有 Agent 的 HTTP 流量经记录代理全量落库，并向 Agent 注入 traffic_search / traffic_get
                  工具与代理配置（提示词含代理说明）。
                  <br />
                  关闭（默认）时不记录任何流量：Agent
                  <b>不会</b>拿到代理配置与流量工具，提示词也<b>不含</b>代理相关内容。切换后会即时重建 Agent 生效。
                </>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {trafficCapture ? "已开启 · 正在记录流量并注入代理" : "已关闭 · 不记录、不注入代理"}
                </span>
                <Switch
                  id="traffic-capture"
                  checked={trafficCapture}
                  disabled={!loaded || saving}
                  onCheckedChange={toggleTraffic}
                />
              </div>
            </FieldRow>

            <FieldRow
              label="Agent 自动绑定流量"
              htmlFor="agent-traffic-binding"
              description={
                <span id="agent-traffic-binding-description">
                  默认关闭。开启后，漏洞入库时触发的报告 Agent 会核对已有 HTTP 请求/响应，关联对应流量后再编写报告。
                  <b>查阅数据包及额外的工具调用会增加 Token 消耗。</b>
                  <br />
                  TCP、未抓包或没有匹配流量时仍可正常上报。此开关不影响流量捕获、人工绑定及已保存证据的查看。 对下一轮
                  Agent 生效；关闭后会立即拒绝新的自动绑定。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {agentTrafficBinding ? "已开启 · 会增加 Token 消耗" : "已关闭 · 可继续人工绑定"}
                </span>
                <Switch
                  id="agent-traffic-binding"
                  aria-describedby="agent-traffic-binding-description"
                  checked={agentTrafficBinding}
                  disabled={!loaded || saving}
                  onCheckedChange={toggleAgentTrafficBinding}
                />
              </div>
            </FieldRow>

            <FieldRow
              label="工具按需注入"
              htmlFor="tool-defer-builtin"
              description={
                <span id="tool-defer-builtin-description">
                  默认关闭。开启后，除 Read/Bash 这类核心工具外，其余工具（资产、漏洞、探索、流量等）
                  的参数说明不再每轮随请求发送，模型需要时先用 SearchExtraTools 检索、再用 ExecuteExtraTool 调用。
                  <b>可显著降低每轮请求的 token 占用，但会增加 1-2 次额外工具调用。</b>
                  <br />
                  关闭后恢复为全量发送。开关在下一轮对话/任务时生效，不影响进行中的运行。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {toolDeferBuiltin ? "已开启 · 按需检索工具参数" : "已关闭 · 全量发送工具参数"}
                </span>
                <Switch
                  id="tool-defer-builtin"
                  aria-describedby="tool-defer-builtin-description"
                  checked={toolDeferBuiltin}
                  disabled={!loaded || saving}
                  onCheckedChange={toggleToolDeferBuiltin}
                />
              </div>
            </FieldRow>

            <FieldRow
              label="技能正文预算"
              htmlFor="skill-inline-max"
              description={
                <span id="skill-inline-max-description">
                  技能被调用时，正文会以独立消息注入上下文。超过该上限时按行截断，并追加「完整文件路径 +
                  章节行号区间 + 同目录可精读文件」导航，模型可用 Read 精确读取需要的部分。
                  <b>默认 8000 字；选「不截断」会一次性灌入全文（长技能可达两万字以上）。</b>
                  <br />
                  每轮装配时读取，改完下一轮生效；若部署时设置了环境变量 DISPOSITION_SKILL_INLINE_MAX，则以它为准。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {skillInlineMax === 0 ? "不截断 · 全量注入正文" : `超过 ${skillInlineMax} 字时截断并给出导航`}
                </span>
                <select
                  id="skill-inline-max"
                  aria-describedby="skill-inline-max-description"
                  className="h-9 rounded-md border border-input bg-transparent px-3 text-[13px]"
                  value={String(skillInlineMax)}
                  disabled={!loaded || saving}
                  onChange={(e) => saveSkillInlineMax(Number(e.target.value))}
                >
                  <option value="0">不截断（全量注入）</option>
                  <option value="4000">4000 字</option>
                  <option value="8000">8000 字（默认）</option>
                  <option value="16000">16000 字</option>
                  {![0, 4000, 8000, 16000].includes(skillInlineMax) && (
                    <option value={String(skillInlineMax)}>{skillInlineMax} 字（自定义）</option>
                  )}
                </select>
              </div>
            </FieldRow>

            <FieldRow
              label="历史漏洞检索注入"
              htmlFor="finding-recall-inject"
              description={
                <span id="finding-recall-inject-description">
                  默认开启。开启后，规划者与执行者在每轮开始前，会按任务目标与当前意图自动检索平台历史上的同类漏洞
                  （名称、类型、摘要、证据），把最相关的几条压成简短提示注入上下文，便于复用已验证的判定思路、少走弯路。
                  <b>只读，单轮最多 5 条且总长受限，token 增量很小。</b>
                  <br />
                  关闭后不再自动注入，agent 仍可按需调用 search_findings 工具主动检索。改完下一轮生效。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {findingRecall ? "已开启 · 自动注入历史同类漏洞" : "已关闭 · 仅按需检索"}
                </span>
                <Switch
                  id="finding-recall-inject"
                  aria-describedby="finding-recall-inject-description"
                  checked={findingRecall}
                  disabled={!loaded || saving}
                  onCheckedChange={toggleFindingRecall}
                />
              </div>
            </FieldRow>

            <FieldRow
              label="知识库检索注入"
              htmlFor="knowledge-recall-inject"
              description={
                <span id="knowledge-recall-inject-description">
                  默认开启。开启后，智能对话每轮、规划者每轮与执行者每个意图开始前，会按问题/目标/意图关键词自动检索
                  「知识检索」页维护的平台安全知识库（漏洞原理、检测步骤、绕过技巧等），把最相关的至多 3 条片段压成短提示注入上下文。
                  <b>只读，总长不超过 1300 字；知识库为空或无命中时不注入。</b>
                  <br />
                  关闭后不再自动注入，agent 仍可按需调用 search_knowledge 工具主动检索。改完下一轮生效。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {knowledgeRecall ? "已开启 · 自动注入平台知识库片段" : "已关闭 · 仅按需检索"}
                </span>
                <Switch
                  id="knowledge-recall-inject"
                  aria-describedby="knowledge-recall-inject-description"
                  checked={knowledgeRecall}
                  disabled={!loaded || saving}
                  onCheckedChange={toggleKnowledgeRecall}
                />
              </div>
            </FieldRow>

            <FieldRow
              label="计划自动复盘重规划"
              htmlFor="plan-replan-enabled"
              description={
                <span id="plan-replan-enabled-description">
                  默认开启。开启后「计划执行」每跑完一步会做一次复盘，基于真实结果决定：继续原计划、调整剩余步骤
                  （增删改）或提前收尾；发现新线索时会追加验证步骤，避免机械重复扫描。
                  <b>会额外产生少量复盘模型调用。</b>
                  <br />
                  关闭后回退为旧版「一次性规划 → 顺序执行 → 汇总」的线性流程。对之后启动的计划执行生效，不影响单兵作战与专家协作。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {planReplan ? "已开启 · 每步结束后自动复盘" : "已关闭 · 线性执行计划"}
                </span>
                <Switch
                  id="plan-replan-enabled"
                  aria-describedby="plan-replan-enabled-description"
                  checked={planReplan}
                  disabled={!loaded || saving}
                  onCheckedChange={togglePlanReplan}
                />
              </div>
            </FieldRow>

            <FieldRow
              label="计划复盘轮次上限"
              htmlFor="plan-loop-max"
              description={
                <span id="plan-loop-max-description">
                  单次计划执行最多做多少次复盘决策（默认 10 轮，范围 1~30）。达到上限时停止追加步骤并转入汇总，
                  剩余未执行步骤仍可手动重跑。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">单轮最多复盘 {planLoopMax} 次</span>
                <select
                  id="plan-loop-max"
                  aria-describedby="plan-loop-max-description"
                  className="h-9 rounded-md border border-input bg-transparent px-3 text-[13px]"
                  value={String(planLoopMax)}
                  disabled={!loaded || saving || !planReplan}
                  onChange={(e) => savePlanLoopMax(Number(e.target.value))}
                >
                  {[3, 5, 10, 15, 20].map((n) => (
                    <option key={n} value={n}>
                      {n} 轮{n === 10 ? "（默认）" : ""}
                    </option>
                  ))}
                  {![3, 5, 10, 15, 20].includes(planLoopMax) && (
                    <option value={planLoopMax}>{planLoopMax} 轮（自定义）</option>
                  )}
                </select>
              </div>
            </FieldRow>

            <FieldRow
              label="步骤失败重试次数"
              htmlFor="plan-step-retry"
              description={
                <span id="plan-step-retry-description">
                  单个步骤执行失败（模型调用异常/超时等）时自动重试的次数（默认 1 次，范围 0~3）。
                  重试后仍失败会把该步骤标记为「阻塞（blocked）」并交给复盘器决定改换方法或部分收尾，
                  不再让整份多步计划立即失败；阻塞步骤仍可手动重跑。仅影响计划执行，不影响单兵作战与专家协作。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  {planStepRetry === 0 ? "关闭 · 失败即标记阻塞" : `失败后自动重试 ${planStepRetry} 次`}
                </span>
                <select
                  id="plan-step-retry"
                  aria-describedby="plan-step-retry-description"
                  className="h-9 rounded-md border border-input bg-transparent px-3 text-[13px]"
                  value={String(planStepRetry)}
                  disabled={!loaded || saving}
                  onChange={(e) => savePlanStepRetry(Number(e.target.value))}
                >
                  {[0, 1, 2, 3].map((n) => (
                    <option key={n} value={n}>
                      {n} 次{n === 1 ? "（默认）" : n === 0 ? "（不重试）" : ""}
                    </option>
                  ))}
                </select>
              </div>
            </FieldRow>

            <FieldRow
              label="计划单步时间预算"
              htmlFor="plan-step-timeout"
              description={
                <span id="plan-step-timeout-description">
                  单个计划步骤最长可执行时间（默认 8 分钟，范围 1~30 分钟）。超时会中止该步骤并标记为「阻塞（blocked）」
                  交给复盘器改用小范围/分批步骤或部分收尾，避免全端口扫描等重步骤独占整轮时间；仅影响计划执行，
                  不影响单兵作战与专家协作。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[13px] text-muted-foreground">
                  单步最长 {planStepTimeout} 分钟（到时自动标记阻塞）
                </span>
                <select
                  id="plan-step-timeout"
                  aria-describedby="plan-step-timeout-description"
                  className="h-9 rounded-md border border-input bg-transparent px-3 text-[13px]"
                  value={String(planStepTimeout)}
                  disabled={!loaded || saving}
                  onChange={(e) => savePlanStepTimeout(Number(e.target.value))}
                >
                  {[5, 8, 10, 15, 20, 30].map((n) => (
                    <option key={n} value={n}>
                      {n} 分钟{n === 8 ? "（默认）" : ""}
                    </option>
                  ))}
                  {![5, 8, 10, 15, 20, 30].includes(planStepTimeout) && (
                    <option value={planStepTimeout}>{planStepTimeout} 分钟（自定义）</option>
                  )}
                </select>
              </div>
            </FieldRow>

            <FieldRow
              label="审批作用域"
              htmlFor="intercept-ask-scope"
              description={
                <span id="intercept-ask-scope-description">
                  控制「需人工确认」的拦截规则（文件写入与修改、Shell 会话发送、资产与范围变更、自定义工具调用）在哪些场景真正停下来等你审批。
                  <br />
                  <b>关闭</b>：ask 规则直接放行，只保留破坏性操作的硬拒绝（默认）。
                  <b>仅对话</b>：对话里逐次等你确认，后台任务自动放行——无人值守时不会每步等满超时再被拒。
                  <b>全部</b>：对话与后台任务都会等待，任务会停在审批页等你处理。
                  <br />
                  审批入口在「系统 → 拦截 → 审批记录」。改完即时生效。
                </span>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <select
                  id="intercept-ask-scope"
                  aria-describedby="intercept-ask-scope-description"
                  className="h-9 rounded-md border border-input bg-transparent px-3 text-[13px]"
                  value={askScope}
                  disabled={!loaded || saving}
                  onChange={(e) => saveAskScope(e.target.value)}
                >
                  <option value="off">关闭</option>
                  <option value="chat">仅对话</option>
                  <option value="all">对话与后台任务</option>
                </select>
              </div>
            </FieldRow>

            <FieldRow
              label="代理地址"
              htmlFor="global-proxy"
              description={
                <>
                  所有 Agent 的<b>目标流量</b>经此代理出网（隐藏源 IP / 走跳板）。支持 <b>http / https / socks5</b>
                  ，可带 <code>user:pass</code> 认证。留空=直连。
                  <br />
                  开启<b>流量捕获</b>时，它作为记录代理的<b>上游</b>
                  （流量仍全量落库，再经此代理出网）；关闭捕获时，直接注入 Agent 的 bash / WebFetch
                  出网。与网络搜索代理、LLM 代理相互独立。
                  <br />
                  <b>提示</b>：socks5 在<b>关闭捕获</b>时依赖各命令行工具对 <code>ALL_PROXY</code> 的支持（curl
                  可用，部分工具可能忽略）； 若主要用 socks5，建议开启流量捕获——此路径由 MITM
                  亲自拨号，工具无感知、稳定生效。
                </>
              }
            >
              <div className="flex flex-col gap-2">
                <div className="flex items-center gap-2">
                  <Input
                    id="global-proxy"
                    autoComplete="off"
                    placeholder="socks5://user:pass@host:1080 或 http://host:port（留空=直连）"
                    value={globalProxyInput}
                    disabled={!loaded || savingGlobalProxy}
                    onChange={(e) => setGlobalProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                    保存
                  </Button>
                </div>
                <p className="text-[12.5px] text-muted-foreground">
                  {globalProxyInput.trim() ? "已配置 · 所有目标流量经此代理出网" : "未配置 · 目标流量直连出网"}
                </p>
              </div>
            </FieldRow>
          </Deck>
        )}

        {section === "constraints" && (
          <Deck
            index="03"
            title="操作约束"
            hint="注入范围"
            bodyClassName="divide-y divide-border/40 border-border/60 border-t"
          >
            <FieldRow
              label="注入规划者（planner）"
              htmlFor="inject-planner"
              description={
                <>
                  开启后，把每个任务的<b>操作约束</b>（在任务总览「操作约束」里维护的 allow/deny 条目）拼进对应 Agent
                  的系统提示，用来框定探索边界（如「仅测当前端口」「禁止爆破」）。
                  <br />
                  可分别控制注入到 <b>规划者（planner）</b>与 <b>执行者（worker）</b>
                  ；默认都开。切换即时生效（下一轮读取），无需重建 Agent。关闭后该 Agent 不再看到约束。
                </>
              }
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span
                  className="tech text-[12px]"
                  style={{ color: injectPlanner ? "var(--signal-ok)" : "var(--signal-warn)" }}
                >
                  {injectPlanner ? "已开启" : "已关闭"}
                </span>
                <Switch
                  id="inject-planner"
                  checked={injectPlanner}
                  disabled={!loaded}
                  onCheckedChange={toggleInjectPlanner}
                />
              </div>
            </FieldRow>
            <FieldRow label="注入执行者（worker）" htmlFor="inject-worker">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span
                  className="tech text-[12px]"
                  style={{ color: injectWorker ? "var(--signal-ok)" : "var(--signal-warn)" }}
                >
                  {injectWorker ? "已开启" : "已关闭"}
                </span>
                <Switch
                  id="inject-worker"
                  checked={injectWorker}
                  disabled={!loaded}
                  onCheckedChange={toggleInjectWorker}
                />
              </div>
            </FieldRow>
          </Deck>
        )}

        {section === "params" && (
          <Deck
            index="03"
            title="运行参数"
            hint="Python · 由 worker 执行"
            bodyClassName="divide-y divide-border/40 border-border/60 border-t"
          >
            <FieldRow
              label="Python 解释器"
              description={
                <>
                  自定义 <b>script</b> 类型工具用它跑 Python。开机会自动检测（python3 优先）；此处可手填 venv /
                  特定版本的绝对路径，留空则运行时自动检测。
                </>
              }
            >
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  className="min-w-0 flex-1 font-mono text-sm"
                  placeholder="/usr/bin/python3（留空=自动检测）"
                  value={pyInterp}
                  disabled={!loaded || saving}
                  onChange={(e) => setPyInterp(e.target.value)}
                />
                <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                  重新检测
                </Button>
                <Button onClick={savePython} disabled={!loaded || saving}>
                  保存
                </Button>
              </div>
            </FieldRow>

            <FieldRow
              label="工作并发 · Work Agent 数"
              description={
                <>
                  每个任务并发运行的工作 agent 数量（默认 3）。数值越大并发探测越多、消耗也越高。修改后
                  <b>对之后启动的任务生效</b>，正在运行的任务不受影响。
                </>
              }
            >
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  type="number"
                  min={1}
                  className="w-32 font-mono text-sm"
                  placeholder="3"
                  value={workers}
                  disabled={!loaded || savingWorkers}
                  onChange={(e) => setWorkers(e.target.value)}
                />
                <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                  保存
                </Button>
              </div>
            </FieldRow>
          </Deck>
        )}

        {section === "update" && (
          <Deck index="04" title="版本与更新" hint="GitHub 发布">
            <UpdateCard />
          </Deck>
        )}
      </Split>
    </div>
  );
}
