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
const SECTIONS: { key: SectionKey; index: string; title: string; meta: string }[] = [
  { key: "runtime", index: "01", title: "运行环境", meta: "RUNTIME" },
  { key: "constraints", index: "02", title: "操作约束", meta: "CONSTRAINT" },
  { key: "params", index: "03", title: "运行参数", meta: "PARAMS" },
  { key: "update", index: "04", title: "版本更新", meta: "UPDATE" },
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
  // 左侧分区索引的当前项，只影响渲染哪一个分区，不参与任何读写逻辑。
  const [section, setSection] = React.useState<SectionKey>("runtime");

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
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
