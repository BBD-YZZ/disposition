# CyberStrikeAI 再精读、漏洞情报自审与编排能力优化分析报告

日期：2026-12-28

范围：
- 自审并优化 Disposition 漏洞情报（`vulnintel/`、`server/vulnintel_*.go`、`agent/vulnintel_tools.go`、`/system/vulnintel`）。
- 只读复读竞品 `C:\Users\lenovo\Desktop\Agent3\CyberStrikeAI-main` 的源码与文档，重点看多代理编排（plan_execute / supervisor）、最终交付治理、上下文压缩与续接。
- 对照 Disposition 现有计划执行与专家协作实现，列出真实缺口、优先级与验收建议。

约束：不引入 Eino、不改 `go.mod`、不改变单兵作战链路行为；竞品做法只做设计借鉴，不复制代码与框架。

---

## 一、结论摘要

1. **漏洞情报 P1/P2 自审共发现 8 个问题，已全部修复**：其中 3 个会造成数据缺失或误判（GHSA 游标推进漏页、KEV 存根无法被 GHSA 补详情、资产联动只覆盖近 7 天/KEV 的 500 条候选），1 个会让新披露漏洞被误标为「版本已确认」，其余为展示/诊断/清理类问题。详见第二节。
2. **CyberStrikeAI 近期增量里最值得借鉴的不是框架，而是四类纯业务治理**：
   - **Finalization Gate（最终交付闸门）**：模型自然语言只是候选，必须由代码判定才允许终态交付；
   - **攻击链证据反编造**：模型生成的节点若引用不存在的 `tool_call_id` 直接丢弃；
   - **压缩时自动上下文续接**：摘要生成前先落不可变原文快照，写 `note/context-*` 工作记录，并区分真实用户输入 / 系统摘要 / 模板来源；
   - **plan_execute 的纯业务预算与宽松解析**：输入/已完成步骤按比例裁剪、单步结果截断、宽松计划解析与 JSON 包裹文本 unwrap。
3. **我方计划执行与专家协作已有不少竞品没有或更强的能力**：结构化数据库计划/步骤状态与重跑、4 个内置角色 + 自定义角色、并行批量派发、交接包校验、supervisor 侧 Finalization Gate、事件泳道、项目黑板/共享工作区/续接摘要、按需工具披露、技能预算、HITL 审批闭环。**不需要推倒重来，也不应为此引入 Eino。**
4. **仍存在 8 类明确缺口**（详见第四节），最优先的是：
   - plan_execute 没有接入 Finalization Gate，且 supervisor 的证据判定**没有轮次边界**（上一轮工具调用即可满足本轮证据）；
   - 规划器/复盘器/主管决定的 token **不计入编排预算与会话统计**（`emit=nil`）；
   - supervisor 中断后**无断点续派**，派发历史只在内存，`turn_seq` 恒为 0；
   - 计划重跑存在状态机 bug：全部步骤已完成时计划会永久停在 `running`；
   - 内置角色工具策略默认全开，自定义角色缺 `denied_tools`；
   - 证据链只做「存在性」判断，不校验结论与 `tool_use_id`/证据文件的对应；
   - 压缩快照只写不读，跨步/跨角色仅靠截断字符串传递；
   - supervisor 缺总时长/总成本封顶与派发幂等。

---

## 二、漏洞情报自审与已实施优化

### 2.1 问题与处理

| # | 问题 | 影响 | 处理 |
|---|---|---|---|
| 1 | GHSA 首轮只取 3 页×100 条就把游标推进到「本批最大 updated」 | 首轮窗口内其余更新（更旧的页）永久跳过；跑起来后表现为 ghsa 收录明显偏少 | `FetchAdvisories` 不再客户端按 since 截断；`SyncGhsa` 改成分页游标：`More/NextPage/MaxUpdated`，未扫完时把 `<page>|<maxUpdated>` 存入 `vuln_sync_state.page_cursor`，扫完整个窗口才推进 `cursor`；写库失败停在当前页重试，不跳过条目 |
| 2 | KEV 同步先写入存根行（`source='kev'`、仅标记无详情），GHSA 把它当「已存在」只补区间，不补标题/描述/评分/引用 | GHSA-only 或 KEV 先行命中的 CVE 标题仍是 `KEV: ...`，描述为空，模型/页面看到的信息残缺 | `UpsertGhsa` 区分 source：存根行走 `enrichGhsaStub` 补全元数据（保留 `kev` 标记）；`GhsaFinding` 新增 `Description` 保存 advisory 原文 |
| 3 | NVD 后续补到同一条 CVE 时 `source` 仍停留在 `kev/ghsa` | `search_vulns` 的 `source` 提示失真，`counts.ghsa` 把 NVD 已补全的条目也算成 GHSA | `UpsertCVE` 冲突更新时把 `source IN ('kev','ghsa')` 归一为 `nvd`（不动 kev 标记列） |
| 4 | `SearchRecentCritical` 中 `version_undetermined = len(products)>0 && allUnpinned` | 新披露 CVE 没有 CPE/criteria 时 products 为空，反而被判为「版本已确认」——与「未知不代表安全」原则相反 | 改为 `len(products)==0 || allCriteriaUnpinned` |
| 5 | 资产联动只匹配「近 7 天修改或 KEV」的前 500 条候选 | 首次全量回填进来的旧 CVE（非 KEV）永远不参与资产匹配；实测 live 库 13 个资产仅命中 1 条 | `LinkAssetsToVulns` 改为：从全部 service 资产指纹提取 token（去版本号、连字符/点号变体、相邻词下划线组合、别名表），按 `lower(product)` 索引直接查全库 CVE；过滤 `go/net/http/tls/security/apache` 等泛化词，避免 Go net/http 误配 Apache `http_server`；每资产最多保留 50 条（KEV/高分优先）；写入改为事务内**全量替换**，清理失效命中 |
| 6 | 连通性自检返回的错误是 `HTTP 401`，诊断函数匹配 `status 401` | 自检失败时拿不到可执行建议 | 诊断匹配同时识别 `status 4xx` 与 `http 4xx` |
| 7 | `vulnVersionRanges[].raw` 拼接逻辑会覆盖/丢失边界 | 模型看到的区间文本可能只有 `< X` 或 `>=, <= X` 等残缺文本 | 改为按 `>= > <= <` 条件列表完整拼接 |
| 8 | PoC 同步累计计数被覆盖、部分展示时间格式不统一 | 状态页累计数不单调；`published` 文本格式不统一 | `syncPoCs` 改为累加；`search_vulns` / `search_recent_critical` 的发布时间统一输出 UTC RFC3339 |

### 2.2 验证

- 独立临时库（Docker 内新建后删除，未触碰现网库）覆盖：
  - GHSA 多页：每页 2 条、`maxPages=1` 时必须返回 `More=true NextPage=2`，连续三页取完不丢条目；
  - KEV 存根 → GHSA 补全 → NVD 归一 source 并保留 KEV 标记与 GHSA 区间；
  - 无 criteria 高危的 `version_undetermined=true`；
  - 旧年龄 CVE（`modified_at=2020`、非 KEV）仍能命中资产；Go net/http 不误配 `http_server`；全量替换后旧命中清零；`raw = ">=1.0, <2.0"`。
- 验证后已清理临时测试库与测试文件。

### 2.3 仍保留的边界/已知限制

- GHSA 首轮 7 天窗口若超过 300 条，现在会通过分页游标跨轮持续推进（不再丢数据），但需要多轮才能扫完整个窗口。
- KEV 目录移除某 CVE 时不会自动清除本地 `kev=true`（历史命中保留，偏保守）。
- 代理传输层失败仍会自动回退直连（`fallback_transport.go`），若未来要求严格出口策略，需要增加不可回退开关。
- 资产联动仍为「宽匹配候选」，不判断版本；由编排模型/人结合 `get_vuln` 区间验证。

---

## 三、CyberStrikeAI 源码再阅读

### 3.1 现状与架构判断

- 竞品已移除原生 ReAct，统一走 Eino ADK：单代理 `/api/eino-agent*`，多代理 `/api/multi-agent*`（`deep` / `plan_execute` / `supervisor`），见 `docs/zh-CN/MULTI_AGENT_EINO.md`。
- **强依赖 Eino 的部分**（我们不应照搬）：
  - plan_execute 直接使用 Eino `adk/prebuilt/planexecute`，Planner/Executor/Replanner 与 Plan/Respond 工具、session key、循环上限都由 Eino 定义（`internal/multiagent/eino_orchestration.go:50-104`）；
  - supervisor 直接使用 Eino prebuilt supervisor，`transfer_to_agent` / `exit` / `returnDirectly` 语义依赖 Eino（`internal/multiagent/runner.go:539-567`、`internal/multiagent/eino_agentic_builtin_action.go:63-99`）；
  - 模型 retry/failover、TurnLoop、summarization middleware 等也走 Eino 原生接口。
- **纯业务设计**（可以直接借鉴到 Go + PostgreSQL）：
  - Finalization Decision 契约（`internal/agentfinalizer/decision.go:31-155`）；
  - 自动续跑/处理 pending 工具（`internal/handler/finalization_auto_continue.go`）；
  - 攻击链 `tool_call_id` 反编造（`internal/attackchain/node_evidence.go:12-59`）；
  - 压缩前快照 + 黑板续接记录 + 来源隔离（`internal/multiagent/eino_context_checkpoint.go`、`docs/zh-CN/blackboard-context-memory.md`）；
  - plan_execute 预算裁剪、宽松计划解析、JSON 包裹 unwrap（`eino_orchestration.go:302-406`、`plan_execute_lenient_plan.go`、`plan_execute_text.go`）；
  - 项目续接补充与工作区清单预算（`internal/project/resume.go`、`docs/zh-CN/project-resume.md`）；
  - 工具输出落盘 `<persisted-output>` 与两段式执行状态机（`internal/mcp/tool_result_guard.go`、`docs/zh-CN/tool-execution-governance.md`）。

### 3.2 值得学习的具体机制

1. **Finalization Contract（最有价值）**
   - `Decision` 字段：状态、是否可交付、完成原因、证据是否验证、证据引用、pending 工具/执行 ID、缺失检查项（`internal/agentfinalizer/decision.go:31-46`）。
   - 判定顺序：HITL 等待 → 空候选 → 非 completed 状态 → 仍有 queued/running 工具 → 要求证据但无 completed 工具 → 通过（`decision.go:82-155`）。
   - 缺证据时**自动无注入续跑最多 2 次**（`finalization_auto_continue.go:16-82`），仍失败则阻断并给缺失项；pending 工具会先协作取消再重新判定（`:84-121`）。
   - 前端只有 `response(finalized===true)` 才展示为最终回复（`web/static/js/monitor.js:220-244`）。
   - 其文档也明确承认：`PendingPlanSteps` / `PendingApprovals`、按模式差异化 gate 仍只是建议未实现（`docs/zh-CN/agent-finalization-best-practices.md:60-65,245-252`），且 plan_execute 候选文本实际优先取 executor 输出（`eino_run_result_builder.go:99-118`）——属于「文档强、实现部分到位」。
2. **证据反编造**
   - 记录轨迹中真实存在的 `tool_call_id` 集合 `real` 与预算裁剪后仍对模型可见的 `shown`；节点引用 ID 不在 `real` 即丢弃；不引用时只有 `shown==real` 才算编造，否则可能只是被裁掉（`internal/attackchain/node_evidence.go:12-59`）；通过校验写 `metadata.tool_call_id`（`builder.go:973-1006`）。
3. **压缩前不可变快照 + 黑板自动续接**
   - 摘要前先写 `snapshots/transcript-<md5>-<时间戳>.txt`（原子写、同内容复用、不覆盖旧快照），再更新 `note/context-<hash>`（`category=note, confidence=tentative`，按会话+作用域隔离）；
   - 区分真实用户输入账本与系统摘要/技能/模板来源，防止压缩后模型自己写的指令被当用户授权；
   - 其他会话的续接记录默认不注入，需要显式历史查询（`docs/zh-CN/blackboard-context-memory.md:33-45`）。
4. **Plan-Execute 纯业务护栏**
   - 输入消息按 token 比例裁剪（默认 0.35、下限 4096）；已完成步骤按 0.2 比例裁剪（下限 3072），每步结果 4000 rune、最近保留 8 步（`eino_orchestration.go:302-406`、`plan_execute_steps_cap.go:16-22`）；
   - 宽松计划解析：严格 JSON 失败后提取 `steps`、按行/逗号切分、最后兜底单步（`plan_execute_lenient_plan.go:33-132`）；
   - 执行器输出 JSON 包裹时提取 `response/answer/...`（`plan_execute_text.go:10-35`）。
5. **Supervisor 路由约束与交付物**
   - 系统提示尾部动态附专家清单与边界提示（`runner.go:351-369`）；`exit.final_result` 优先于开场白并做包含去重（`eino_run_result_builder.go:156-218`）；子代理回复只进过程事件，不能直接进主消息气泡。
   - 交接包字段（目标/范围/成功标准/已知资产/禁止项）与「禁止反复转派」主要靠提示词约定，无代码硬校验。
6. **项目续接与异步任务**
   - `artifact/* test/* negative/*` 分别限额预览，连同漏洞 ID/标题/状态与工作区文件清单一起写入续接补充（≤6500 字符，`internal/project/resume.go:15-108`）；
   - 异步 API 用 `Idempotency-Key` + `runId/statusUrl`，启动把遗留 running 标 interrupted，不自动重放未完成工具（`docs/zh-CN/async-conversation-api.md`）。
7. **HITL 与工具治理细节**
   - 人工可修改参数批准（结果前缀 `[HITL] ... edited arguments`）；拒绝返回软工具结果并清理 `returnDirectly`（`hitl_middleware.go:54-118`）；
   - 白名单仅收稳定只读工具，审计裁决阈值与未知情况策略（`internal/hitl/jev.go`）；
   - 工具输出统一 `<persisted-output>` 落盘（`internal/mcp/tool_result_guard.go`）。

### 3.3 不建议照搬 / 需要警惕的点

- **不照搬 Eino 依赖与框架栈**：竞品 plan_execute/supervisor 的循环、取消、checkpoint、retry 大量依赖 Eino；我们自研的 DB 计划/步骤/泳道/并行派发已满足产品需求，引入 Eino 成本远大于收益。
- **不照搬「永不停机、无需授权确认」的提示词**（`agents/orchestrator-plan-execute.md:20-53`）：与我们的授权范围、审批、拦截机制冲突。
- **注意文档与实现漂移**：竞品文档写「checkpoint_dir 可恢复」「Executor 输出不能 final」「Per-mode final gate」，但代码里多代理路径把 `CheckpointDir` 置空（`runner.go:624-629`）、最终候选反而优先取 executor 文本、gate 是三条件统一门。阅读结论必须以代码为准。
- **supervisor 并发**：竞品仓库没有 supervisor 并行派发实现（依赖 Eino 单次 transfer）；我方的并行批量派发是优势，应保留。

---

## 四、我方 plan_execute / supervisor 现状与不足

### 4.1 我方已有的优势（不需要改）

- 结构化计划落库 `conversation_plans / conversation_plan_steps`，支持重跑未完成步骤（`server/conversation_plan.go:497-579`）；重规划有轮次上限、`continue/replan/respond` 决策与步骤替换上限（`conversation_plan_loop.go:160-330,486-507`）。
- supervisor 有 4 个内置角色、自定义角色表、交接包强制字段校验、单批 ≤3 条并发派发、派发上限 4 次（`server/conversation_supervisor.go:26-30,136-232,353-518`、`orchestration_roles.go:28-59`）。
- 已有 supervisor 侧 Finalization Gate 与补证一轮（`server/orchestration_finalize.go:39-60`、`conversation_supervisor.go:433-463`）。
- 已有事件泳道、项目级事实黑板（2000 字预算、防注入清洗）、项目共享工作区（≤4000 字清单）与续接摘要（≤2000 字，含 `note/context-*`/artifact/test，`server/project_workspace.go:84-149`）、HITL 编排上下文、按需工具披露、技能正文预算、知识召回、3M token 单轮预算。

### 4.2 明确缺口与证据

| 优先级 | 缺口 | 现状证据 | 影响 | 建议 |
|---|---|---|---|---|
| P0 | **Finalization Gate 不对称且无轮次边界** | 仅 supervisor 两个收尾点调用 `decideSupervisorFinalization`（`conversation_supervisor.go:436,659`）；`summarizePlan` 只有提示词要求标证据，无代码校验（`conversation_plan.go:459-465`）；`hasOrchestrationEvidence` 查 `conversation_activities` 全表工具记录与任务全部 findings，无时间/轮次边界（`orchestration_finalize.go:63-81`） | 上一轮的工具调用就能让本轮「无新证据的结论」通过 gate；plan_execute 可能编造证据文件/路径交付 | 抽出统一 `decideOrchestrationFinalization(mode, turnStartAt, stepId)`：plan/supervisor 共用；证据限定在本轮/本步骤内；检查缺失项（未完成步骤、running 子角色、无本轮证据）；结构化写入活动/接口，单兵不经过该路径 |
| P0 | **决策类 LLM 调用不计入编排预算与会话统计** | `generatePlan`、`replannerDecide`、`supervisorDecide` 传 `emit=nil`（`conversation_plan.go:239`、`conversation_plan_loop.go:424-425`、`conversation_supervisor.go:245`）；预算只包 `emit` 的 `kind=result`（`conversation_budget.go:46-66`） | 多轮重规划/主管反复决策的 token 无感消耗，3M 预算形同虚设，成本看板低估 | 给决策调用传一个只做计量的 emit（计入 `conversation_activities` 或独立 `decision_calls` 计数），纳入 `budgetedEmit`；保留单兵默认行为不变 |
| P0 | **计划重跑可能永久停在 running** | `pgRetryConversationPlan` 先把计划置 running（`conversation_plan.go:529-531`）；若全部步骤已 completed，循环 `next<0` 直接 break、`ran==0` 直接 return（`conversation_plan_loop.go:325-327`） | 前端计划卡一直转圈，直到重启被标 interrupted | 所有 `ran==0` / 无 pending 出口统一收敛为 `completed` 或 `failed("无可重跑步骤")`；补回归测试 |
| P1 | **supervisor 无断点续派、无轮次隔离** | 派发历史是函数内 `strings.Builder`（`conversation_supervisor.go:364`）；无 retry/resume 接口；`CreateSubAgent` 不写 `turn_seq`（`db/conversation_subagent.go:23-29`），lane 每轮重新从 1 计数 | 中断/重启后已完成的专家结果全部丢失，只能重跑；多轮事件泳道标题重复 | 把每轮派发批次与结果持久化（conversation_subagents 增加 turn_seq/parent_batch 或新 dispatch 表）；提供 `POST /api/conversations/{id}/subagents/retry`；续派不重跑已完成子任务 |
| P1 | **证据链只做存在性，无结论→证据绑定** | `orchestration_evidence` 只存路径+字节数（`orchestration_evidence.go:75`）；`hasOrchestrationEvidence` 只判 >0 或任意 tool_use；最终答复不做 `tool_use_id`/路径校验 | 模型可写「已验证」但引用不存在的文件或无关工具记录 | 借鉴竞品 attackchain `real/shown` 证据校验：步骤/子角色结果带 evidence refs；最终结论引用必须能解析到本轮登记证据或真实 `tool_use_id`；不能解析的标【未验证】或阻断 |
| P1 | **角色工具策略过宽** | 内置 recon/verify/exploit `AllowedTools` 全空（`orchestration_roles.go:35,42,49`）；自定义角色请求只有 `allowed_tools` 无 `denied_tools`（`orchestration_roles.go:175-183`） | 角色隔离实际只靠提示词；recon 理论上可调用写/删工具 | 为内置角色配置最小权限（recon 只读、verify 只读+执行、exploit 禁交付报告写等）；补齐自定义角色 `denied_tools` 入参与持久化；保留 `WithToolPolicy` 过滤 |
| P1 | **上下文断点只写不读、跨步传递靠截断字符串** | `snapshotTranscript` 仅复制文件+索引，无恢复读取入口（`conversation_facts.go:103-146`）；步骤结果 4000 字、跨步 digest 500 字/步/总 4000（`conversation_plan.go:225-235`）；`recordAutoFact` 只在最终答案后写 `note/context-<conv>`（`conversation_facts.go:49-87`） | 长任务压缩后丢失精确证据/参数；`note/context-*` 不是压缩时工作状态，最终结论和过程事实混同 | 借鉴竞品「压缩时写 `note/context-*` 工作记录 + 不可变快照」：先为每步/每批写结构化 checkpoint（已完成、证据指针、待办、原始用户约束），再在压缩/收尾时更新；限制预览长度、保留当前会话/项目范围过滤与写保护；注意不把系统摘要当用户授权 |
| P1 | **supervisor 缺总时长/总成本封顶与派发幂等** | supervisor 主循环无 deadline（`conversation_supervisor.go:353-518`），只有派发次数 4 与单次 `maxDuration`；重复派发仅提示词约束（`:114`） | 单轮可能长时间重复调用；相同子任务被反复派发浪费预算 | 增加协作总 wall-clock deadline、派发指纹去重（对规范化 task+role 缓存已完成结果）、按角色/批次 token 配额 |
| P2 | **步骤失败策略过激 & 无步骤重试** | 任一步骤失败立即把整份计划置 failed（`conversation_plan.go:381-383`、`conversation_plan_loop.go:231-233`）；只有人工重跑接口 | 单步网络抖动导致整个多步计划失败，已跑步骤只能人工恢复 | 可配置「步骤失败 → 重试 1 次 → 标记 blocked 并交 replanner 决策」；保留最终整体重跑 |
| P2 | **HITL 上下文依赖任务绑定** | `orchestrationInterceptContext` 在无绑定任务时原样返回 ctx（`server/orchestration_hitl.go:26-28`）；`ensureOrchestrationTask` 失败只记日志（`conversation_task.go:241-244`） | 任务创建失败时审批记录/卡片归属缺失 | 失败处补显著告警并回退到会话级审批归属，避免静默缺失 |

### 4.3 建议实施顺序

1. **P0（小而稳，先做）**
   - 修计划重跑无 pending 时状态收敛；
   - 规划/复盘/主管决策调用计入预算与活动（不改单兵）；
   - 抽统一 Finalization Gate 给 plan_execute，证据判定加本轮/本步骤边界；把 finalization 状态作为活动/接口字段暴露（前端只展示错误/候选，不改单兵消息语义）。
2. **P1（编排质量）**
   - supervisor 派发批次持久化 + 断点续派 + `turn_seq`；
   - 角色默认最小权限、自定义 `denied_tools`；
   - 证据引用校验（结论→证据/`tool_use_id`，可先做「引用不存在则标未验证」）；
   - 压缩/步骤 checkpoint 与 `note/context-*` 工作记录（限制长度、来源区分、当前会话范围）；
   - supervisor 总时长/预算/派发去重。
3. **P2（成本与体验）**
   - 预算可配置化（按会话/角色/模式），浪费率看板；
   - 步骤级失败重试/blocked 策略；
   - 攻击链节点证据校验（复用同一证据解析逻辑）；
   - HITL 无任务绑定回退。

所有改动都限定在 `plan_execute / supervisor` 分支，保持 `single` 路径工具、提示词、上下文零变化，不引入 Eino，不改 `go.mod`。

---

## 五、证据索引

### 5.1 CyberStrikeAI（根目录 `C:\Users\lenovo\Desktop\Agent3\CyberStrikeAI-main`）

- Finalization 契约与判定：`internal/agentfinalizer/decision.go:31-155`、`:157-182`
- 自动续跑与 pending 工具处理：`internal/handler/finalization_auto_continue.go:16-121`
- 前端 finalized 判定：`web/static/js/monitor.js:220-304`、`web/static/js/webshell.js:3600-3626`
- 攻击链反编造：`internal/attackchain/node_evidence.go:12-59`、`internal/attackchain/builder.go:973-1006`
- 压缩前快照与 `note/context-*`：`internal/multiagent/eino_context_checkpoint.go:28-207`、文档 `docs/zh-CN/blackboard-context-memory.md`
- plan_execute 装配/预算/宽松解析：`internal/multiagent/eino_orchestration.go:50-104,302-406`、`plan_execute_lenient_plan.go`、`plan_execute_text.go`
- supervisor 路由与 exit 交付物：`internal/multiagent/runner.go:351-369,539-567`、`eino_run_result_builder.go:156-218`、`agents/orchestrator-supervisor.md`
- 项目续接：`internal/project/resume.go:15-108`、`docs/zh-CN/project-resume.md`
- HITL/工具治理：`internal/hitl/hitl_middleware.go:54-118`、`internal/hitl/jev.go`、`internal/mcp/tool_result_guard.go`
- 文档与实现差异：`runner.go:624-629`（多代理 `CheckpointDir: ""`）、`eino_run_result_builder.go:99-118`（plan_execute 优先取 executor 文本）、`agent-finalization-best-practices.md:60-65,245-252`（建议未实现项）

### 5.2 Disposition（根目录 `d:\工作\vibe-coding\ARTEX-Pro-main`）

- 计划执行：`server/conversation_plan.go:238-264,285-396,440-479,497-579`、`server/conversation_plan_loop.go:160-330,386-430,486-507`
- 专家协作：`server/conversation_supervisor.go:26-30,68-117,235-253,353-518,593-667`
- 最终交付校验：`server/orchestration_finalize.go:39-81`
- 预算：`server/conversation_budget.go:14,46-66`
- 角色策略：`server/orchestration_roles.go:15-59,175-183`、`agent/chat.go:181-235,296-301`
- 黑板/续接/快照：`server/conversation_facts.go:49-87,89-146`、`server/project_workspace.go:54-149`、`server/conversation_project.go:18-25,88-140,261-336`
- 漏洞情报自审相关：`vulnintel/ghsa.go`、`ghsa_store.go`、`fastlane.go`、`intel.go`、`link.go`、`sync.go`；`server/vulnintel_sync.go`、`vulnintel_api.go`、`vulnintel_link.go`
