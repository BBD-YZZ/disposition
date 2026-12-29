// Disposition domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface TaskRunWindow {
  start_at?: string;
  pause_at?: string;
  end?: string;
  time_zone: string;
}

export interface Task {
  id: string;
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  run_window?: TaskRunWindow;
  run_window_revision?: number;
  run_window_status?: "scheduled" | "approved" | "closed" | "pausing";
  run_window_next_at?: string;
  deadline_at?: string;
  report_status?: "writing" | "complete";
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

// 登录账号。role=admin 的管理员可增删其他账号，且管理员自身不可删除。
export interface AccountUser {
  id: number;
  username: string;
  role: string;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual" | "cyberspace";
  discovery_sources?: string[];
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 拆成 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  evidence_check_status?: "matched" | "unmatched" | "not_assessed";
  evidence_check_note?: string;
  evidence_quotes?: { traffic_id?: string; snapshot_id?: string; side: "request" | "response"; quote: string }[];
  counterevidence?: string;
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  delivery_report?: string;
  delivery_report_cvss_vector?: string;
  delivery_report_evidence_version?: number;
  delivery_report_current_evidence_version?: number;
  delivery_report_stale?: boolean;
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 是发现全表聚合(统计卡 + 漏洞类型下拉),服务端计算,不受分页影响。
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  query?: string;
  sort?: "severity" | "time";
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "decision_usage" // orchestration decision-call token usage; not rendered
  | "finalization" // orchestration finalization gate audit; not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  lane?: string; // 事件泳道：main / plan:<n> / sub:<role>:<n>
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  // 执行引擎：single=单兵执行（默认）；plan_execute/supervisor=多 Agent 编排。
  mode?: "single" | "plan_execute" | "supervisor";
  // 并行派发开关：仅 supervisor 生效，默认关闭。
  parallel_subagents?: boolean;
  // 从零上下文：仅 supervisor 生效；开启后隔离项目工作区/历史事实与跨任务漏洞读取。
  fresh_context?: boolean;
  created_at: string;
  updated_at: string;
}

// 会话事实黑板：已确认事实 / 资产 / 漏洞 / 排除项 / 未决问题。
// 每轮注入一段摘要，长会话被压缩后仍守住关键约束。
export interface ConversationFact {
  id: number;
  conversation_id: number;
  kind: "fact" | "asset" | "vuln" | "exclusion" | "open";
  text: string;
  source: "manual" | "auto";
  created_at: string;
  updated_at: string;
}

// 计划执行（mode=plan_execute）的计划与步骤，供对话页计划卡片展示。
export interface ConversationPlanStep {
  id: number;
  plan_id: number;
  idx: number;
  title: string;
  task: string;
  status: "pending" | "running" | "completed" | "failed" | "skipped" | "blocked" | "interrupted";
  result?: string;
  error?: string;
  started_at?: string;
  finished_at?: string;
}

export interface ConversationPlan {
  id: number;
  conversation_id: number;
  goal: string;
  status: "running" | "completed" | "failed" | "stopped" | "interrupted";
  error?: string;
  iterations?: number;
  max_iterations?: number;
  created_at: string;
  updated_at: string;
  steps: ConversationPlanStep[];
}

// 专家协作（mode=supervisor）的一次「主管 → 内置子角色」派发记录。
export interface ConversationSubAgent {
  id: number;
  conversation_id: number;
  turn_seq: number;
  role: string; // 内置 recon/verify/exploit/summary，或自定义编排角色 key
  task: string;
  status: "running" | "completed" | "failed" | "stopped" | "interrupted";
  result?: string;
  error?: string;
  started_at: string;
  finished_at?: string;
}

// 专家协作子角色（内置 + 自定义）。
export interface OrchestrationRole {
  key: string;
  label: string;
  description: string;
  prompt: string;
  allowed_tools: string[];
  denied_tools?: string[];
  max_turns: number;
  enabled: boolean;
  builtin: boolean;
}

export interface OrchestrationRoleInput {
  key: string;
  label: string;
  description?: string;
  prompt: string;
  allowed_tools?: string[];
  denied_tools?: string[];
  max_turns?: number;
  enabled?: boolean;
}

// 观测与成本看板（阶段 4）。
export interface ObservabilityTokens {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  effective_tokens: number;
}

export interface ObservabilityRun {
  conversation_id: number;
  title: string;
  mode: "plan_execute" | "supervisor" | string;
  created_at: string;
  updated_at: string;
  task_id: number;
  task_name: string;
  task_status: string;
  plan_status: string;
  plan_error?: string;
  steps_total: number;
  steps_done: number;
  replans: number;
  max_replans: number;
  tokens: ObservabilityTokens;
  subagents_total: number;
  subagents_completed: number;
  subagents_failed: number;
  avg_subagent_ms: number;
  findings: number;
  tokens_per_finding: number;
  evidence_files: number;
  context_snapshots: number;
}

export interface ObservabilitySummary {
  runs_total: number;
  plan_runs: number;
  supervisor_runs: number;
  effective_tokens: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  findings_total: number;
  tokens_per_finding: number;
  replans_total: number;
  subagents_total: number;
  subagents_completed: number;
  subagents_failed: number;
  subagent_success_rate: number;
  avg_subagent_ms: number;
  evidence_files: number;
  context_snapshots: number;
}

export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD (UTC)
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

export interface ObservabilityMetrics {
  generated_at: string;
  summary: ObservabilitySummary;
  runs: ObservabilityRun[];
  usage_by_profile: ProfileUsage[];
  usage_daily: ProfileDayUsage[];
}

// 攻击链分析（阶段 4）：节点均来自真实工具调用（tool_use_id + tool_result）。
export interface AttackChainNode {
  id: string;
  phase: "recon" | "enumeration" | "exploit" | "impact" | "finding" | "other" | string;
  phase_label: string;
  title: string;
  summary: string;
  tool: string;
  tool_use_id: string;
  worker: string;
  status: "verified" | "failed" | "unverified" | string;
  evidence_verified?: boolean;
  evidence?: string;
  finding_id?: number;
  finding_node_id?: number;
  at: string;
  activity_ids?: number[];
}

export interface AttackChainEdge {
  from: string;
  to: string;
  rel: "leads_to" | "confirms" | string;
}

export interface AttackChainFinding {
  id: number;
  node_id: number;
  severity: string;
  vulnclass: string;
  name: string;
  summary?: string;
}

export interface AttackChainReport {
  task_id: number;
  conversation_id?: number;
  task_name: string;
  goal: string;
  generated_at: string;
  summary: {
    total_nodes: number;
    verified_nodes: number;
    failed_nodes: number;
    unverified_nodes?: number;
    phase_counts: Record<string, number>;
    phase_sequence: string[];
    narrative: string;
    findings_total: number;
    trace_validated: boolean;
  };
  nodes: AttackChainNode[];
  edges: AttackChainEdge[];
  findings: AttackChainFinding[];
}

// 攻击链成果沉淀到项目事实黑板的返回摘要。
export interface AttackChainPromoteResult {
  project_key: string;
  task_id: number;
  created: number;
  updated: number;
  unchanged: number;
  findings: number;
  facts: string[];
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export type CyberspaceProductFingerprintMode = "basic" | "with_icon";

type CyberspacePreviewProvider = {
  id: string;
  name: string;
  lookup_ready: boolean;
  product_fingerprint_modes?: CyberspaceProductFingerprintMode[];
};

export type CyberspaceAssetPreview = (
  | { domain: string; ip?: never; certificate_provider?: never }
  | { ip: string; domain?: never; certificate_provider?: CyberspacePreviewProvider }
) & {
  providers: CyberspacePreviewProvider[];
};

export interface CyberspaceAssetObservation {
  provider: string;
  status: "observed" | "no_record" | "unverified";
  reason?: string;
  count?: number;
  observed_at?: string;
  queried_at: string;
  evidence_receipt?: string;
  product_fingerprints?: {
    title?: string;
    protocol?: string;
    port?: number;
    server?: string;
    icon_hash?: string;
    hash_kind?: string;
  }[];
  product_fingerprints_truncated?: boolean;
}

export interface CyberspaceTaskEvidence
  extends Omit<
    CyberspaceAssetObservation,
    "evidence_receipt" | "product_fingerprints" | "product_fingerprints_truncated"
  > {
  id: string;
  asset_id: number;
  asset: string;
  kind: "domain" | "ip" | "certificate";
  provider_id: string;
}

export interface CyberspaceCandidateEvidence {
  icp?: string;
  sources: string[];
  relation?: string;
  ownership_evidence: string[];
  service_hints?: {
    source: string;
    host?: string;
    connect_address?: string;
    title?: string;
    server?: string;
    organization?: string;
    asn?: string;
    protocol?: string;
    port?: string;
    http_host?: string;
    tls_mode?: "auto" | "none" | "explicit";
    tls_server_name?: string;
    allow_insecure_tls?: boolean;
  }[];
  related_addresses?: string[];
  dns_evidence?: {
    domain: string;
    addresses?: string[];
    cname_chain?: string[];
    edge_signals?: string[];
    resolved_at?: string;
  }[];
}

export interface CyberspaceTaskCandidate {
  candidate_id: string;
  domain: string;
  collected_at?: string;
  evidence: CyberspaceCandidateEvidence;
  last_review?: {
    priority: string;
    assessment: string;
    recorded_at?: string;
    evidence: CyberspaceCandidateEvidence;
  };
  changed_fields?: ("sources" | "ownership" | "service_hints")[];
  handling_status: "pending" | "auto_accepted" | "approved" | "rejected";
  handling_reason?: string;
  execution_mode?: "full_asset" | "approved_services";
  authorization_matched: boolean;
  authorization_reason: string;
  test_state: "not_scheduled" | "queued" | "running" | "paused" | "waf_paused" | "completed" | "needs_review";
  test_reason?: string;
  finding_count: number;
  finding_summaries?: string[];
  result_review_status?: "confirmed" | "follow_up";
  result_review_reason?: string;
  result_reviewed_at?: string;
  result_review_history?: Array<{
    status: "confirmed" | "follow_up";
    reason: string;
    reviewed_at: string;
  }>;
  waf_evidence?: {
    target?: string;
    status?: "detected" | "not_detected" | "blocked" | "unavailable" | "not_applicable";
    source: string;
    detected: boolean;
    confirmed: boolean;
    fingerprints?: string[];
    detail?: string;
    observed_at?: string;
    observations?: Array<{
      target?: string;
      status: "detected" | "not_detected" | "blocked" | "unavailable" | "not_applicable";
      source: string;
      detected: boolean;
      confirmed: boolean;
      fingerprints?: string[];
      detail?: string;
      observed_at?: string;
    }>;
  };
}

export interface CyberspaceTaskCandidatePage {
  items: CyberspaceTaskCandidate[];
  has_more: boolean;
  limit: number;
}

export interface CyberspaceDiscoveryRun {
  id: number;
  task_id: number;
  target: string;
  providers: string[];
  state: "running" | "completed" | "partial" | "failed";
  attempt: number;
  warnings?: string[];
  last_error?: string;
  started_at: string;
  completed_at?: string;
}

export interface CyberspaceCitedText {
  text: string;
  evidence_ids: string[];
}

export interface CyberspaceTaskReview {
  id: string;
  created_at: string;
  evidence_ids: string[];
  previous_id?: string;
  new_evidence_ids: string[];
  facts?: CyberspaceCitedText[];
  result: {
    conclusions: CyberspaceCitedText[];
    conflicts: CyberspaceCitedText[] | null;
    gaps: CyberspaceCitedText[] | null;
    next: {
      kind: "corroborate" | "review_ownership" | "review_observed_at";
      evidence_id: string;
    } | null;
    change: CyberspaceCitedText | null;
  };
}

export interface CyberspaceSearchProvider {
  id: string;
  name: string;
  credential: string;
  needs_account_id: boolean;
  supports_email: boolean;
  configured: boolean;
  account_id_set: boolean;
  email_set: boolean;
  enabled: boolean;
  asset_lookup_supported: boolean;
  subdomain_discovery_supported: boolean;
  discovery_capabilities: string[];
  manual_fingerprint_capabilities?: string[];
  revision: number;
  test?: {
    status: "passed" | "failed" | "unverified";
    reason?: string;
    tested_at: string;
  };
}

export interface CyberspaceSearchConfig {
  revision: number;
  enabled: boolean;
  api_key?: string;
  account_id?: string;
  email?: string;
  clear?: boolean;
}

export interface Settings {
  traffic_capture: boolean;
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据；新部署默认开启，不影响人工绑定
  // 工具治理：非核心工具的 schema 不随每轮请求发送，模型先用 SearchExtraTools 检索、
  // 再用 ExecuteExtraTool 调用。默认关，开启后下一轮生效。
  tool_defer_builtin?: boolean;
  // 技能渐进式加载：技能正文单次注入的字数上限（0=不截断，默认 8000）。超限时按行截断并
  // 追加「全文路径 + 章节行号区间 + 可精读文件」导航。每轮装配时读取，改完下一轮生效。
  skill_inline_max?: number;
  // 检索注入：planner/worker 每轮按目标与意图自动检索平台历史同类漏洞并注入上下文。
  // 默认开，纯只读、单轮有字符上限；关闭后 agent 仍可用 search_findings 工具主动检索。
  finding_recall_inject?: boolean;
  // 知识库 RAG 自动注入：对话/planner/worker 自动检索安全知识库并注入参考片段。默认开。
  knowledge_recall_inject?: boolean;
  // 审批作用域：off(默认，ask 规则降级放行) / chat(仅交互会话等待人工) /
  // all(会话与后台任务都等待人工)。每次工具调用实时读取，改完即时生效。
  intercept_ask_scope?: string;
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // 独立出口代理(http/https/socks5)，用于访问搜索端点；与记录流量的 MITM 代理无关。空=直连。
  web_search_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  workers?: number; // 并发工作 agent 数(默认3)；对之后启动的任务生效
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也回落到轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 计划执行 2.0：Planner→Executor→Replanner 循环开关与单轮重规划上限（默认 10）。
  plan_execute_replan_enabled?: boolean;
  plan_execute_loop_max_iterations?: number;
  // 步骤失败自动重试次数（默认 1，范围 0..3）；重试仍失败标记 blocked 交复盘器决策。
  plan_execute_step_retry?: number;
  // 单步时间预算（分钟，默认 8，范围 1..30）；超时标记 blocked 交复盘器决策。
  plan_execute_step_timeout_minutes?: number;
  // 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent(planner/
  // worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction;每 run 读一次,对
  // 之后启动的 run 生效。
  noa_compaction?: boolean;
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
  on_llm_error?: boolean; // 是否接收任务因 LLM 异常自动暂停的告警
  on_workflow_hitl?: boolean; // 是否接收工作流 HITL 待审批事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
  calls: number; // runtime MCP invocation aggregate
}

export interface MCPTool {
  name: string;
  description: string;
  calls: number;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCatalog 是技能目录（每轮随 Skill 工具下发的「名称 + 描述」清单）的占用统计。
// 超出 budget 后清单退化为纯名称，names_only=true —— 模型会失去「何时该用哪个技能」的描述。
export interface SkillCatalog {
  chars: number;
  budget: number;
  skills: number;
  names_only: boolean;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface ActivityWorkerStat {
  worker: string;
  count: number;
  tools: number;
  errors: number;
  last_at: string;
  tokens?: TokenTotal;
  samples?: Activity[];
}

export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
  activity_total?: number;
  activity_workers?: ActivityWorkerStat[];
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

export interface InterceptRuleMatchDecision {
  rule_id?: number;
  rule_name?: string;
  action?: InterceptAction;
  message?: string;
  timeout_enabled?: boolean;
  timeout_seconds?: number;
  timeout_action?: string;
}

export interface InterceptRuleTestResult {
  tool_name: string;
  matched: boolean;
  decision?: InterceptRuleMatchDecision;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // 判定提示词;GET 未设置时后端回填内置模板全文
  timeout_seconds: number; // 模型调用超时
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ── 资产同步 (ScopeSentry 数据源) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 下换装只作用于容器可写层，重建容器会退回镜像版本。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否存在可回滚的上一版本（disposition.old）。 */
  has_backup: boolean;
  /** 本次启动时自更新自举的结论（换装失败 / 已回滚等），无事发生时为空。 */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 当前平台对应的发布包名，以及该 Release 是否真的带了它。 */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时禁用一键更新。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
}

/** /api/update/stream 推送的一条更新进度。 */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅下载阶段有意义（0-100）；其余阶段为 -1。 */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

// ---- 工作流（固定剧本）：节点图定义、草稿、运行记录 ----

export type WorkflowNodeType = "start" | "agent" | "tool" | "condition" | "hitl" | "output" | "end";

export interface WorkflowPosition {
  x: number;
  y: number;
}

export interface WorkflowNode {
  id: string;
  type: WorkflowNodeType;
  label?: string;
  position: WorkflowPosition;
  config: Record<string, unknown>;
}

export interface WorkflowEdge {
  id?: string;
  source: string;
  target: string;
  label?: string;
  config?: Record<string, unknown>;
}

export interface WorkflowGraph {
  nodes: WorkflowNode[];
  edges: WorkflowEdge[];
  config?: Record<string, unknown>;
}

export interface WorkflowSummary {
  id: number;
  name: string;
  description: string;
  enabled: boolean;
  version: number;
  graph: WorkflowGraph;
  created_at: string;
  updated_at: string;
  last_run_id?: string;
  last_run_status?: string;
  last_run_started_at?: string;
}

export interface WorkflowDryRunResult {
  dry_run?: boolean;
  status: string;
  error?: string;
  outputs: Record<string, unknown>;
  node_runs: WorkflowNodeRun[];
  executed: string[];
  skipped: string[];
  metrics?: WorkflowRunMetrics;
}

export interface WorkflowDraftAudit {
  savable: boolean;
  validation?: string;
  repaired?: string[];
  missing_fields?: string[];
  risk_warnings?: string[];
  assumptions?: string[];
  high_risk?: boolean;
  needs_hitl: boolean;
}

export interface WorkflowDraft {
  name: string;
  description: string;
  graph: WorkflowGraph;
  notes: string[];
  // rule=规则草稿；llm=模型生成；rule_fallback=模型生成失败回退规则草稿
  generator?: "rule" | "llm" | "rule_fallback" | string;
  // 自动修复与风险审计（LLM 草稿与规则草稿均会返回）
  audit?: WorkflowDraftAudit;
}

// 工具节点可用的工具选项（与智能体工具装配一致：内置 / 领域 / 自定义 / MCP）。
export interface WorkflowToolOption {
  name: string;
  description: string;
  source: string;
}

// 工作流触发器：定时 / 发现漏洞 / 新建任务，由调度器自动发起运行。
export interface WorkflowTrigger {
  id: number;
  workflow_id: number;
  enabled: boolean;
  interval_sec: number;
  interval_message: string;
  on_finding: boolean;
  finding_message: string;
  on_task_create: boolean;
  task_create_message: string;
  last_fire?: string | null;
  created_at: string;
  updated_at: string;
}

export interface WorkflowTriggerInput {
  enabled: boolean;
  interval_sec: number;
  interval_message?: string;
  on_finding: boolean;
  finding_message?: string;
  on_task_create: boolean;
  task_create_message?: string;
}

export type WorkflowRunStatus =
  | "running"
  | "awaiting_hitl"
  | "completed"
  | "failed"
  | "rejected"
  | "cancelled"
  | "interrupted";

export interface WorkflowNodeRun {
  node_id: string;
  type: WorkflowNodeType;
  label?: string;
  status: "completed" | "failed" | "rejected" | "skipped" | "cancelled";
  output?: string;
  error?: string;
  started_at: string;
  finished_at: string;
  duration_ms: number;
  // Agent 节点消耗的 LLM token/费用（运行结束后由服务端回填）
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
  cost_usd?: number;
}

export interface WorkflowRunMetrics {
  total_nodes: number;
  executed_nodes: number;
  skipped_nodes: number;
  failed_nodes: number;
  tool_calls: number;
  agent_calls: number;
  llm_calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  total_tokens: number;
  cost_usd: number;
  priced: boolean;
  currency?: string;
  unpriced_models?: string[];
  duration_ms: number;
}

export interface LLMPricingEntry {
  input_per_million: number;
  output_per_million: number;
  cache_read_per_million: number;
  cache_write_per_million: number;
}

export interface LLMPricingConfig {
  currency: string;
  models: Record<string, LLMPricingEntry>;
}

export interface WorkflowPendingHitl {
  node_id: string;
  label?: string;
  prompt: string;
  reviewer: string;
  // 写入全局审批中心 intercept_pending 的审批单号
  pending_id?: number;
}

export interface WorkflowRun {
  id: string;
  workflow_id: number;
  workflow_version: number;
  workflow_name?: string;
  status: WorkflowRunStatus;
  inputs: Record<string, unknown>;
  outputs: Record<string, unknown>;
  node_runs: WorkflowNodeRun[];
  metrics?: WorkflowRunMetrics;
  pending_hitl?: WorkflowPendingHitl | null;
  error: string;
  started_at: string;
  finished_at?: string | null;
}

// ---- 安全知识库 RAG：文档、分块、检索命中与日志 ----

export interface KnowledgeDocument {
  id: number;
  title: string;
  category: string;
  tags: string[];
  content?: string; // 详情/编辑接口返回全文；列表接口不返回
  preview?: string; // 列表接口返回摘要
  char_count: number;
  chunk_count: number;
  enabled: boolean;
  embed_model: string;
  indexed_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeChunk {
  id: number;
  chunk_index: number;
  heading: string;
  content: string;
  has_embedding: boolean;
  embed_model: string;
}

export interface KnowledgeDocumentDetail {
  document: KnowledgeDocument;
  chunks: KnowledgeChunk[];
}

export interface KnowledgeStats {
  documents: number;
  enabled: number;
  chunks: number;
  embedded_chunks: number;
  categories: number;
  total_chars: number;
  last_indexed_at?: string | null;
}

export interface KnowledgeHit {
  chunk_id: number;
  document_id: number;
  chunk_index: number;
  title: string;
  category: string;
  heading: string;
  content: string;
  score: number;
  vector_score: number;
  lexical_score: number;
}

export interface KnowledgeSearchResponse {
  query: string;
  category?: string;
  top_k: number;
  mode: string; // lexical | hybrid
  hits: KnowledgeHit[];
  latency_ms: number;
  indexed_chunks: number;
  embed_error?: string;
}

export interface KnowledgeSearchLog {
  id: number;
  query: string;
  category: string;
  top_k: number;
  hit_count: number;
  top_score: number;
  mode: string;
  latency_ms: number;
  source: string;
  created_at: string;
}

export interface KnowledgeEmbedSettings {
  base_url: string;
  model: string;
  has_key: boolean;
  configured: boolean;
  mode: string;
  recall_enabled: boolean;
  chunk_size: number;
  chunk_overlap: number;
}

export interface KnowledgeOverview {
  documents: KnowledgeDocument[];
  stats: KnowledgeStats;
  categories: string[];
  logs: KnowledgeSearchLog[];
  embed: KnowledgeEmbedSettings;
  recall_enabled: boolean;
}

export interface KnowledgeReindexAllResult {
  total: number;
  succeeded: number;
  failed: number;
  embed_failed: number;
  errors: string[];
}

// ---- 漏洞情报（NVD / CISA KEV / GitHub PoC 只读事实层）----

export interface VulnIntelSyncSource {
  source: string;
  last_sync_at?: string | null;
  cursor: string;
  total_synced: number;
  last_error: string;
  enabled: boolean;
  error_hint?: string;
  ok?: boolean;
}

export interface VulnIntelConfig {
  enabled: boolean;
  // 读取时为脱敏掩码；写入时空串=保持不变，清除时传 "-"。
  nvd_api_key: string;
  nvd_key_set: boolean;
  github_token: string;
  github_token_set: boolean;
  proxy: string;
  effective_proxy: string;
  poc_enabled: boolean;
  backfill_days: number;
  max_runtime_minutes: number;
  fast_lane_enabled: boolean;
  fast_lane_interval_minutes: number;
  fast_lane_window_days: number;
}

export interface VulnIntelStatus {
  sources: VulnIntelSyncSource[];
  counts: Record<string, number>;
  enabled: boolean;
  config: VulnIntelConfig;
  sync_running: boolean;
  sync_started_at: number;
  sync_phase: string;
  next_tick_hint: string;
}

export interface VulnIntelConfigInput {
  enabled?: boolean;
  nvd_api_key?: string;
  github_token?: string;
  proxy?: string;
  poc_enabled?: boolean;
  backfill_days?: number;
  max_runtime_minutes?: number;
  fast_lane_enabled?: boolean;
  fast_lane_interval_minutes?: number;
  fast_lane_window_days?: number;
}

export interface VulnIntelProbeResult {
  source: string;
  target: string;
  ok: boolean;
  status: number;
  latency_ms: number;
  error?: string;
  hint?: string;
  proxy_used?: string;
}

export interface VulnIntelProbeResponse {
  proxy: string;
  effective: boolean;
  results: VulnIntelProbeResult[];
}

export interface VulnIntelAssetMatch {
  asset_id: number;
  asset_label: string;
  cve_id: string;
  product: string;
  technology: string;
  severity: string;
  cvss_score?: number | null;
  kev: boolean;
}
