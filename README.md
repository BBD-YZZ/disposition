<h2 align="center"><a href="https://github.com/BBD-YZZ/disposition">Disposition 正式版</a></h2>
<p align="center"><code>main</code> 为 Disposition 正式主分支 · 日常开发：<code>disposition-dev</code> · 代码备份分支：<code>disposition-native-backup</code></p>

<div align="center">

# Disposition

AI 自主渗透测试系统（Go 后端 + Next.js 前端 + PostgreSQL）

**Disposition 是自主维护的 AI 自主渗透测试系统，源码、Docker Compose、容器镜像与 Release 均由本仓库独立维护。测试当前源码请按下方步骤本地构建或部署。**

</div>

---

## 项目定位

Disposition 面向**已获授权的渗透测试与红队演练**：用 LLM Agent 驱动目标侦察、漏洞发现、证据留存、漏洞复测与交付报告，同时保留可审计的工具调用、审批拦截与资产边界。系统由 Go 单体后端（内嵌 Next.js 静态前端）与 PostgreSQL 组成，agent 能力基于 [`norma`](https://github.com/Autumn-27/norma) SDK。

当前版本：`0.3.20`（以根目录 `VERSION` 为准）。

> 重要：请只对自有资产或已获得书面授权的目标开展测试；所有扫描、利用与数据留存行为及合规责任由使用者承担。完整条款见文末「许可与免责声明」。

## 核心能力

- **智能对话三种执行方式**
  - **单兵执行（single）**：成熟的任务引擎，`planner + N 个 worker` 事件驱动探索；目标达成后若仍有未完成意图，自动进入收尾排空，不会在任务完成瞬间中断正在执行的 worker。
  - **计划执行（plan_execute）**：Planner → Executor → Replanner 循环，结构化步骤、自动复盘重规划、步骤失败重试与 `blocked` 收尾、可中断重跑。
  - **专家协作（supervisor）**：主管路由，内置侦察/验证/汇总角色与自定义角色（最小工具集），支持并行派发与证据引用校验。
- **任务指挥舱**：任务会话（总指挥官）、任务总览、探索链路、攻击链路（节点证据核对）、任务播报、漏洞发现、漏洞复测、测试资产、覆盖图谱、拦截审批、任务报告。
- **智能对话 ↔ 任务双向同步**：单兵对话下发任务直接接管会话占位任务，任务中心只保留一条；对话流与总指挥官的对话流双向展示同步（两边 Agent 上下文独立）。
- **作战大屏**：NEBULA 星核蜘蛛 / ION 离子回路双主题，实时读取选中任务的活动、执行方（planner / 主对话 / workers）聚合、漏洞、攻击链、Token 与待审批数据。
- **覆盖图谱**：真实资产覆盖神经图谱（公司 / 域名 / 主机 / 服务 / 端点）；大数据量分页与搜索、布局与画布性能优化、空分组原因提示。
- **漏洞闭环**：漏洞台账、证据核验、关联 HTTP 流量证据、交付报告（固定模板 + Burp 复现包 + Word 导出）、独立复测 Agent（`retester`）。
- **资产与情报**：全局资产图与任务范围、资产拦截、网络空间搜索引擎（多供应商被动发现与人工复核）、漏洞情报（NVD / CISA KEV / GHSA / 近期高危 / GitHub PoC、资产联动命中）。
- **编排与治理**：项目事实黑板、命令拦截（allow / deny / ask）、审批记录、任务运行窗口、任务归档/模板、流程编排、自定义工具、MCP 联邦、技能中心、LLM 故障转移与观测成本。
- **通知**：DingTalk、飞书、企业微信、WeLink、Webhook、Telegram、邮箱；支持过滤规则、实时/汇总与投递记录。

## 界面预览

> 截图使用当前版本界面重新采集（已脱敏演示目标信息），实际界面以当前版本为准。

| 全局总览（任务 / Token 消耗 / 风险分布） | 任务中心 |
| :---: | :---: |
| ![全局总览](screenshots/dashboard.png) | ![任务中心](screenshots/tasks.png) |

| 智能对话（执行方式 / 任务下发） | 作战大屏 · ION 离子回路 |
| :---: | :---: |
| ![智能对话](screenshots/chat.png) | ![离子回路](screenshots/battle-ion.png) |

| 作战大屏 · NEBULA 星核蜘蛛 | 任务指挥舱 · 任务会话 |
| :---: | :---: |
| ![星核蜘蛛](screenshots/battle-nebula.png) | ![任务会话](screenshots/sessions.png) |

| 探索链路 | 覆盖图谱 |
| :---: | :---: |
| ![探索链路](screenshots/graph.png) | ![覆盖图谱](screenshots/assets_test.png) |

| 漏洞发现 | 资产中心 |
| :---: | :---: |
| ![漏洞发现](screenshots/findings.png) | ![资产中心](screenshots/assets.png) |

| 流量分析 | 拦截审批 |
| :---: | :---: |
| ![流量分析](screenshots/traffic.png) | ![拦截审批](screenshots/intercept.png) |

| 智能体库 | 模型配置 |
| :---: | :---: |
| ![智能体库](screenshots/agents.png) | ![模型配置](screenshots/llm.png) |

| 运行日志 |
| :---: |
| ![运行日志](screenshots/logs.png) |

## 快速开始

完整部署、配置项、反向代理、备份升级与排查见 [部署指南](docs/部署指南.md)；页面与功能操作见 [使用指南](docs/使用指南.md)。

### 方式一：Docker Compose 部署（推荐）

需要 Docker Engine 与 Docker Compose v2。默认 Compose 启动 Disposition 与 PostgreSQL；OWASP ZAP 作为容器内进程运行，并通过内置 MCP 提供 Web 测试工具。

```bash
./install.sh
# 选择「全部 Docker 安装」，脚本会生成 .env（随机数据库密码）并拉取镜像启动
# Windows 请在 Git Bash 或 WSL 中执行 .sh 脚本；无法直接执行时用 bash install.sh
```

首次启动后打开 `http://localhost:8787`，进入 `/setup` 设置管理员密码。通过 Docker 端口映射、反向代理或非回环地址访问时，`/setup` 需填写初始化令牌：在项目目录执行 `cat data/setup.token` 获取。LLM API Key 可留空，登录后在「模型配置」配置。

常用运维命令：

```bash
docker compose ps
docker compose logs -f disposition
docker compose up -d                  # 如使用本地镜像，请带上 -f docker-compose.yml -f docker-compose.local.yml
docker compose down                    # 保留 pgdata 卷、./data 与 ./skills；不要加 -v
```

从源码构建本地镜像：

```bash
./install.sh --prepare-only
version="$(tr -d '[:space:]' < VERSION)"
arch="$(go env GOARCH)"
NEXT_PUBLIC_DISPOSITION_IMAGE_NAME=disposition-dev DISPOSITION_BUILD_VERSION="$version" DISPOSITION_OUTPUT="dist/${arch}/disposition" ./build.sh --target "linux/${arch}" --no-compress
DISPOSITION_VERSION="$version" docker compose -f docker-compose.yml -f docker-compose.local.yml build disposition
DISPOSITION_VERSION="$version" docker compose -f docker-compose.yml -f docker-compose.local.yml up -d
```

需要 macOS 或 Linux、Go 1.26.11+、Node.js/npm、rsync 和 Docker Compose。正式发布镜像使用 `disposition:<VERSION>`；本地构建镜像名为 `disposition-dev:<VERSION>`。

### 方式二：Release 二进制部署（无需容器）

正式版 [GitHub Release](https://github.com/BBD-YZZ/disposition/releases/latest) 提供 Linux / macOS（amd64、arm64）与 Windows amd64 压缩包，内含可执行文件、内嵌前端、启动脚本和 `skills/`，另提供 `SHA256SUMS`。二进制部署需自备可访问的 PostgreSQL；Release 包不包含 Docker 镜像内的 PostgreSQL、ZAP、ffuf 与 sqlmap。

```bash
# 1. 准备 PostgreSQL 并复制示例配置（或使用环境变量 DISPOSITION_PG_DSN）
cp config.example.json config.json    # 编辑 database 连接信息
# 2. 启动（Linux / macOS）
./start.sh -addr :8787 -proxy 127.0.0.1:8788
# Windows PowerShell：.\start.bat -addr :8787 -proxy 127.0.0.1:8788
```

打开 `http://localhost:8787/setup` 设置管理员密码；数据默认保存在可执行文件旁 `data/`，可用 `-data` 指定。`-proxy` 传空字符串可关闭流量录制代理。

### 方式三：源码开发运行

```bash
# 后端（需 PostgreSQL，连接串通过 DISPOSITION_PG_DSN 或 config.json 提供）
go run ./cmd/disposition -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788
# 前端热更新
cd web && npm ci && npm run dev
# 或使用 ./dev.sh：后端 :8787 + 代理 :8788 + 前端 http://localhost:5173
```

本地容器在运行时先执行 `docker compose stop disposition` 避免端口冲突。构建内嵌单二进制：

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -trimpath -o disposition ./cmd/disposition
```

## 执行方式与任务模型

| 方式 | 适合场景 | 关键机制 |
| --- | --- | --- |
| 单兵执行 `single` | 开放式、持续深入的渗透测试 | 任务引擎：goal / intent / fact / finding 双层图；planner 事件驱动派发意图，worker 并发执行并写回；证据核对、攻击链、收尾排空 |
| 计划执行 `plan_execute` | 阶段清晰、步骤可验证的任务 | 生成结构化步骤；顺序执行并注入前序摘要；自动复盘重规划（可关）；步骤重试与 blocked 收尾；可中断重跑 |
| 专家协作 `supervisor` | 需要分工侦察、验证、汇总的任务 | 主管决定亲自执行或派发子角色；内置 recon/verify/summary 与自定义角色工具集；证据引用校验；可选并行派发 |

三种模式都会自动创建并绑定任务，产出进入任务中心与指挥舱；智能对话的对话流与绑定任务总指挥官双向展示同步。具体操作与配置见 [使用指南](docs/使用指南.md)。

### 任务引擎要点

- **双图架构**：资产图是全局共享真值库（公司→根域/子域→主机→服务→端点），探索图是每任务独立的推进链（goal/intent/fact/finding/hint 与血缘边），二者通过锚点相连，支撑溯源与覆盖度。
- **证据与收尾**：攻击链节点核对真实活动、工具调用与漏洞证据；证据引用无效时会标注未验证；目标全达成但仍有 open/running 意图时进入收尾排空，不中断在跑 worker。
- **过程级信息交换**：worker 可跨 work 检索他人执行过程（`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`），共享观察而不越界。
- **planner 共享 todolist**：多轮唤醒间保留规划待办，按前置条件逐步派发多步利用链，避免一次展开整条链造成失序。
- **生命周期**：意图领取、超时、暂停/恢复、LLM 异常暂停、运行窗口、归档与恢复；重启时自动将遗留 running 计划/子代理标记为 interrupted。

## 功能地图

当前侧栏：

- **功能**：智能对话、作战大屏、全局总览、任务中心、流程编排、知识检索、漏洞发现、流量分析、资产中心。
- **系统**：模型配置、观测成本、智能体库、协议扩展、技能中心、内置工具、通知推送、漏洞情报、命令拦截、资产拦截、审批记录、运行日志、用户管理、系统配置。

说明：旧版本的部分入口（工作空间、资产同步、网络空间搜索引擎、工具执行、LLM 录制）当前不在侧栏直接展示，但路由与后端能力保留，可直达访问；任务创建统一通过智能对话下发（任务中心的新建按钮已隐藏，接口与模板能力保留）。

## 配置

优先使用登录后的「系统配置 / 模型配置 / 协议扩展 / 漏洞情报 / 通知推送」等界面配置；Docker 部署通过 `.env` 注入。完整配置表见 [部署指南](docs/部署指南.md)。

常用环境变量：

| 变量 | 说明 |
| --- | --- |
| `DISPOSITION_PG_DSN` | PostgreSQL 连接串，优先于 `config.json` |
| `DISPOSITION_CONFIG` / `DISPOSITION_SKILL_DIR` | 配置文件路径 / 技能根目录 |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | 启动兜底模型密钥；UI 可维护多套 LLM Profile |
| `DISPOSITION_LLM_PROVIDER` / `MODEL` / `BASE_URL` / `PROXY` / `STREAM` | 兜底模型提供方、模型、接口地址、代理与流式开关 |
| `DISPOSITION_ZAP_ENABLED` | 是否启动内置 ZAP（Compose 默认 `true`） |
| `DISPOSITION_BUNDLED_MCP_DEFAULTS` | 是否初始化内置 MCP 默认项 |
| `DISPOSITION_REPORT_EVAL_ENABLED` | 交付报告评估开关，默认关闭 |
| `DISPOSITION_PLAN_REPLAN` / `PLAN_LOOP_MAX_ITERATIONS` / `PLAN_STEP_RETRY` / `PLAN_STEP_TIMEOUT_MINUTES` | 计划执行重规划、步骤重试与单步时间预算参数 |
| `DISPOSITION_SKILL_INLINE_MAX` / `SNAPSHOT_MIN_BYTES` / `BTW_MAX_OUTPUT_TOKENS` | 技能正文预算、快照阈值、旁路追问输出上限 |
| `NVD_API_KEY` / `GITHUB_TOKEN` | 漏洞情报 NVD / GHSA / PoC 同步可选密钥 |
| `DISPOSITION_MCP_SECRET_*` | 供 MCP 配置以 `${DISPOSITION_MCP_SECRET_xxx}` 引用 |
| `NEXT_PUBLIC_SSE_BASE` | 仅构建期生效；SSE 走独立子域时显式指定，同源反代无需设置 |

系统配置页包含运行环境（流量捕获、工具按需注入、技能正文预算、检索注入、重规划、步骤重试、审批作用域、代理地址等）、操作约束注入与运行参数（Python 解释器、Work Agent 并发数，默认 3）。

反向代理部署（HTTPS / 只开放 443）时，前端与 API/SSE 共用后端端口，实时活动流默认同源；反向代理必须关闭缓冲并延长读超时。Nginx 示例与说明见 [部署指南](docs/部署指南.md)。

## 开发与测试

```bash
# 后端格式、编译与静态检查
gofmt -w <changed-go-files>
go build ./...
go vet ./...

# 前端类型检查与静态构建
cd web
npm ci
npx tsc --noEmit
npm run build:static
npm run test:e2e -- e2e/mcp-presets.spec.ts   # Playwright 回归（按需安装 chromium）
```

Go 测试依赖 PostgreSQL 时，将 `DISPOSITION_PG_DSN` 指向**隔离的临时测试库**，不要连接正在使用的业务库；测试结束删除临时库。示例：

```bash
export DISPOSITION_PG_DSN='postgres://disposition:<密码>@127.0.0.1:15432/disposition_test?sslmode=disable'
go test ./server -run 'TestSingleConversationAutoCreatesAndFinishesTask|TestSpawnTaskAdoptsPlaceholderAndMirrorsCockpitFlow|TestGoalMetDrainPendingActiveIntents' -count=1
```

全量 Go 回归：`go test $(go list ./... | grep -v '/data/tasks/')`。本地 `data/tasks` 下可能包含历史任务文件，不属于仓库测试包。

更多开发规范与文档约定见 [CLAUDE.md](CLAUDE.md)、[CONTRIBUTING.md](CONTRIBUTING.md) 与 [`dev_docs/`](dev_docs/【持续维护】README.md)。

## 系统技术架构

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["智能对话 / 作战大屏 / 任务指挥舱 / 漏洞 / 资产 / 覆盖图谱 / 系统配置"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/*　JWT 鉴权　SSE"]
    CHAT["对话编排：single / plan_execute / supervisor"]
    ENG["任务引擎：plannerLoop + N 个 worker"]
    MGR["Manager：任务 / store / 生命周期"]
    BATTLE["大屏与覆盖图谱聚合接口"]
  end
  subgraph AG["agent（norma SDK）"]
    GO["goals 目标分解 + 范围提取"]
    PL["planner 规划者（意图生成）"]
    WK["worker 执行者 ×N"]
    MA["mainagent 人在环路"]
    ORCH["编排角色 / 计划步骤"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图 assets / companies / task_scope"]
    EGRAPH["探索图 exploration_nodes / anchors / activity"]
    OPS["会话 / 计划 / 事实黑板 / 漏洞 / 配置 / 流量"]
  end
  subgraph SUB["支撑子系统"]
    PROXY["流量记录代理　MITM + CA 留痕"]
    GUARD["guard / intercept　工具审批门"]
    INTEL["漏洞情报　NVD/KEV/GHSA/PoC"]
    EXT["MCP · skills · knowledge · report · notify"]
  end

  UI -->|HTTP/SSE| API
  API --> CHAT
  API --> BATTLE
  API --> MGR --> ENG
  CHAT --> ORCH
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  ORCH --> DB
  WK -->|"Bash / HTTP 全程留痕"| PROXY
  WK --> GUARD
  CHAT --> GUARD
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
  ORCH -.-> INTEL
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出，`go:embed` 内嵌单二进制；双主题作战大屏、任务指挥舱、漏洞/资产/覆盖图谱与系统管理 |
| **server** | `net/http` + JWT + SSE；Manager 托管任务与引擎；对话编排器处理三种执行方式；大屏/图谱聚合真实数据 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker goroutine；事件驱动、意图领取、暂停/超时/收尾排空 |
| **agent** | goals / planner / worker / mainagent / 编排角色；ToolSet 暴露双图、任务与企业工具 |
| **db** | PostgreSQL 落地双图、会话/计划/子代理/事实黑板、漏洞/流量/审批/配置；启动幂等迁移 |
| **支撑** | 记录型流量代理、审批门、漏洞情报、MCP/技能/知识库/报告/通知 |

### 双图架构

```mermaid
flowchart LR
  subgraph EG["探索图（每任务独立 · 推进链）"]
    direction TB
    G["goal 目标"] -->|spawns| I1["intent 意图 A"]
    I1 -->|yields| F1["fact 事实"]
    F1 -->|derived_from| I2["intent 意图 B"]
    I2 -->|proves| FD["finding 漏洞"]
  end
  subgraph AG["资产图（全局共享 · 真值库）"]
    direction TB
    RD["root_domain"] --> SD["subdomain"] --> SV["service"] --> EP["endpoint"]
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

- **资产图**：跨任务共享的资产真值库；域名/子域/主机/服务/端点父子关系与去重由程序计算，agent 只提交原始信息。
- **探索图**：每任务独立的推理与推进过程，节点为 goal / intent / fact / finding / hint，靠血缘边与锚点连接资产，支撑攻击链溯源与资产测试覆盖度。
- **分工**：planner 读探索图态势并派意图；worker 领意图执行工具并写回；审计型证据由程序校验。

### 引擎闭环与目标收尾

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图变更 debounce
  participant P as planner
  participant FR as frontier 意图队列
  participant W as worker
  participant PX as 记录代理 / 工具
  participant DB as 双图 + activity
  EV-->>P: 唤醒
  P->>DB: 读态势（目标 / 覆盖 / 范围 / 约束）
  P->>FR: 派 0..N 个意图（带 asset_ids）
  W->>FR: claimNext 领一条意图
  W->>PX: 真实执行（Kali / Bash / HTTP / MCP）
  PX-->>W: 响应（全程留痕）
  W->>DB: 写回 fact / asset / finding + activity
  DB-->>EV: 图变更，再次唤醒
```

- 目标达成（`prove_goal` / `goal_met`）时：若没有未完成意图则完成；若仍有 open/running 意图则进入**收尾排空**，planner 停止新增意图，等剩余意图执行完毕再完成，并记录真实收尾过程。
- 失败与重试：LLM 异常（额度/超时）自动暂停并保留成果；计划步骤可重试并标记 blocked；任务重启后自动恢复中断状态。

### 过程级信息交换与共享 todolist

- `search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`：跨 work 检索本任务其他 worker 的执行步骤，复用过程中的观察，边界仍是各 worker 只执行自己领到的意图。
- planner 维护按任务保留、跨唤醒共享的 todolist，按前置依赖逐步派发多步利用链，避免一次性并行展开导致失序或重复。

### 编排与安全治理

- `plan_execute` 与 `supervisor` 复用任务写入工具、证据引用校验、项目事实黑板、推进检查点与会话 token 预算；`single` 路径的上下文、工具和结束语义保持独立。
- 漏洞情报、知识库/历史漏洞注入仅按设置作用于计划执行/专家协作（默认关闭自动注入）；单兵模式不自动注入。
- 拦截审批、资产边界、运行窗口与审计日志贯穿三种模式；默认策略可审计、可回退。

## 文档索引

- [文档总索引](docs/README.md)
- [部署指南](docs/部署指南.md)
- [使用指南](docs/使用指南.md)
- [任务运行窗口](docs/2026-11-26-任务运行窗口.md) · [网络空间搜索引擎](docs/2026-11-27-网络空间搜索引擎.md) · [LLM 异常暂停与通知](docs/2026-12-02-LLM异常暂停与通知.md)
- [交付报告规范](docs/交付报告规范.md) · [漏洞多流量证据](docs/漏洞流量证据.md)
- [开发文档索引](dev_docs/【持续维护】README.md)
- [开发规范](CLAUDE.md) · [参与开发](CONTRIBUTING.md) · [安全问题报告](SECURITY.md)

## 许可与免责声明

### 开源协议

Disposition 以 GNU Affero General Public License v3.0（AGPL-3.0）为主要许可分发。根目录 [LICENSE](LICENSE) 收录完整条款；许可说明见 [NOTICE.md](NOTICE.md)。仓库保留了 [web/LICENSE](web/LICENSE) 中的 MIT 许可文本及版权声明。

`web/LICENSE` 没有列出具体覆盖文件。本仓库不据此宣称整个 `web/` 目录或全仓库均受该 MIT 文本许可；使用、修改或分发时，应按相关材料实际附带的版权与许可声明核对适用条款。

> **重要提示**：开源协议本身不限制软件的使用用途。以下的「使用限制」与「免责声明」是作者对使用者的额外约定与郑重声明，请务必遵守。

**Disposition 面向渗透测试、红队演练、代码研究和技术验证，支持对客户或自有资产开展授权测试。**

### 允许使用范围

- 可用于阅读、学习与研究本项目源码，以及进行技术原理验证；
- 可根据用户提供的目标和项目要求开展渗透测试与红队演练；
- 测试范围和操作要求由用户根据项目要求确定；可通过任务约束向 Agent 提供上下文，并由已配置的拦截规则匹配工具调用。

### 禁止事项

- **严禁对未授权目标、授权范围以外目标、测试窗口以外目标或授权未包含的操作类型进行测试**；
- 严禁超出约定范围的扫描、探测、利用或攻击；
- 严禁将本工具用于非法入侵、勒索或其他犯罪活动；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为。

### 合规责任

使用者须自行遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的全部法律法规（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。**因使用本工具产生的一切法律责任与后果，均由使用者自行承担。**

### 免责声明

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。作者及贡献者不对使用本工具（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**
