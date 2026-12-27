# 控制面架构

> 本文最初是已退役的 Python 版控制面（`ohpcd-control`）的架构文档。
> 分层、模块职责、依赖规则、租约内核与安全基线都是设计决定，继续有效；实现以 Go 版为准
> （`ohpcd-scheduler control`）。源码分在三个仓库里：内核在本仓库，CI 功能包在 `ohpcd-ci`，AI 功能包不公开；
> 文中指向源码的路径都带着仓库名（本仓库的只写仓库里的位置）。

> 活文档。与代码不一致时以代码为准，并立刻修这份文档。
> 决策的来龙去脉见 [adr/](adr/)；总体设计另有专门的设计文档，不在本文里。四个仓库怎么分工见 [server-split.md](server-split.md)。

## 1. 分层

内核的各模块都是本仓库 `control/` 下的包（数据库访问在同目录的 `db.go`）；CI 功能包的模块在 `ohpcd-ci/internal/control/` 下。
下图是它们之间的方向：

```
api/            HTTP 端点。只做：解析请求 → 调 service → 组响应。没有业务逻辑。
   │
   ▼
业务模块         内核：registry · scheduler · lease · verifier · approval · credential · repos · worker_groups
                 CI 功能包：runs · dispatch · environments          （AI 功能包的模块不在本仓库）
   │
   ├──▶ domain/   纯领域逻辑：状态机、退避策略。无 IO，不 import 任何服务模块。
   └──▶ db.go     PostgreSQL 引擎与会话。PG only。

audit/          叶子模块：任何模块都能写审计，审计不依赖任何业务模块。
                与外部系统的边界：旧网关 API 兼容、GitHub 适配。
```

`runs`（run 编排）依赖调度内核的提交入口（`SubmitEx`，`control/scheduler/service.go`）提交作业任务，所以调度内核**反过来**不得 import `runs`：`loops` 的周期循环不认识 `runs`：AI、CI 的周期工作由它们登记、内核按登记执行（`control/app/feature.go`，设计文档 `docs/server-split.md` 第 6.2 节），见 ADR-005。`runs` 还依赖 `repos`（可见范围、最低隔离级别、仓库密钥）与 `environments`（作业引用的环境与它的保护规则）；这两个模块反过来不得 import `runs`。`dispatch` 是例外：手动触发入口只读 `runs` 包里解析工作流的函数，`runs` 不依赖它，不成环。

## 2. 模块职责

| 模块 | 职责 | 不负责 | 阶段 |
|---|---|---|---|
| `domain` | 状态机（流转表）、退避决策、隔离级别与匹配、Merkle、业务错误基类、git ref 名的形状校验 | 任何 IO | P0–P1 ✅ |
| `lease` | **唯一**写 `tasks` 租约列的模块：认领、续租、reaper、进度上报、审批等待 / 恢复 / 拒绝、验收收尾、取消、过期重派、代续租。业务模块只准调用 `control/lease` 导出的函数 | 选哪个工位（scheduler 的事）、验收 | P0–P1 ✅ |
| `config` | 强类型配置；启动即校验；prod 无 bypass | — | P0–P1 ✅ |
| `db` | 引擎、会话、事务边界 | — | P0 ✅ |
| `registry` | 租户 / 工位注册（join ticket 换 worker_token；新工位按票据进工位组，票据没指定就是租户的默认组——默认组在这里按需建出，迁移 018；12-09 起登记按票据限定的主机名把关，迁移 024，Go 版）、工位列表与在线判定 | — | P1 ✅ |
| `scheduler` | 任务入口（提交 / 查询 / 取消 / 看板统计）、周期循环（回收重派 / 代续租 / 打锚 / 作业日志保留期清理，其后按登记的先后做功能包登记的周期工作）、验收结论落地（`ApplyVerification`） | 直接写租约（必须经 lease）；不认识具体的功能包（它们的周期工作、验收规则等经登记接入，见 `server-split.md`） | P1 ✅ |
| `audit` | 按链分链的 SHA-256 哈希链 + 周期 Merkle 锚；敏感键拒绝入链 | 任何业务语义 | P1 ✅ |
| `credential` | 加密配置表、join ticket（12-09 起可以限定主机名，迁移 024）、工位令牌、短期 scoped token 的颁发 / 换明文 / 撤销 | 被执行侧 import | P1 ✅ |
| `storage` | 本地产物存储（原子写入、sha256 校验）；作业日志（流式写入、读取、保留期清理，只认 `job.log` 一个文件位） | — | P1 ✅ |
| `verifier` | 独立验收（独立进程；只读任务、写验收表；结论经 `/internal/verifications` 交控制面推进） | 写租约 | P1 ✅ |
| `approval` | 破坏性动作的人工审批 + 注入筛查 | — | P1 ✅ |
| `llm`（AI 功能包，不公开） | 模型接入的客户端（发 key、读账单）+ 预算熔断 | 自研网关 | P1 ✅ |
| `runs`（CI 功能包） | **Actions 服务端的那一半**（ADR-005）：workflow 编译（触发判定 / 矩阵 / 依赖图）、每个作业一条 `ci.actions` 任务、任务终态回流后推进下游、run 级幂等 / 取消 / 放行 / 超时兜底、run 审计链；读接口按仓库可见范围回答（申请人本人或管理员）；重新运行（同一次构建多出一次尝试：`run_attempt` 递增、只为要重跑的作业建新行、三种范围、30 天 / 50 次的限制）与重新触发之前的前置判定（`rerun_target`：已结束、有投递编号、仓库在接入中）；**作业级 `uses`**（复用工作流，ADR-005 D13：建 run 时把被调用的工作流经接入层取回、展开成普通作业，调用方的 `with` / `secrets` 留到调度时在调用方的上下文里求值）；**作业容器 / 服务容器 / 环境的写法**（按 GitHub 的写法校验后原样下发，怎么跑由 Runner 决定）；**部署保护规则**（ADR-005 D14：作业引用的环境要先过必需的审查者、等待计时器、部署的分支与标签才派任务；进展记在 `run_jobs.deployment`；待审部署的查询 / 批准 / 拒绝 / 绕过） | 步骤怎么跑（Runner 的事）；直接写租约；环境的增删改与密钥、变量的管理（`environments` 的事） | AtomGit 流 Phase 1 ✅ |
| `environments`（CI 功能包） | **环境与它的保护规则**（ADR-005 D14，迁移 017）：环境本身（名字不分大小写、仓库内唯一）、必需的审查者、部署的分支与标签、等待计时器、环境密钥（存租户凭证库，标签 `env:<环境 id>:<名字>`）、环境变量；工作流引用了不存在的环境时自动建一个。纯规则在 `control/domain/environments.go`。配置只认门户登录（仓库申请人本人或管理员），服务令牌不行 | 判断某个作业能不能过规则（`runs` 的事，它调这里的 `Reviewers` / `BranchRules` / `Variables` / `SecretNames`）；直接写租约；import `runs` | 12-08 ✅ |
| `worker_groups` | **工位组**（ADR-006，迁移 018，对照 Actions 的 runner 组）：组本身（名字、可见范围 `all` / `selected`、默认组——每个租户始终有一个）、组能用哪些仓库、把工位移到别的组、签发带组的注册票据；`ResolveJobGroup` 判断工作流里 `runs-on.group` 写的组能不能给这个仓库用。管理接口只认管理员的门户登录，每次改动写审计 | 认领时按组过滤（在 `control/lease/repo.go` 的认领 SQL 里，改一处必须同步改另一处）；新工位进哪个组（`registry` 的事）；直接写租约；import `runs` | 12-08 ✅ |
| `repos` | 仓库接入：申请与审批、租期、每仓最低隔离级别、webhook 密钥与仓库密钥（Actions 的 `secrets` 上下文，ADR-005 D8：存在租户凭证库里、标签 `repo:<仓库 id>:<名字>`，值写入后读不回）；**可见范围**的规则在这里（`viewer` 为空时看全部，否则只看自己申请接入的仓库），run、任务、仓库登记的读接口（列表、详情、任务轨迹、任务链校验）经 `RequireVisible` 复用 | — | R3 ✅ |
| `dispatch`（CI 功能包） | **手动触发入口**的出站一半：回调 CI 接入层的 HTTP 客户端（进程内一个 HTTP 客户端、10 秒超时、不跟随重定向；`ohpcd-ci/internal/control/dispatch/client.go`）与三条调用的业务整理（取工作流文件后用 `runs` 包读出手动触发声明；触发之前对照声明校验输入并补默认值；触发、重新触发；`ohpcd-ci/internal/control/dispatch/service.go`）。不碰数据库——仓库可见范围与 run 的前置状态由路由层先经 `repos` / `runs` 判完 | 解析 webhook、建 run（那是接入层照常调 `POST /v1/runs`） | 构建记录第 1 项 ✅ |
| `api` | `/v1` 路由、`/internal` 内部端点、统一信封、门户 JWT 验证（格式见 [portal-token.md](portal-token.md)）与名单权限 | 业务逻辑 | P1 ✅ |

接口契约、路由表与数据结构见发行仓库 `ohpcd` 的 `docs/control-spec.md`。

## 3. 依赖规则

```
audit 是叶子          audit 不得 import 任何业务模块
domain 不做 IO        domain 不得 import db / api / adapters
lease 是唯一写租约者   verifier / approval / scheduler / credential / registry / api / repos /
                      （功能包里的 runs / dispatch / environments / llm 同样受这一条约束）
                      不得绕过 lease 直接写租约（门面与仓储在同一个包 control/lease，
                      业务模块只用它导出的函数）
调度内核不认识 run 编排 内核的包都不得 import runs（runs 属于 CI 功能包，在另一个仓库里，
                      内核的依赖里没有它；runs 依赖内核的 scheduler.SubmitEx 提交作业任务，
                      周期工作经功能包登记——ADR-005）
```

## 4. 租约内核（lease）

### 4.1 认领事务

```
BEGIN
  1. SELECT … FROM workers w LEFT JOIN worker_groups g … WHERE w.worker_id = :w
     FOR UPDATE OF w                                             ← ADR-003：锁工位行；连着读出它所在的组（ADR-006）
  2. 容量检查（此时读到的 running_tasks 是并发安全的）
  3. WITH candidate AS (SELECT … FROM tasks
                        WHERE status='queued' AND 能力匹配 AND 隔离匹配 AND 退避到期
                          AND 工位所在的组用得上任务的仓库（ADR-006）
                          AND（任务没指定组 OR 任务指定的组 = 工位所在的组）
                        ORDER BY priority DESC, created_at, 作业顺序, task_id
                        FOR UPDATE SKIP LOCKED LIMIT 1)
     UPDATE tasks SET status='claimed', lease_owner=:w,
            lease_expires_at=now()+TTL, fencing_token=fencing_token+1
     FROM candidate WHERE … AND status='queued'                 ← CAS
     RETURNING …
  4. INSERT INTO leases (历史)
  5. UPDATE workers SET running_tasks = running_tasks + 1
COMMIT
```

### 4.2 四个不变量

| # | 不变量 | 由什么保证 | 测试（`control/lease` 里以它开头的用例） |
|---|---|---|---|
| I1 | 一个任务任一时刻只有一个有效的 (owner, token) | `SKIP LOCKED` + CAS | `TestNoDuplicateClaim` |
| I2 | 工位 `running_tasks ≤ max_concurrent_tasks` | 认领前锁工位行（ADR-003） | `TestConcurrencyCap` |
| I3 | 旧 token 的任何写操作被拒 | 所有工位侧写操作共用 `Fenced` 守卫 | `TestFencing` |
| I4 | 过期租约被回收且 token 递增 | `ReapExpired` | `TestReaper` |

### 4.3 状态机

```
queued ─claim→ claimed ─start→ running ─report_result→ verifying ─verify_pass→ completed
                                                   │                      └─verify_fail→ failed
                                                   ├─fail──────────────────────────────────→ failed
                                                   └─ask_approval→ waiting_human ─approve→ running
                                                                              └─reject→ failed
failed ─requeue→ queued   |   failed ─exhaust→ dead_letter
(任何持有租约的状态) ─lease_expire→ lease_expired ─requeue→ queued | ─exhaust→ dead_letter
running ⇄ suspended_session（预留，MVP 不开放入口）
```

状态机本身在 `control/domain/task.go`，是纯函数；`control/lease/repo.go` 的每个写操作都对应一条流转并带 fencing 守卫。

### 4.4 隔离匹配（ADR-004）

认领查询只选「工位级别能承接任务要求」的任务：`strong` 工位可领一切；`workspace` 工位可领 `workspace` / `degraded`；`degraded` 工位只能领 `degraded`。任务的隔离要求默认 `strong`（不可信代码的兜底）。规则的纯函数版在 `control/domain/isolation.go`，执行点在 `control/lease/repo.go` 的认领 SQL——两边由 `control/lease/claim_pg_test.go` 的 `TestCapabilityMatchingIsolationMatrix`（3×3 全组合）钉住。

## 5. 安全基线如何落在结构里

| 问题（现状盘点发现） | 新控制面的结构性回答 |
|---|---|
| 调试开关跳过安全校验 | `control/config.go` **没有** debug 字段；prod 校验无 bypass；env 拼错不回落 dev |
| dev-login 可任意建 admin | 调试端点不编译进生产产物，运行期无法打开 |
| 生产开着 `/docs` | 缺省不提供接口文档页，与环境无关；只有进程环境变量 `OHPCD_DOCS_ENABLED=1` 时才打开 |
| 一个 secrets.env 全量注入 7 个服务 | 每个服务只拿到自己需要的 env（控制面只有 DB URL + 两个密钥） |
| 服务以 root 运行 | 专用非特权用户 + systemd 加固（`ProtectSystem=strict` 等） |
| SQL 里拼字符串 | SET 子句白名单（`safeSetExpr`，在 `control/lease/repo.go`），可变值一律绑定参数 |

## 6. 与技术方案文档的差异（需回写基线）

表里的「迁移 0xx」是拆分前的迁移编号（001–032）。拆分前的迁移文件保存在 `pgtest/legacy/`，只用来把已有的库升到拆分前的最后一版；
拆分之后每个仓库从自己的基线文件开始（本仓库是 `control/migrations/0033_baseline.sql`）。

| 差异 | 依据 |
|---|---|
| 新增 `verifying` 状态 | ADR-002 |
| 基础设施错误不计入 attempts，新增 `infra_failures` 列 | ADR-001 |
| 认领事务先锁工位行 | ADR-003 |
| 审计按任务分链 + Merkle 锚（非全局单链） | 总体设计 §2.4 D-A |
| 新增 `tenants` / `repositories` 表与 `tenant_id` 列 | 多租户/多仓库从第一天就位 |
| 隔离级别由两级改三级 `strong` / `workspace` / `degraded`（`strong` 仅限内核级边界） | ADR-004（已落地：`control/migrations/0033_baseline.sql` + 认领谓词 + `control/domain/isolation.go`，3×3 集成测试钉住两边一致） |
| `isolation_requirement` 从 payload 提为独立列 | 认领查询要用它做筛选，放 JSONB 里没法走索引 |
| 新增 `runs` / `run_jobs` 表、任务类型 `ci.actions`、6 个 `/v1/runs*` 端点（Actions 服务端的那一半） | ADR-005（AtomGit 流 Phase 1，迁移 011） |
| 新增 `workflow_states` 表：单个工作流的启用 / 停用状态（表里只记停用的那一侧）与 `PUT /v1/repo-access/{repo_id}/workflows/state` | ADR-005 D11（迁移 016；对照 Actions 的 Disable workflow） |
| 新增 `repo_environments` / `repo_environment_reviewers` / `repo_environment_branch_rules` / `repo_environment_variables` 四张表，`run_jobs` 加 `deployment` 列；环境 14 个端点与待审部署 3 个端点（都只认门户登录） | ADR-005 D14（迁移 017；对照 Actions 的 deployment environments 与 deployment protection rules） |
| 作业级 `uses` 不加表、不加端点：建 run 时把被调用的工作流展开成普通作业（被调用的工作流经接入层取回）；任务载荷多了几个可选键 | ADR-005 D13 |
| 新增 `worker_groups` / `worker_group_repositories` 两张表，`workers`（非空）/ `join_tickets` / `tasks` 各加一列 `worker_group_id`；工位组 9 个端点、移组 1 个、签发注册票据 1 个（都只认管理员的门户登录）；`GET /v1/workers` 改为仅管理员；认领 SQL 多两个按组的条件 | ADR-006（迁移 018；对照 Actions 的 runner 组） |
| `join_tickets` 加一列可空的 `hostname`：注册票据可以限定主机名；Go 版控制面登记时检查（限定了主机名的票据只登记这个主机名；主机名已有工位记录时重新登记必须用为它签发的票据，403 `ticket_hostname_mismatch`；重新登记作废旧令牌）。`GET /v1/stats`、`GET /v1/audit/anchors` 改为仅管理员或服务令牌 | 12-09 安全修复（迁移 024 是 Go 版独有的迁移；Python 版只在签发票据时写这一列，登记不检查） |

## 关于本文

本文最初是 Python 版控制面的架构文档，Go 版按同一组设计决定实现；控制面拆成四个仓库之后，模块表里标出了每个模块所在的仓库。
