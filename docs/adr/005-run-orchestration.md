# ADR-005: run 编排——一个作业就是一条任务，作业结论写在结果文件里

> 英文版：[English](005-run-orchestration.en.md)。中文为正本；两份不一致时以中文为准。

- 状态：已采纳；**代码已落地**
- 日期：2026-12-02
- 依据：产品方向（2026-12-02）——「把 AtomGit 上不能完成的操作放到我们的控制面上，表现和 GitHub 完全一致，只是接入方式是 webhook」；本 ADR 的具体取舍在这个方向内定下
- 关联：`protocol/PROTOCOL.md` §3.13（Actions 作业）、§4（任务状态机）、ADR-002（`verifying` 状态）、ADR-004（隔离三级）

## 背景

控制面要补上 AtomGit 缺的那半个 Actions 服务端：webhook 进来 → 判断触不触发 → 把 workflow 拆成作业 → 派给工位 → 汇总成 run 的结论。已有的任务内核（租约、fencing、验收、审计、工位路由）是按「一条任务」设计的，没有 run / job 的概念。

要回答三个问题：run 与任务是什么关系；作业的成功 / 失败放在哪表达；任务终态之后由谁、在什么时候推进 run。

## 决定

**D1 一个作业 = 一条任务（`type = ci.actions`），run 是作业的聚合。** 不做「一个 run 一条任务、Runner 自己在内部跑多作业」。

- 复用整套内核：每个作业各自有租约、fencing、验收、审计链、能力路由与隔离要求——作业可以落在不同工位（矩阵里 `ubuntu` 与 `macos` 两行各去各的工位）、各自排队、各自超时。
- run / job 的持久化状态只有 `queued | action_required | completed`（job 是 `waiting | queued | completed`），`in_progress` 读时按任务状态派生——不多存一份会漂移的真相。
- run 的结论由作业结论取最坏的一个（failure > cancelled > timed_out > success > skipped）。

**D2 作业结论写在结果文件里，验收只核结构。** Runner 把 `{"conclusion", "steps": [...]}` 写到 `job.artifact.path`（缺省 `.ohpcd-ci/job-result.json`），作为产物上传；`/result` 的 `result_summary = {"success", "conclusion", "result": <文件内容>}`。验收器 m0-1 的断言只核 `conclusion` / `steps` 存在。

- 两条产物硬约束决定了这个形状：Runner 侧 `acceptance.artifact.required` 缺省为 true；验收器「没有产物永不 completed」。
- 断言的 root 是 `result_summary["result"]`（验收器的 `checkAssertions`），所以结论必须在 `result` 之下，而不是 `result_summary` 顶层。
- 上游给下游的 `outputs` 也放在这个文件里；控制面只保留作业声明过的键，按 GitHub 同形（`needs.<job>.result / .outputs`）传给下游。

**D3 步骤失败不是任务失败。** 某步 `exit ≠ 0`：Runner 照常写结果文件、上报、任务 `completed`，作业结论 `failure`。只有 Runner 自己起不来（沙箱建不出、磁盘满）才 `/fail is_infra_error=true`。

- 任务的 `max_attempts = 1`、`attempts` 不计：重试是 run 层的语义（re-run），不该由租约内核替 CI 偷偷重跑——CI 偷重跑会掩盖 flaky，也会把「跑两次」的成本记成一次。
- 基础设施错误照 ADR-001 回队列，不计次。

**D4 推进 = 快路径 + 每轮 sweep 兜底，不上触发器 / LISTEN-NOTIFY。** 任务终态的六个入口在各自改完任务后调 `settleSafe`（SAVEPOINT 包裹、出错只记日志）；`Loops.Tick` 每轮再对所有未收尾的 run 重做一遍 `Settle`，并取消排队过截止的任务。

- 快路径让正常情况下 run 在任务终态的同一秒推进；sweep 保证快路径漏了（异常、进程重启、漏改某个入口）最终一致。
- `Settle` 幂等可重入，锁序固定：任务行（task_id 升序）→ run 行 → run_jobs 行（job_id 升序）→ 审计链。
- run 编排的 bug 不许拖垮任务自身的生命周期，所以快路径吞异常；代价是最多延迟一个 reaper 周期。

**D5 `scheduler.Loops` 经钩子认识 run 编排，不直接 import。** 预算与巡检两个钩子都在应用装配时注入。

**D6 workflow 越界写法 = run 以 `startup_failure` 结案并写明原因。** 不静默跳过、不猜近似行为——用户看得到「为什么没跑」。

**D7 放行语义同 GitHub。** fork 的 PR、首次贡献者的 PR、没有写权限的 PR → `action_required`，作业行先建但不建任务；push / workflow_dispatch 不看写权限。

**D8 仓库密钥（Actions 的 `secrets` 上下文）不建新表：存租户凭证库，标签写成 `repo:<仓库 id>:<名字>`（名字一律大写）。** 已落地（仓库密钥的存取、`repos` 的三条管理接口、`runs` 调度时写入授权范围、`credential` 签发时的闸）。

- 管理走仓库接入的三条接口（列出 / 新建或替换 / 删除），权限同 webhook 密钥：申请人本人或管理员，别人 404。值写入后读不回——接口与审计里只有名字。名字与大小的规则照 GitHub：字母、数字、下划线，不能以数字或 `GITHUB_` 开头，引用不分大小写，值最大 48 KB，每个仓库最多 100 个。
- 调度时把作业引用到的 `secrets.<名字>` 逐个列进任务的 `credentials_scope`，认领时照常发授权，Runner 在作业开始前换明文。租户凭证库的写接口不收 `repo:` 开头的标签（这个写法只能经仓库接入的接口写）。
- 签发时多一道闸：这种标签只发给「构建编排为某个作业排出的 `ci.actions` 任务、仓库对得上」（看 `run_jobs` 里有没有它）。别的任务即使在授权范围里写了，也当它不存在，记一条带原因的 `credential.missing`。
- 需要人工放行的运行（D7）一个密钥都不给——同 GitHub，fork 上的构建拿不到仓库的密钥。
- 与 GitHub 的差别，共三处：① GitHub 在构建排队时读取密钥的值，之后改值不影响这次构建；这里值在 Runner 换明文时才读取，作业排队期间改了值，这次作业用到的就是新值。② 作业里用到的密钥在仓库里不存在时，两边都取到空串；这里另在认领时记一条 `credential.missing`。③ 密钥被删除后，已经发出、还没换过明文的授权换不到值，Runner 按基础设施错误上报。

**D9 取消是「请求取消」，与 Actions 一致。** 已落地（Runner 一侧见协议 §3.4、§3.13 执行规则第 9 条；控制面一侧：`lease.Cancel` 对已被认领的任务默认只请求、`lease.FinishCancelled`、`lease.CancelOverdue` 与宽限期兜底、run 编排取消后只放行收尾作业）。

- 不直接收回租约：那样 Runner 下一次回写得到 409，正在跑的作业只能一走了之，`if: always()` 的收尾步骤（发通知、清理、上传测试报告）没有机会跑。
- 被认领的任务取消时只记下请求（`tasks.cancel_requested_at` / `cancel_reason`），租约、fencing token、凭证授权、审批请求都不动；心跳应答里给 `task_status: cancel_requested`。Runner 终止当前步骤、执行完收尾步骤再上报，任务那时才终结——不重试、不计失败次数。没人认领的任务照旧立即终结。
- 任务怎么终结有四种来路，规则相同：Runner 交回作业结果（验收照常进行）、Runner 走 `/fail`（按取消终结）、工位失联（租约过期后不重派，直接终结）、宽限期兜底（请求之后超过 `cancel_grace_seconds`——缺省 600 秒——任务仍在工位上，周期循环强制收回租约）。验收不过与取消请求同时发生时，先锁住任务行再判断，只会落进其中一种结局。
- run 被请求取消后不再派发新作业，条件里写了 `always()` / `cancelled()` 的作业例外，照常运行。其余没开始的作业记 `cancelled`，不是 `skipped`——它们是被取消的，不是被条件挡掉的。全部作业有结论后 run 的结论按 D1 取最坏的一个，所以收尾作业跑成功，run 的结论仍是 `cancelled`。
- 取消来得晚（作业已经跑完、任务正在验收）就按已经跑完处理：验收通过，作业保留自己的结论。
- 预算熔断不在此列：它必须立即停下，仍然直接收回租约（`lease.Cancel`，`force` 为真）。
- 审计新增 `task.cancel_requested`，记在请求的时候；`task.cancelled` 记在任务真正终结的时候，由谁终结就以谁的身份记（工位、reaper、控制面），控制面强制收回的另带 `forced: true`。

**D10 并发组由控制面执行：排队的 run 不加状态，一个 run 能不能开始只在拿到仓库咨询锁的地方判断。** 已落地（`runs.Service` 的 `arrive` / `AdmitWaiting`、`advance` 里的 `max-parallel`、`matrixFailFast`；`scheduler.Loops` 的 `RunAdmit`）。

- 工作流级 `concurrency`：同一仓库里同一个组名（不分大小写）同时只跑一个 run，后来的排队；`cancel-in-progress` / `queue` 两个开关照 GitHub 的语义（`queue: single` 新来的顶掉原先排着的，`queue: max` 最多排 100 个）。作业级 `concurrency` 不支持——它的「取消进行中的」要按作业的组跨 run 取消任务，与这里的加锁顺序不在一个量级上，留待以后。
- 排队不是一种持久化状态：有并发组、`queued`、还没有作业被派出去（`started_at` 为空）、没有被请求取消，就是在排队，接口上读作 `waiting`。这样状态机、迁移、所有按 `status` 判断的地方都不用动——与 `in_progress` 一样是读时派生。
- 「让一个 run 开始」只有两个入口：建 run / 放行时的 `arrive`，和独立的放行循环（每 2 秒一轮）。两个入口都先拿仓库的咨询锁（与分配 `run_number` 同一把），所以同一时刻只有一个事务在判断「谁进组」。处理任务终态的事务（`Settle` / `CancelRun`）只碰自己那个 run 的行——D4 的快路径不必去锁别的 run，也就不会与「巡检逐个锁 run 行」互等；代价是组空出来之后要等放行循环的下一轮（至多约 2 秒）。
- `cancel-in-progress` 与 `fail-fast` 对正在工位上执行的作业只是请求取消（沿用 D9），Runner 最长要等到下一次心跳才知道。与 GitHub 的差别：GitHub 上同一个组里同一时刻最多一个在跑，这里被取消的那个还在执行收尾步骤时，新的已经开始；没有选择「等旧的结束再开始新的」，是因为那样新的 run 要再等一次心跳加上收尾步骤的时间。
- 被并发组取消的 run，原因说明写进 `runs.error`（页面原样显示），审计 `run.cancelled` 带原因与组名、actor 是 `control`。在排队的 run 被取代 / 挤掉时不走 `advance`：那里在取消语义下仍会放行 `always()` 作业，放行就等于开始，它会反过来占住组。

**D11 单个工作流可以停用；状态只记停用的那一侧。** 已落地（`workflow_states` 表、`repos.Service.SetWorkflowState`，建 run / 手动触发 / 重新触发 / 重新运行四处检查）。

- 对照 Actions 的 Disable workflow：停用后事件不再触发这个工作流，也不能手动运行、重新触发、重新运行它的运行；启用后恢复。
- 表里只留停用的记录，启用 = 删掉这一行。没有记录就是启用：存量仓库不用回填，也不会有「每个仓库乘以每个工作流」的空行；谁启用的记在审计里（`workflow.enabled`）。
- 停用在建 run 的入口生效，接入层不改：事件照常到达，控制面按「不匹配」回答（`reason=workflow_disabled`）。已经在跑或排队的 run 不动——停用挡的是新的运行，不是正在进行的。

**D12 工位认领任务时，同一时刻建出的任务按作业在工作流文件里的顺序排。** 已落地（`lease` 的认领排序、任务载荷里的 `job.position`）。

- 矩阵展开、多个作业同时变得可认领时，建任务的时刻相同；只按时刻与任务编号排，先后取决于数据库返回的顺序。`fail-fast` 的结果是「谁先被认领」决定的，不确定的顺序让同一个工作流两次跑出不同的结果。
- 排在时刻之后、任务编号之前：优先级仍然最先，高优先级的任务不会因为作业顺序靠后被插队。

**D13 作业级 `uses`：建 run 时把被调用的工作流展开成普通作业，Runner 不必懂「复用」。** 已落地（`runs` 的 `CompileWorkflowWith`、`linkCallers`、`resolveReuse`）。

- 被调用的工作流经接入层取回（与手动触发入口同一个调用），展开出来的作业键是 `<调用方作业>/<被调用作业>`，编译、调度、认领、结果回流都走原来那一条路。不选「Runner 在作业内部再跑一遍被调用的工作流」：那样被调用的工作流里的作业没法分别路由、分别超时，`needs`、矩阵、fail-fast 都要在 Runner 上再实现一份。
- 调用方作业只能写受限的键；`with` 在调用方的上下文里求值、`secrets` 的映射成为密钥别名，都留到调度展开出来的作业时再算（不是建 run 时一次算完）——调用方作业的 `if` 是否放行、`with` 里引用的 `needs` 输出，要到那时才有。
- 展开出来的作业的 `needs` 上下文键是它在被调用的工作流里写的作业 id（不带调用方的名字），与 `github.job` 取 `called_job_id` 同理：被调用的工作流应当不必知道是谁调用了它。

**D14 环境与部署保护规则：作业引用环境时先过规则再派任务，环境密钥只给过了规则的作业。** 已落地（`domain/environments`、`environments`、`runs.Service` 的 `deploymentGate` 与 `schedule`；14 条环境路由与 3 条待审部署路由）。

- 等保护规则的作业不加新的状态值：仍是 `waiting`，进展记在 `run_jobs.deployment`，下一次推进再看——同 D10「排队不是一种持久化状态」的理由。代价是作业状态上分不出「等依赖」与「等审查」，要再看 `deployment`。
- 环境密钥不建新表，同 D8：存租户凭证库，标签 `env:<环境 id>:<名字>`。签发时多一道闸——只发给「为这个作业排出、这个作业写了这个环境、保护规则已通过」的任务；需要人工放行的运行（D7）照旧一个都不给。
- 规则只做 GitHub 的一部分（必需的审查者、等待计时器、禁止批准自己触发的构建、允许管理员绕过、部署的分支与标签）。不做部署记录与第三方规则：前者只是展示，后者要一套插件接口，都不影响「作业能不能跑」。
- 配置与审查只认门户登录，服务令牌不行：环境的规则该由人来定，服务令牌的可见范围是整个租户，让它绕过保护规则等于没有规则。
- **可见范围开一处例外，只开三个入口**：待审部署的查询、批准、拒绝对「这个 run 里有作业在等的环境的必需审查者」放行，其余读接口不变。不加这一处，审查者只能是仓库申请人本人或管理员（他们本来就看得见），「必需的审查者」形同虚设；全面放开则把运行详情、日志也暴露给任意被写进审查者名单的人。点到自己无权过问的环境回答 404 而不是 403，是为了不透露那个环境在等；审查者处理完之后处理接口回空数组而不是 404，否则整个批准会被回滚。
- GitHub 没有写明、这里自定的几点：等待计时器从审查通过那一刻起算；分支规则不匹配时作业直接失败并写明原因；开始等保护规则的 run 记为已开始、占着自己的并发组；每次推进都按环境当前的规则重判。

## 为什么不是别的方案

| 备选 | 否决理由 |
|---|---|
| 一个 run 一条任务，Runner 内部跑多作业 | 作业无法分别路由到不同能力的工位；一个作业超时拖死整个 run 的租约；验收与审计只剩 run 粒度；Runner 要自己实现一套依赖调度，与「步骤怎么跑是 Runner 的事、跑哪些作业是服务端的事」的分工相悖 |
| 结论放 `result_summary` 顶层 | 验收断言的 root 是 `result_summary["result"]`，且验收器要求有产物；顶层字段与产物内容会变成两份真相 |
| 结论靠 `/fail` 的错误文本表达 | `/fail` 语义是「任务失败」，会走 ADR-001 的重试 / 死信逻辑；步骤失败不该触发它 |
| PG 触发器 / LISTEN-NOTIFY 推进 run | 触发器难测、难调试、把编排逻辑藏进库里；NOTIFY 需要常驻连接且会丢事件，最后仍要 sweep 兜底——那不如只用 sweep 加快路径 |
| `scheduler.Loops` 直接 import `runs` | `runs` 依赖 `scheduler.Service.SubmitEx`，直接 import 即循环依赖；沿用钩子注入的做法最省事 |
| 越界写法静默忽略 / 近似实现 | 用户以为跑了其实没跑，或跑出了与 GitHub 不同的结果；宁可明说 |
| 并发组：处理任务终态的事务顺手放行同组的下一个 run（D10） | 那个事务要再去锁别的 run 行，与「巡检逐个锁 run 行」互相等待，快路径也就不快了；改为独立的放行循环，处理任务的事务只碰自己的 run |
| 给「排队等并发组」加一种持久化状态（D10） | 要改状态机和所有按 `status` 判断的地方，还得迁移历史数据；排队本来就是「`queued` 且还没有作业被派出去」，读时派生即可 |
| 停用状态每个工作流都存一行，启用 / 停用都记（D11） | 要给存量仓库回填，还得跟上以后新增的工作流文件；只记停用的一侧，没有记录就是启用 |
| 停用的工作流由接入层拦下事件（D11） | 接入层要再知道一份工作流状态；建 run 的入口本来就在控制面，在那里判断，接入层不用改 |
| 作业级 `uses`：Runner 在作业内部再跑一遍被调用的工作流（D13） | 被调用的工作流里的作业没法分别路由到不同能力的工位、分别超时；`needs`、矩阵、fail-fast 要在 Runner 上再实现一份 |
| 等保护规则的作业加一种持久化状态 / 每个作业一条审批请求（D14） | 同 D10：加状态要改状态机和所有按 `status` 判断的地方；复用 `waiting_human` 则语义不对——那是「任务在等人」，而这里任务还没建 |
| 环境的配置与审查也允许服务令牌（D14） | 服务令牌的可见范围是整个租户，让它绕过保护规则等于没有规则 |
| 审查者可见性：全面放开仓库可见范围 / 给审查者单独一种角色（D14） | 前者把运行详情与日志也给了任意被写进名单的人；后者要有用户目录与角色存储，控制面两样都没有。只放行三个入口、按 run 里的环境现算，不需要新的持久化 |

## 影响

- 新表 `runs` / `run_jobs`，`audit_chains` 加链种 `run`；`/v1/runs*` 一组端点。`tasks` / `runs` 加取消请求的记录（D9）；`runs` 加并发组的三列（D10）；新表 `workflow_states`（D11），另有一个端点 `PUT /v1/repo-access/{repo_id}/workflows/state`。
- 任务类型多一种 `ci.actions`；工位要认领它须在 `task_types` 里声明。
- 协议新增 §3.13（`ci.actions` 载荷、结果文件、`/result` 上报形状）、§3.4 的 `cancel_requested` 与 §4 的取消规则。
- 控制面多一个独立的放行循环（`runs.Service` 的 `AdmitLoop`，2 秒一轮，CI 把它登记为自己的周期工作）——与 D5 同样的理由，`scheduler.Loops` 不 import `runs`。
- 另外已经落地的：重新运行（re-run）的多次尝试（`run_attempt` 递增，同一次构建多出一次尝试；用原来的事件再建一个 run 的那条路叫「重新触发」）、工作流级 `concurrency` 与矩阵策略、注解；表达式里的 `hashFiles()` 由 Runner 一侧实现。
- 作业级 `uses`（D13）、作业容器 / 服务容器的写法校验与下发、环境与部署保护规则（D14）带来的数据与接口：`run_attempt` 与 `run_attempts`；`repo_environments` / `repo_environment_reviewers` / `repo_environment_branch_rules` / `repo_environment_variables`，`run_jobs.deployment`；端点：重新运行 1 个（`POST /v1/runs/{run_id}/attempts`）、待审部署 3 个、环境 14 个。协议 §3.10 增环境密钥的标签，§3.13 增 `job.called_job_id` / `job.secret_aliases` / `job.container` / `job.services` / `job.environment` / `context.vars`。
- 仍然不做的：作业级 `concurrency`（见 D10）、部署记录页面与第三方的部署保护规则、组织级的配置变量。
