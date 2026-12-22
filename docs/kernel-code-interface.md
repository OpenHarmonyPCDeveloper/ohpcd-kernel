# 内核的代码接口（第 2 版）

这份文档是《服务端拆分设计》（`server-split.md`）第 4.2、4.4 节说的「内核的代码接口」这份约定的正文。功能包（CI、AI）和两个
发行入口可以引用内核的哪些内容，以这里的清单为准。清单做到包一级。功能包仓库里的依赖检查直接读这份文档：清单里出现的内核
包就是允许引用的内核包（第 3 节）。

清单里的包分两类，内核改它们时的规矩不同：

- **承诺稳定**（第 1.1 节）：内核改这些包的导出内容——增减、改名、改签名、改语义——要升这份文档的版本号，并在第 4 节写明
  改了什么。功能包和发行入口按清单引用，升级内核时只需要对照第 4 节。
- **可以引用、不承诺稳定**（第 1.2 节）：六个兼容工具包。它们是从 Python 版照搬过来的辅助代码，内核可以改它们；功能包
  引用它们，要跟着内核的改动一起改。

两类合起来，内核的任何一处改动都要跟着发行入口的整套测试一起验证（设计第 4.4 节）。

## 1. 清单

表里的路径是各仓库里的实际位置：内核仓库不设 `internal/`，包直接放在模块根目录下。表里的路径省略了前面的域与组织名：
完整的导入路径是 `github.com/OpenHarmonyPCDeveloper/` 加上表里的路径。

「CI」「AI」两列是对功能包代码的导入的扫描（2026-12-21，按拆分后的四个仓库）：「用」指非测试文件里有引用，「只在测试里」指
只有测试文件引用，「—」指没有引用。CI 一侧是 `runs`、`dispatch`、`environments`、`sourcedirect`、`ingress`、`cimigrations`、
`cifeature` 与接口层（`internal/ciapi`）；AI 一侧是 `trees`、`rules`、`llm`、`hub`、`bridge`、`aimigrations`、`aifeature`、
`budgetrule` 与接口层（`internal/aiapi`）。两个发行入口（发行仓库 `ohpcd` 的 `entry`、AI 仓库的 `cmd`）引用的内核包都在
第 1.1、1.2 节的表里。

### 1.1 承诺稳定的包

| 包 | 内容 | CI | AI |
|---|---|:-:|:-:|
| `ohpcd-kernel/control/app` | 装配的入口与功能包的登记：登记的类型 `Feature`（字段见下面的表）、登记函数的类型 `FeatureFunc`、配置自检与启动时「监听」一行里属于功能包的几项（`SummaryItem`；值取自密钥配置项的项写上 `Env`，内核拼摘要时打码）。装配本身——读配置、建服务与路由、登记、迁移清单、给单独运行的验收程序登记规则——只给发行入口用 | 用 | 用 |
| `ohpcd-kernel/control` | 配置、连接池、迁移、语句编译与执行、事务与保存点、提交后的回调、编号、完整性错误的判断、唤醒通道（`ListenWake`、`NotifyWake`）、密钥配置项的打码与启动时的核对（`SecretConfig`、`MaskConfig`、`CheckMasked`） | 用 | 用 |
| `ohpcd-kernel/control/domain` | 错误类型、状态判断、隔离级别匹配、表达式语言、协议版本常量；登记内容的类型 `StatusDecl`、`EventTypeDecl`、`ChainOwnerDecl`、`VerdictRule`、`ConfigDecl` | 用 | 用 |
| `ohpcd-kernel/control/api` | 接口层的公共设施：路由与登记的类型（`Route`、`Feature`、回调与接管的类型）、`Handler`、`Request`、`Param`、`Identity`、`Services`、身份（`User`、`Principal`、`Auth`、`BearerToken`）、应答与错误的格式、请求体大小限制、接口文档的合并（`MergeOpenAPI`）；给功能包的处理器用的辅助函数与类型（见下面的说明） | 用 | 用 |
| `ohpcd-kernel/control/scheduler` | 提交与巡检；功能包登记周期工作用的类型 `TickHook`、`AfterTickHook`、`FeatureLoop`、`Every`；随巡检做的周期工作的健康状态（`HookResult`、`TickHealth`、`HookHealth`、`ErrorClassOf`、`DefaultTickHealthRounds`） | 用 | 用 |
| `ohpcd-kernel/control/lease` | 租约；认领附加条件的登记 `RegisterClaimRule`、`ClaimRule` | 用 | 用 |
| `ohpcd-kernel/control/credential` | 凭证；任务范围判定的类型 `ScopedSecretJudge` | 用 | 用 |
| `ohpcd-kernel/control/audit` | 审计链与锚；审计事件名与链的归属查询的登记 `RegisterEventTypes`、`RegisterChainOwners` | 用 | 用 |
| `ohpcd-kernel/control/verifier` | 验收器；验收规则的登记 `RegisterRules`、`RegisteredRules` | — | — |
| `ohpcd-kernel/control/approval` | 审批与注入筛查 | 用 | 用 |
| `ohpcd-kernel/control/storage` | 产物与作业日志 | 只在测试里 | 用 |
| `ohpcd-kernel/control/registry` | 租户与工位登记 | 用 | 用 |
| `ohpcd-kernel/control/repos` | 仓库登记：成员与可见范围、仓库密钥与变量；构建情况的读取入口 `RunFacts`；对外展示的仓库的判定 `PubliclyListed`（匿名的公开接口与公开的构建汇总按它定范围） | 用 | — |
| `ohpcd-kernel/control/worker_groups` | 工位组及其服务的仓库 | 用 | — |
| `ohpcd-kernel/control/authz` | 权限表 | 用 | — |

说明：

- 登记函数在功能包里（CI 的 `internal/control/cifeature`、AI 的 `internal/control/aifeature`），登记函数的类型在 `control/app` 里；
  CI、AI 的处理器在各自的仓库里（`internal/ciapi`、`internal/aiapi`），引用接口层的公共设施。
- `control/api` 里给处理器用的辅助函数与类型是导出的：处理器对象 `Handlers`（`NewHandlers` 建的；字段 `Svc`、`JobLogTx`、
  `JobLogReport`、`JobLogLookup`，方法 `Tx`、`Session`、`ReportProgress`、`JobLogTask`、`JobLogResponse`、`Viewer`、`TenantOrNone`），
  `NewHandlerBase`，取围栏与工位的 `FencingOf`、`WorkerOf`，取请求体字段的 `BodyGet`、`TextPtr`、`RequiredBody`、`OptionalBody`，
  取查询参数与路径参数的 `QStr`、`QAny`、`QInt`、`QLimit`、`QOffset`、`QOffsetUpTo`、`QAttempt`、`OptStr`、`OptInt`、
  `OptIntAtLeast`、`OptBool`、`StrList`、`PathParam`、`HeaderParam`，校验用的 `StrMax`、`StrMin`、`IntMin`、`EmptyList`、`EmptyDict`、
  `NonNil`，请求体模型的登记 `BodyModel`、`RegisterBodyModels`，应答与错误的 `NewRawResponse`、`StorageError`、
  `StorageUnavailable`、`ErrWiring`。
- `control/verifier` 没有被功能包的正式代码引用，只有测试引用（AI 的测试小件包 `internal/featuretest` 与 CI 的测试）；验收程序
  按登记装配时经 `control/app` 的 `RegisterVerdictRules` 登记规则，功能包自己不直接引用验收器。登记的类型在 `domain` 里。

登记类型 `Feature` 的字段（2026-12-21 与 `control/app/feature.go` 逐个核对）：

| 字段 | 用途 |
|---|---|
| `Name` | 功能包的名字，各项登记都以它为归属 |
| `RoutePrefixes`、`Routes` | 这个功能包的路由前缀与路由；装配时并进路由表 |
| `OpenAPI` | 这个功能包的接口在 `/openapi.json` 里那一部分 |
| `BodyModels` | 这个功能包的接口用到的请求体模型；路由的请求体按类名引用它们 |
| `ClaimConditions` | 认领的附加条件：每一段是针对任务行的 SQL 条件 |
| `Claimed`、`Started`、`Cancel`、`Result`、`Sync`、`Notify` | 六类回调：认领之后的补充、工位报告任务开始之后的处理、取消的接管、上报结果的接管、同步处理、提交后的通知 |
| `TickHooks`、`AfterTickHooks`、`Loops` | 三种周期工作：随巡检在同一件事务里做的、每轮巡检提交之后做的、功能包自己的循环。随巡检做的周期工作做成了、但有一部分没有做到时，在结果里返回 `scheduler.HookResult` 说明是哪一部分，内核按「部分没做到」记进它的健康状态 |
| `TaskStates` | 登记的任务状态与类别 |
| `ScopedSecretJudge` | 任务范围的判定：仓库密钥、环境密钥该不该发给一个任务 |
| `RunFacts`、`Runs` | 构建记录的读取入口：内核的公开仓库目录、匿名只读的构建页面要读构建的记录，经这两项来问 |
| `AuditEvents`、`ChainOwners` | 这个功能包发出的审计事件名，与审计链的归属条件 |
| `VerdictRules` | 这个功能包的验收规则 |
| `Config`、`CheckConfig` | 这个功能包读的配置项（归属与校验规则），与读配置并校验的那一步 |
| `Migrations` | 这个功能包带来的数据库迁移 |
| `CheckSummary`、`ListenSummary`、`StartupNotices` | 配置自检那一行、启动时「监听」一行里属于这个功能包的几项，与启动时的配置告警 |
| `Close` | 关停时收回功能包自己建的资源 |

登记函数在服务对象为空时只给出不依赖服务对象的声明（名字、任务状态、认领条件、审计事件名、链的归属查询、验收规则、配置项、
接口文档、迁移），迁移程序靠这一条在建立服务之前拿到功能包带来的迁移。

### 1.2 可以引用、不承诺稳定的包

| 包 | 内容 | CI | AI |
|---|---|:-:|:-:|
| `ohpcd-kernel/py` | Python 语义的兼容层（有序字典、元组、`None` 的写法与比较、编码） | 用 | 用 |
| `ohpcd-kernel/pydjson` | 按 Python 规则读写 JSON | 只在测试里 | — |
| `ohpcd-kernel/pydvalid` | 按 Python 版的规矩校验请求体 | 用 | 用 |
| `ohpcd-kernel/pyre` | Python 风格的正则 | 用 | — |
| `ohpcd-kernel/starlette` | Python 版 Web 框架的请求与应答的等价物 | 用 | — |
| `ohpcd-kernel/version` | 版本号的比较 | — | 用 |

### 1.3 只给测试用

| 包 | 内容 |
|---|---|
| `ohpcd-kernel/pgtest` | 连库测试的公共设施：测试库的闸门、一次性的空模式、拆分前的迁移文件、样例功能包、摘要清单的核对。只能出现在测试文件里；内核与每个功能包仓库各有一项检查（第 3 节） |
| `ohpcd-kernel/control/apitest` | 接口层的测试小件：一个走 HTTP、连真库的测试环境（清过的测试库、控制面、发请求与读应答的方法、按工位协议走完一遍的工位模拟、直接查库的方法） |
| `ohpcd-kernel/control/apptest` | 给测试建控制面：接线与正式装配相同（内核的服务、按给出的先后登记的功能包、接口层）。功能包的测试用它建环境 |

## 2. 内核不引用功能包

内核的包不引用功能包的包，也不引用功能包的登记内容。内核要用到功能包的地方，一律经登记：功能包把路由、回调、周期工作、
声明交给装配层（`control/app`），装配层按归属转给各自的登记处。登记的内容与校验见设计第 6.1 节。

## 3. 检查用例

- **功能包仓库**（CI、AI 各一项，在各自的 `internal/depcheck` 包里，与检查依赖方向的测试是同一项）：读这份文档第 1 节的表，
  取出允许引用的内核包；解析本仓库全部非测试的 Go 文件的导入，引用到的内核包必须在表里，不引用别的模块的 `internal` 包，
  `pgtest` 只能由测试文件引用。
- **内核仓库**（`control/app` 的 `TestKernelImportsNoFeatureRepository`）：内核的非测试文件不引用任何功能包的仓库；`pgtest`
  只出现在测试文件与两个测试小件包（`control/apitest`、`control/apptest`）里。

## 4. 改动记录

- **第 1 版（2026-12-20）**：第一版。按对功能包代码的导入的扫描列出清单；设计第 4.2 节清单里的七类内容都对到具体的包，
  另外补上扫描发现的四个包：CI 在用的 `repos`、`worker_groups`、`authz`（仓库登记归内核，设计第 11 章第 1 条）和登记验收
  规则用的 `verifier`；装配与登记的包 `control/app` 单列。
- **第 1 版补全（2026-12-20）**：代码没有改动。登记类型 `Feature` 的字段原来只在代码里说明，这里补上字段表——架构会话第 32 条
  转来的核对意见：周期工作的三种（`TickHooks`、`AfterTickHooks`、`Loops`）与任务范围的判定（`ScopedSecretJudge`）这里没有
  写到；设计过程中向「OHPCD-AI功能包」会话通报过的字段 `Smoke`（冒烟场景随功能包登记）没有做，登记类型里没有这一项。
- **第 2 版（2026-12-21）**：代码按设计第 8 章搬进了各自的仓库，导出内容有下面几处改动。
  - 清单里的路径就是各仓库里的实际位置；「CI」「AI」两列按拆分后的扫描更正——`storage` 在 CI 一侧只有测试引用。
  - `control/api` 给处理器用的辅助函数与类型改为导出（见第 1.1 节的说明），`Handlers` 的字段 `Svc`、`JobLogTx` 与方法 `Tx`、
    `Session` 等改为导出的名字；功能包的处理器与登记函数搬进了各自的仓库，不再与接口层的公共设施在同一个包里。
  - `Feature` 新增五个字段：`CheckConfig`（读配置并校验的那一步）、`CheckSummary` 与 `ListenSummary`（配置自检与启动时
    「监听」一行里属于功能包的几项，类型 `SummaryItem`）、`StartupNotices`（启动时的配置告警）、`Close`（关停时收回资源）；
    字段表补上第 1 版漏写的 `Started`、`RunFacts`、`Runs`、`BodyModels`。
  - 第 1.3 节加上两个测试小件包 `control/apitest`、`control/apptest`；第 3 节的检查用例改为各仓库里现行的测试。
- **第 2 版补记（2026-12-23）**：包清单没有变；承诺稳定的包里新增了下面这些导出内容，功能包升级内核时对照。
  - `control/scheduler`：随巡检做的周期工作的健康状态。`HookResult`（周期工作的返回值里说明没有做到的那一部分）、
    `TickHealth` 与 `HookHealth`（健康状态及其一行）、`(*Loops).TickHealth`（取健康状态；周期循环没有装配上时也能调，
    给出没有行的一份）、`Loops.TickHealthRounds`（门槛，装配时取配置项 `tick_health_rounds`，缺省值
    `DefaultTickHealthRounds`）、`ErrorClassOf` 与两个类别 `ErrorClassDatabase`、`ErrorClassOther`。管理员读它的接口是
    `GET /v1/tick-health`，由内核提供，功能包不用登记。
  - 2026-12-23 此前两项改动已写进上面的表里、这里补记一笔：`control/domain` 的 `TaskChange` 与几种任务改动（周期循环
    每一轮提交以后交给功能包登记的提交后的通知）；`control` 的 `SecretConfig`、`MaskConfig`、`CheckMasked` 与
    `control/app` 的 `SummaryItem.Env`（密钥配置项的打码与启动时的核对）。
