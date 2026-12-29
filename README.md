# ohpcd-kernel

OHPCD 服务端的内核。控制面的公共部分都在这里：领域模型、调度、租约、工位登记、凭据、验收器、审批、鉴权、审计，接口层的公共设施，装配，以及数据库迁移的执行。它不依赖本项目别的仓库，可以单独构建和测试。

## 四个仓库

| 仓库 | 内容 |
|---|---|
| `ohpcd-kernel`（本仓库） | 内核 |
| `ohpcd-ci` | 持续集成功能包（任务线、派发、环境、按提交取源码包）与接入层 |
| `ohpcd` | 发行入口：把内核与功能包装配成一个程序 `ohpcd-scheduler`，带部署脚本 |
| `ohpcd-ai` | AI 功能包（另有说明，不公开） |

四个仓库怎么分工、功能包怎么接到内核上，见 [docs/server-split.md](docs/server-split.md)。

## 目录

| 路径 | 内容 |
|---|---|
| `control/` | 控制面的各个包。业务模块：`domain`、`scheduler`、`lease`、`registry`、`worker_groups`、`credential`、`verifier`、`approval`、`repos`、`authz`、`audit`、`storage`；接口层与装配：`api`、`app`；迁移：`migrations/` 与 `migrate.go`；配置在 `config.go`，数据库连接在 `db.go` |
| `pgtest/` | 连真数据库的测试用的辅助包；`legacy/` 是拆分前的 001–032 号迁移文件 |
| `py`、`pydjson`、`pydvalid`、`pyre`、`starlette` | 与 Python 版控制面保持一致用的实现：Python 的 `json.dumps` 与 `float()`、pydantic 的 JSON 写法与校验规矩、Python `re` 的一个子集、Starlette 在 HTTP 层的几条规矩 |
| `version/` | 版本信息（构建时注入） |
| `tools/` | 核对金样用的 Python 脚本 |
| `scripts/` | 提交前扫描脚本 `scan_before_commit.py`，见下面「推送之前」 |
| `docs/` | 说明文档，见下 |

## 功能包能引用什么

别的仓库引用本仓库，只能引用 [docs/kernel-code-interface.md](docs/kernel-code-interface.md)（内核的代码接口）列出的包和导出名。功能包仓库里的依赖检查直接读这份文档，所以文档里只写实际存在的包路径。本仓库 `control/app` 包里有一个测试，保证内核不反过来引用功能包仓库。

## 构建与测试

需要 Go 1.27 和 PostgreSQL 16。

    go build ./...
    go test ./...

连真数据库的测试要设 `OHPCD_CONTROL_TEST_DB_URL`，指向一个专门用来测试的库，库名要以 `_test` 结尾——这些测试会清空库里的全部表。不设时这些测试跳过。

迁移文件要与它所在目录里的 `manifest.sha256` 一致。改了迁移文件之后重新生成清单：

    go test ./control -run TestMigrationsMatchManifest -update

带 `-update` 的那一次运行仍会报「磁盘上的迁移清单与内嵌的那一份不同」，重新编译之后再运行一次不带 `-update` 的即可。

## 推送之前

先运行扫描脚本。它查凭据、内网地址和个人路径，只报位置，不报内容：

    python3 -I -X utf8 scripts/scan_before_commit.py

有命中（退出码不是 0）就不要推送，先改掉命中的那一处。

默认扫描全部被跟踪的文件。要只扫一部分，把目录或文件作为参数传入（接在 -- 之后也可以），这时只扫其中被跟踪的文件；不在 git 仓库里时，必须把要扫的目录或文件作为参数传入。给定的路径下没有被跟踪的文件时，脚本会提示并退出，不显示「命中 0 处」。

这份脚本与发行入口仓库（ohpcd）里的正本逐字相同。要调整扫描规则，改正本，不要改这一份。

## 文档

- [docs/architecture.md](docs/architecture.md)：控制面的架构（分层、模块职责、依赖规则、租约内核、安全基线）
- [docs/kernel-code-interface.md](docs/kernel-code-interface.md)：内核的代码接口
- [docs/server-split.md](docs/server-split.md)：四个仓库怎么分工
- [docs/contributor-tasks.md](docs/contributor-tasks.md)：贡献者任务的核心设计（第 2 版，2026-12-29）：发布、领取、完成与放弃领取，以及内核要为此新增的能力
- [docs/portal-token.md](docs/portal-token.md)：门户令牌的格式与内核验签的规矩
- [docs/adr/](docs/adr/)：决定记录

## 许可证

代码按 MIT 许可证使用，见 [LICENSE](LICENSE)；文档（`docs/` 与本文件）按 CC BY 4.0 使用。版权与第三方组件见 [NOTICE](NOTICE)。
