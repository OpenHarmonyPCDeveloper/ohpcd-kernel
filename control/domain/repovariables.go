package domain

// 仓库变量（Actions 的 vars 上下文的仓库一级）的几条纯规则。
// 管理接口（repos 包）与调度（runs 包）两处共用。
//
// GitHub 的配置变量有组织、仓库、环境三个来源；同名的环境变量优先于仓库变量（文档「Store information in variables」）。
// 这里只做了仓库与环境两级，组织级要先定「谁是组织管理员」。名字与值的规则同环境变量（environments.go）；
// 每个仓库最多 500 个、合计最大 256 KB（文档「Limits for configuration variables」）。
//
// 值不保密，明文存储：同 GitHub，能在这个仓库上触发构建的人都能在构建日志里读到它，敏感信息要放仓库密钥。

// RepoVariableMaxPerRepo：每个仓库最多能存几条变量。单条的 48 KB 上限同环境变量（EnvMaxVariableBytes）。
// 仓库变量会整份写进这个仓库每一条任务的载荷，所以合计也要有上限
// （GitHub 的 256 KB 是组织与仓库两级合起来算的，这里只有仓库一级）。
const RepoVariableMaxPerRepo = 500

// RepoVariableMaxTotalBytes：一个仓库的全部变量值合计的上限，按 UTF-8 编码后的字节数算。
const RepoVariableMaxTotalBytes = 256 * 1024

// RepoVariableNameProblem：仓库变量的名字哪里不对；能用返回空串。规则与文案同环境变量。
func RepoVariableNameProblem(name any) string { return EnvVariableNameProblem(name) }

// RepoVariableValueProblem：仓库变量的值哪里不对；能用返回空串（可以是空串）。
// 规则与文案同环境变量。
func RepoVariableValueProblem(value any) string { return EnvVariableValueProblem(value) }

// RepoVariableStoredName：仓库变量的名字在库里的写法：一律大写（引用不分大小写）。
// 调用前先用 RepoVariableNameProblem 校验过。
func RepoVariableStoredName(name string) string { return EnvStoredName(name) }
