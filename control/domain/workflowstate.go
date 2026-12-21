package domain

import (
	"slices"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 工作流的启用 / 停用状态（Actions 的 Disable workflow / Enable workflow）。
//
// 状态按「仓库 + 工作流文件路径」记在 workflow_states 表上，没有记录就是启用。这里只有不碰数据库的
// 规则：状态取值、工作流路径的规范化与检查。路径的规则与建 run 时用的完全相同（同一段代码），
// 这样停用的键和 run 上的 workflow_path 一定对得上。

// WorkflowActive / WorkflowDisabled：状态的两种取值（叫法同 GitHub）。
const (
	WorkflowActive   = "active"
	WorkflowDisabled = "disabled_manually"
)

// WorkflowStates：全部状态取值（按声明序；报错文案里要原样列出）。
var WorkflowStates = []string{WorkflowActive, WorkflowDisabled}

// MaxWorkflowPathChars：工作流路径的长度上限（字符数）。
const MaxWorkflowPathChars = 200

// NormalizeWorkflowPath：工作流路径的规范写法：去首尾空白、反斜杠当正斜杠。
func NormalizeWorkflowPath(value any) string {
	return strings.ReplaceAll(py.Strip(py.Str(value)), "\\", "/")
}

// WorkflowPathProblem：路径不合规时返回原因，合规返回空串：仓库内的 .yml / .yaml 相对路径，
// 不含 .. 段、空白。
func WorkflowPathProblem(value any) string {
	text, ok := value.(string)
	if !ok {
		return "必须是字符串"
	}
	clean := NormalizeWorkflowPath(text)
	if clean == "" || py.Len(clean) > MaxWorkflowPathChars {
		return "长度要在 1 到 200 个字符之间"
	}
	if strings.HasPrefix(clean, "/") || slices.Contains(strings.Split(clean, "/"), "..") {
		return "必须是仓库内的相对路径（不含 .. 段）"
	}
	if !strings.HasSuffix(clean, ".yml") && !strings.HasSuffix(clean, ".yaml") {
		return "必须以 .yml 或 .yaml 结尾"
	}
	if strings.ContainsFunc(clean, func(r rune) bool { return py.IsSpace(r) || r < 32 }) {
		return "不能含空白或控制字符"
	}
	return ""
}

// WorkflowStateProblem：state_problem——状态取值不合规时返回原因，合规返回空串。
func WorkflowStateProblem(value any) string {
	text, ok := value.(string)
	if !ok || !slices.Contains(WorkflowStates, text) {
		return "必须是 " + strings.Join(WorkflowStates, " / ") + " 之一"
	}
	return ""
}
