// Package approval 人审：工位在执行中申请的副作用动作，一律由人批准。
//
// 三个文件各管一件事：
//
//	policy.go     纯函数——动作风险分级
//	injection.go  纯函数——申请文本的提示注入筛查
//	service.go    审批请求的落库与流转（SQL）
package approval

// policy.go：只回答一个问题——工位申请的这个动作有多危险、要不要人审批。
//
// 后一半的答案是常数：所有到达的请求都要求人工审批，没有任何动作自动放行。能走到这里的请求都是工位在执行中
// 主动申请的副作用（删文件 / 发布 / 装包……），系统没有比人更了解「这一次能不能做」。RequiresApproval 仍然是
// 显式字段，是为了让「没有自动放行」成为一条可被测试钉住的事实，而不是散落在调用方的 if 里。
//
// 动作名匹配不区分大小写，- / 空白与 _ 视为同一个分隔符：Install-Package、install package、install_package
// 是同一个动作。不是为了宽容——是堵住「换个写法就变成 unknown、在审批页上看起来不那么危险」这条路。

import (
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 规格书 §4 列出的破坏性动作（原样，不改名、不增删）。
var destructiveActions = map[string]bool{
	"delete":            true,
	"overwrite":         true,
	"publish":           true,
	"pay":               true,
	"write_credentials": true,
	"write_production":  true,
	"send_external":     true,
	"install_package":   true,
}

// 已登记的「有副作用但非破坏性」动作。规格书未给词表，这里留空：
// 在 runner 侧的动作词表定下来之前不在这里臆造动作名——所有非破坏性动作如实记为 unknown。
// 词表定了就往这里加名字，Classify 的逻辑不用动。
var sideEffectActions = map[string]bool{}

// RiskLevel：分级。值即入库 / 入 JSON 的字符串。
type RiskLevel string

const (
	// RiskDestructive：在破坏性清单里（删 / 覆盖 / 发布 / 付款 / 写凭证 / 写生产 / 对外发送 / 装包）。
	// 审批页标红、批准前二次确认。
	RiskDestructive RiskLevel = "destructive"
	// RiskSideEffect：登记为「有副作用，但不在破坏性清单里」。
	RiskSideEffect RiskLevel = "side_effect"
	// RiskUnknown：没登记过的动作。同样要求审批；审批页标「未知」，提示人格外留意。
	RiskUnknown RiskLevel = "unknown"
)

// Risk：一次分级的结论。
type Risk struct {
	Level            RiskLevel
	RequiresApproval bool
}

// NormalizeAction：动作名归一（小写 + 分隔符统一），用于查表。
// 入参类型由编译器保证，只能是字符串。
func NormalizeAction(action string) string {
	return unifySeparators(py.Lower(py.Strip(action)))
}

// unifySeparators：分隔符归一——连续的 - 或空白换成一个 _，其余原样（Python 的 re.sub(r"[-\s]+", "_", …)）。
// \s 用 py.IsSpace：Python re 的 \s 是 Unicode 空白（比 Go 正则的 ASCII \s 大）。
func unifySeparators(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inRun := false
	for _, r := range s {
		if r == '-' || py.IsSpace(r) {
			if !inRun {
				b.WriteByte('_')
				inRun = true
			}
			continue
		}
		inRun = false
		b.WriteRune(r)
	}
	return b.String()
}

// IsRegistered：动作是否在任一登记表里（破坏性或已知副作用）。
func IsRegistered(action string) bool {
	name := NormalizeAction(action)
	return destructiveActions[name] || sideEffectActions[name]
}

// Classify：给一个动作定级。RequiresApproval 恒为 true。
//
// target 是规格书签名里保留的参数：目前分级只看动作名，目标不影响结论（审批反正无条件）。
// 以后若要按目标收紧级别（例如「写到生产路径升级为 destructive」），在这里加规则，调用方不用改。
// nil 表示「没给」，其余只能是字符串。
func Classify(action string, target *string) Risk {
	name := NormalizeAction(action)
	level := RiskUnknown
	switch {
	case destructiveActions[name]:
		level = RiskDestructive
	case sideEffectActions[name]:
		level = RiskSideEffect
	}
	return Risk{Level: level, RequiresApproval: true}
}
