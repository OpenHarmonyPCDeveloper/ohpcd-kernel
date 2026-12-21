package domain

// 验收规则的约定（设计文档 docs/server-split.md 第 6.5 节）。
//
// 内核的验收器按固定的次序跑自己的四条通用规则（制品存在、格式、测试、断言），再按登记的先后跑功能包登记的规则。
// 这里放两边共用的类型。功能包的规则只依赖这个包和值模型（internal/py），不依赖验收器的服务，所以一条规则的代码可以
// 单独放在一个小包里（AI 的预算规则在 internal/control/budgetrule）。

import "github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"

// VerdictRule：功能包登记的一条验收规则。
type VerdictRule struct {
	// Key：规则读的验收依据（任务的 acceptance）里的键。与内核的规则读的键（artifact、tests、assertions）、别的功能包
	// 的规则键不重复。它只说明这条规则读的是哪一段；规则本身每次判定都跑，验收依据里没有这一段时由规则自己决定算不算过。
	Key string

	// Name：判定结果里这条规则的名字。与内核的规则名、别的功能包的规则名不重复；没通过的规则名会写进任务的失败原因。
	Name string

	// Judge：判定函数。输入是验收依据、产物的事实、结果摘要与开销；返回通过与否和说明。说明只放字符串、整数、布尔
	// （它要原样进审计链），判不出来按不通过；没接住的异常以 error 返回。
	Judge RuleJudge
}

// RuleJudge：判定函数。
type RuleJudge func(in RuleInput) (passed bool, detail *py.OD, err error)

// RuleInput：一次判定交给规则的输入。值都是值模型里的形状（整数是 *big.Int，字典是 *py.OD）。
type RuleInput struct {
	Acceptance *py.OD // 验收依据；缺失或不是对象时是空对象
	Facts      ArtifactFacts
	// ResultSummary、Cost：执行侧上报的结果摘要与开销；缺失时是空对象，是别的类型时原样给出，由规则记为不过。
	ResultSummary any
	Cost          any
}

// ArtifactFacts：产物的事实——在不在、多大、摘要是什么。规则不读产物的内容本身，验收器把产物流式读过一遍之后
// 只留下这三项。
type ArtifactFacts struct {
	Present bool
	Size    int64
	SHA256  string // 小写十六进制；Present 为 false 时为空
}
