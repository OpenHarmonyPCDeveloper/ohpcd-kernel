package verifier

// 验收规则的登记（设计文档 docs/server-split.md 第 6.5 节）。
//
// 内核的验收器只带四条通用规则。功能包的规则（约定的类型在 domain：VerdictRule、RuleInput）经登记交给内核：装配层登记
// 各功能包交来的（`control/app` 的 Register），单独运行的验收程序按同样的来源登记（app.RegisterVerdictRules）。
// 判定时内核的四条在前，登记的规则按登记的先后排在后面。
//
// 登记时核对：规则键、规则名的写法；与内核的、与别的功能包的不重复；判定函数不为空。一次登记里有不合规的规则时
// 整次都不登记。
//
// 验收依据（任务的 acceptance）里可以有规则读的键以外的字段：任务类型的验收缺省就是这样用的，这些字段由执行方自己读，
// 验收器不判。所以这个构建里没有登记的规则（例如不带 AI 功能包的构建里的预算规则），在验收依据里写了也不起作用。

import (
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sync"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

var (
	rulesMu       sync.RWMutex
	featureRules  []domain.VerdictRule  // 登记的先后
	ruleOwners    = map[string]string{} // 规则名 → 功能包
	ruleKeyOwners = map[string]string{} // 规则键 → 功能包
)

var ruleWordPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// 内核的规则名与内核的规则读的键：功能包登记的不能与之重复。
var (
	kernelRuleNames = []string{CheckArtifact, CheckFormat, CheckTest, CheckAssertion}
	kernelRuleKeys  = map[string]bool{"artifact": true, "tests": true, "assertions": true}
)

// RegisterRules：登记一个功能包的验收规则。同一个功能包把同一条规则再登记一次不算错。
func RegisterRules(owner string, rules []domain.VerdictRule) error {
	if owner == "" {
		return errors.New("verifier: 登记验收规则时没有给功能包的名字")
	}
	rulesMu.Lock()
	defer rulesMu.Unlock()
	seenNames := make(map[string]bool, len(rules))
	seenKeys := make(map[string]bool, len(rules))
	for _, r := range rules {
		if !ruleWordPattern.MatchString(r.Name) {
			return fmt.Errorf("verifier: 功能包 %s 登记的规则名 %q 不是合规的写法（小写字母、数字、下划线，以字母开头，最长 32 个字符）", owner, r.Name)
		}
		if !ruleWordPattern.MatchString(r.Key) {
			return fmt.Errorf("verifier: 功能包 %s 登记的规则键 %q 不是合规的写法（小写字母、数字、下划线，以字母开头，最长 32 个字符）", owner, r.Key)
		}
		if r.Judge == nil {
			return fmt.Errorf("verifier: 功能包 %s 登记的规则 %s 没有判定函数", owner, r.Name)
		}
		if seenNames[r.Name] {
			return fmt.Errorf("verifier: 功能包 %s 把规则名 %s 登记了两次", owner, r.Name)
		}
		if seenKeys[r.Key] {
			return fmt.Errorf("verifier: 功能包 %s 把规则键 %s 登记了两次", owner, r.Key)
		}
		seenNames[r.Name] = true
		seenKeys[r.Key] = true
		if isKernelRuleName(r.Name) {
			return fmt.Errorf("verifier: 功能包 %s 登记的规则名 %s 是内核自己的规则名", owner, r.Name)
		}
		if kernelRuleKeys[r.Key] {
			return fmt.Errorf("verifier: 功能包 %s 登记的规则键 %s 是内核的规则读的键", owner, r.Key)
		}
		if known, ok := ruleOwners[r.Name]; ok && known != owner {
			return fmt.Errorf("verifier: 规则名 %s 已经由功能包 %s 登记，功能包 %s 不能再用", r.Name, known, owner)
		}
		if known, ok := ruleKeyOwners[r.Key]; ok && known != owner {
			return fmt.Errorf("verifier: 规则键 %s 已经由功能包 %s 登记，功能包 %s 不能再用", r.Key, known, owner)
		}
	}
	for _, r := range rules {
		if _, ok := ruleOwners[r.Name]; ok {
			continue
		}
		ruleOwners[r.Name] = owner
		ruleKeyOwners[r.Key] = owner
		featureRules = append(featureRules, domain.VerdictRule{Key: r.Key, Name: r.Name, Judge: r.Judge})
	}
	return nil
}

// registeredRules：登记的规则，按登记的先后。
func registeredRules() []domain.VerdictRule {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	return append([]domain.VerdictRule(nil), featureRules...)
}

// RuleNames：判定结果里规则的次序——内核的四条在前，然后是登记的先后。
func RuleNames() []string {
	names := append([]string(nil), kernelRuleNames...)
	for _, r := range registeredRules() {
		names = append(names, r.Name)
	}
	return names
}

// RegisteredRules：登记的规则，按登记的先后（副本）。
func RegisteredRules() []domain.VerdictRule {
	return registeredRules()
}

// RuleOwner：一条规则归属的功能包；内核的规则和没有登记的规则名是空串。
func RuleOwner(name string) string {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	return ruleOwners[name]
}

func isKernelRuleName(name string) bool {
	for _, n := range kernelRuleNames {
		if n == name {
			return true
		}
	}
	return false
}

// runRegistered：跑一条登记的规则。判定函数没接住的异常、交回来的说明进不了审计链，都记为这一条不过——功能包的错误
// 不该让验收器出错，也不该让任务停在验收这一步。判定函数交回的 error 原样返回。
func runRegistered(rule domain.VerdictRule, in domain.RuleInput) (check Check, err error) {
	defer func() {
		if r := recover(); r != nil {
			check, err = Check{rule.Name, false, py.NewOD("error", "rule_panicked")}, nil
		}
	}()
	passed, detail, judgeErr := rule.Judge(in)
	if judgeErr != nil {
		return Check{}, judgeErr
	}
	if detail == nil {
		detail = py.NewOD()
	}
	if !chainableDetail(detail) {
		passed, detail = false, py.NewOD("error", "rule_detail_not_chainable")
	}
	return Check{rule.Name, passed, detail}, nil
}

// chainableDetail：说明的叶子只有字符串、整数、布尔，整数的位数不超限——与内核的规则给的一样，能直接进审计链。
func chainableDetail(v any) bool {
	switch x := v.(type) {
	case *py.OD:
		for _, k := range x.Keys {
			val, _ := x.Get(k)
			if !chainableDetail(val) {
				return false
			}
		}
		return true
	case []any:
		for _, item := range x {
			if !chainableDetail(item) {
				return false
			}
		}
		return true
	case string, bool:
		return true
	case *big.Int:
		return decimalDigits(x) <= py.MaxStrDigits
	}
	return false
}
