package domain

// 任务状态的登记。内核自己的状态在本文件登记；功能包的状态在装配时登记（设计文档 docs/server-split.md 第 6.5 节），
// 迁移程序按同一份登记给 task_status 加枚举取值。类别决定一个状态能怎么流转：从持有租约的状态进入停下等待的状态、
// 从停下等待的状态变为可认领或终态，都经内核的函数。

import (
	"fmt"
	"regexp"
	"slices"
	"sync"
)

// statusIdentifier：任务状态取值的写法（与迁移文件里枚举取值的写法相同）。
var statusIdentifier = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// StatusClass：状态的类别。
type StatusClass string

const (
	// ClassTerminal：终态。
	ClassTerminal StatusClass = "terminal"
	// ClassLeased：工位持有租约、要靠心跳续期的状态。
	ClassLeased StatusClass = "leased"
	// ClassParked：停下等待——不持有租约、不占工位，也不是终态。
	ClassParked StatusClass = "parked"
	// ClassClaimable：可以被工位认领的状态。
	ClassClaimable StatusClass = "claimable"
)

// StatusDecl：登记一个状态：取值与类别。
type StatusDecl struct {
	Value string
	Class StatusClass
}

var (
	statusMu    sync.RWMutex
	statusClass = map[string]StatusClass{
		StatusQueued:       ClassClaimable,
		StatusClaimed:      ClassLeased,
		StatusRunning:      ClassLeased,
		StatusVerifying:    ClassLeased,
		StatusWaitingHuman: ClassLeased,
		StatusCompleted:    ClassTerminal,
		StatusDeadLetter:   ClassTerminal,
	}
	// statusOwnerOf：功能包登记的状态归哪个功能包。内核自己的状态不在这张表里。
	statusOwnerOf = map[string]string{}
	// featureStatuses：功能包登记的状态，按登记的先后。
	featureStatuses []string
)

// RegisterStatuses：登记一个功能包的任务状态。取值必须是小写标识符；同一个状态登记两次、两次的归属与类别都相同，
// 是重复登记，不算错（装配会重复做，测试也反复装配）；有任何一项不同就返回错误，一个也不登记。
func RegisterStatuses(owner string, statuses []StatusDecl) error {
	if owner == "" {
		return fmt.Errorf("登记任务状态的功能包没有名字")
	}
	statusMu.Lock()
	defer statusMu.Unlock()
	for _, s := range statuses {
		class, seen := statusClass[s.Value]
		switch {
		case !statusIdentifier.MatchString(s.Value):
			return fmt.Errorf("%s 登记的任务状态 %q 不是小写标识符", owner, s.Value)
		case !slices.Contains([]StatusClass{ClassTerminal, ClassLeased, ClassParked, ClassClaimable}, s.Class):
			return fmt.Errorf("%s 登记的任务状态 %q 的类别不对：%q", owner, s.Value, s.Class)
		case seen && statusOwnerOf[s.Value] != owner:
			return fmt.Errorf("任务状态 %s 已经登记给 %s", s.Value, statusClassOwner(s.Value))
		case seen && class != s.Class:
			return fmt.Errorf("任务状态 %s 已经登记为 %s，%s 要改成 %s", s.Value, class, owner, s.Class)
		}
	}
	for _, s := range statuses {
		if _, seen := statusClass[s.Value]; !seen {
			featureStatuses = append(featureStatuses, s.Value)
		}
		statusClass[s.Value] = s.Class
		statusOwnerOf[s.Value] = owner
	}
	return nil
}

// statusClassOwner：一个状态归谁——功能包登记的是它的名字，内核自己的是 "kernel"。
func statusClassOwner(status string) string {
	if owner, ok := statusOwnerOf[status]; ok {
		return owner
	}
	return "kernel"
}

// StatusOwner：登记了这个状态的功能包；内核自己的状态返回空串。
func StatusOwner(status string) string {
	statusMu.RLock()
	defer statusMu.RUnlock()
	return statusOwnerOf[status]
}

// IsTerminal / IsLeased / IsParked / IsClaimable：按登记的结果判断状态的类别。
func IsTerminal(status string) bool { return hasClass(status, ClassTerminal) }
func IsLeased(status string) bool   { return hasClass(status, ClassLeased) }
func IsParked(status string) bool   { return hasClass(status, ClassParked) }
func IsClaimable(status string) bool {
	return hasClass(status, ClassClaimable)
}

// IsReturned：交还了工位的任务——不持有租约、不是终态，也不是还没人认领的（queued）或租约过期的。停下等待的
// （功能包登记为「停下等待」的状态）、等着续做的（功能包登记为「可认领」的状态）都是这一类：取消它们不用等谁收尾，
// 直接终结。按登记的类别判断，不列具体的状态名。
func IsReturned(status string) bool {
	return !IsTerminal(status) && !IsLeased(status) && status != StatusQueued && status != StatusLeaseExpired
}

func hasClass(status string, class StatusClass) bool {
	statusMu.RLock()
	defer statusMu.RUnlock()
	return statusClass[status] == class
}

// StatusesOfClass：某一类的全部状态，按名字排序。
func StatusesOfClass(class StatusClass) []string {
	statusMu.RLock()
	defer statusMu.RUnlock()
	var out []string
	for status, c := range statusClass {
		if c == class {
			out = append(out, status)
		}
	}
	slices.Sort(out)
	return out
}

// ClaimableStatuses：可以被认领的全部状态，按名字排序（内核的 queued 在前，后面是功能包登记的）。
func ClaimableStatuses() []string { return StatusesOfClass(ClassClaimable) }

// ParkedStatuses：停下等待的全部状态，按名字排序。
func ParkedStatuses() []string { return StatusesOfClass(ClassParked) }

// FeatureStatuses：功能包登记的状态，按登记的先后。
func FeatureStatuses() []string {
	statusMu.RLock()
	defer statusMu.RUnlock()
	return slices.Clone(featureStatuses)
}

// StatusesOf：某个功能包登记的状态，按登记的先后。
func StatusesOf(owner string) []string {
	statusMu.RLock()
	defer statusMu.RUnlock()
	var out []string
	for _, status := range featureStatuses {
		if statusOwnerOf[status] == owner {
			out = append(out, status)
		}
	}
	return out
}
