package audit

// 链的归属查询的登记表（设计文档 docs/server-split.md 第 6.5 节）。登记的内容是一类审计链的事件名与归属条件：看板取事件
// 时，哪一行属于哪个租户由归属条件在取事件的语句里判断，功能包的表只出现在它自己登记的条件里。内核自己的工位链在初始化
// 时登记；功能包的由装配层在登记审计事件名之后登记（app.register 调用 RegisterChainOwners）。看板（control/hub）按全部
// 登记生成取事件的语句，登记变了语句随之重新生成。

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// ChainOwner：一类审计链的归属查询，连同登记它的功能包的名字。内核自己的登记，名字是 "kernel"（与 EventOwner 相同）。
type ChainOwner struct {
	Owner string
	Decl  domain.ChainOwnerDecl
}

// KernelOwner：内核自己的登记在登记表里的名字。
const KernelOwner = "kernel"

var chainKindPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

var (
	// chainOwnerMu：保护登记表。登记只在装配时做，读（每次取事件）远多于写。
	chainOwnerMu   sync.RWMutex
	chainOwnerList []ChainOwner
	// chainOwnerVersion：登记表变一次加一。按登记表生成了东西的包（看板的取行语句）记下生成时的版本号，版本不同就
	// 重新生成。
	chainOwnerVersion atomic.Int64
)

func init() {
	if err := RegisterChainOwners(KernelOwner, kernelChainOwners()); err != nil {
		panic(err)
	}
}

// workerChainOwner：工位链的归属条件。工位链的链编号就是工位的编号，工位属于哪个租户，它的事件就属于哪个租户。
var workerChainOwner = "e.chain_id IN (SELECT w.worker_id::text FROM workers w WHERE w.tenant_id = CAST(:tenant_id AS uuid))"

// kernelChainOwners：内核自己的链——工位链。
func kernelChainOwners() []domain.ChainOwnerDecl {
	return []domain.ChainOwnerDecl{{Kind: "worker", Rules: []domain.ChainOwnerRule{{
		Events: []string{WorkerRegistered, WorkerRevoked, WorkerGroupMoved}, Owner: workerChainOwner,
	}}}}
}

// RegisterChainOwners：登记一个功能包的链的归属查询。装配时由功能包的登记调用（app.register），要在登记审计事件名之后：
// 每一个事件名都要已经登记为审计事件名，否则构建类的事件会从事件流里悄悄消失，没有任何报错。
//
// 登记时查：功能包的名字不能为空；类别的名字写法合规，各个类别之间不重复（同一个功能包再次登记同一个类别时换掉它之前
// 的那一条）；每一段规则都有事件名，每个事件名只出现在一个类别的一段里；归属条件只用了参数 :tenant_id。有不合规的时
// 整次都不登记。归属条件是不是一条对的 SQL、引用的表、列对不对，在这里查不了（不连库），由按它生成语句的那一方
// （看板的测试）核对。
func RegisterChainOwners(owner string, decls []domain.ChainOwnerDecl) error {
	if owner == "" {
		return errors.New("audit: 登记链的归属查询时没有给功能包的名字")
	}
	chainOwnerMu.Lock()
	defer chainOwnerMu.Unlock()
	next := slices.Clone(chainOwnerList)
	for _, d := range decls {
		if i := slices.IndexFunc(next, func(c ChainOwner) bool { return c.Decl.Kind == d.Kind }); i >= 0 {
			if next[i].Owner != owner {
				return fmt.Errorf("audit: 链的类别 %s 已经由功能包 %s 登记，功能包 %s 不能再用", d.Kind, next[i].Owner, owner)
			}
			next[i].Decl = d
			continue
		}
		next = append(next, ChainOwner{Owner: owner, Decl: d})
	}
	if err := checkChainOwners(next); err != nil {
		return err
	}
	chainOwnerList = next
	chainOwnerVersion.Add(1)
	return nil
}

// checkChainOwners：登记表整体是否合规（类别、事件名、归属条件，见 RegisterChainOwners）。
func checkChainOwners(list []ChainOwner) error {
	eventKind := make(map[string]string)
	for _, c := range list {
		d := c.Decl
		if !chainKindPattern.MatchString(d.Kind) {
			return fmt.Errorf("audit: 功能包 %s 登记的链的类别 %q 不是合规的写法（小写字母开头，只用小写字母、数字与下划线，最长 32 个字符）",
				c.Owner, d.Kind)
		}
		if len(d.Rules) == 0 {
			return fmt.Errorf("audit: 功能包 %s 登记的链的类别 %s 没有归属规则", c.Owner, d.Kind)
		}
		for _, r := range d.Rules {
			if len(r.Events) == 0 {
				return fmt.Errorf("audit: 功能包 %s 登记的链的类别 %s 里有一段规则没有事件名", c.Owner, d.Kind)
			}
			for _, name := range r.Events {
				if !KnownEventType(name) {
					return fmt.Errorf("audit: 功能包 %s 登记的链的类别 %s 里的事件名 %s 没有登记为审计事件名（要先登记审计事件名）",
						c.Owner, d.Kind, name)
				}
				if kind, ok := eventKind[name]; ok {
					return fmt.Errorf("audit: 事件名 %s 已经算在链的类别 %s 里，功能包 %s 不能把它再算进 %s", name, kind, c.Owner, d.Kind)
				}
				eventKind[name] = d.Kind
			}
			if r.Owner == "" {
				continue
			}
			stmt, err := control.Compile("SELECT 1 WHERE " + r.Owner)
			if err != nil {
				return fmt.Errorf("audit: 功能包 %s 登记的链的类别 %s 的归属条件写错了：%w", c.Owner, d.Kind, err)
			}
			for _, name := range stmt.Names {
				if name != "tenant_id" {
					return fmt.Errorf("audit: 功能包 %s 登记的链的类别 %s 的归属条件只能用参数 :tenant_id（用了 :%s）",
						c.Owner, d.Kind, name)
				}
			}
		}
	}
	return nil
}

// ChainOwners：全部登记的链的归属查询，按登记的先后。给的是副本——登记表不能被调用方改掉。
func ChainOwners() []ChainOwner {
	chainOwnerMu.RLock()
	defer chainOwnerMu.RUnlock()
	return slices.Clone(chainOwnerList)
}

// ChainOwnersVersion：登记表的版本号（每登记一次加一）。按登记表生成了东西的包用它判断要不要重新生成。
func ChainOwnersVersion() int64 {
	return chainOwnerVersion.Load()
}
