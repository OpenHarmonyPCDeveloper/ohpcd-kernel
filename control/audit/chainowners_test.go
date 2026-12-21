package audit

// 链的归属查询的登记表（不连库）。

import (
	"slices"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 内核自己的工位链在初始化时已经登记：类别是 worker，三个事件名都是内核的事件名，归属条件按工位的编号与租户查。
func TestChainOwners_StartWithTheWorkerChain(t *testing.T) {
	owners := ChainOwners()
	i := slices.IndexFunc(owners, func(c ChainOwner) bool { return c.Decl.Kind == "worker" })
	if i < 0 {
		t.Fatal("没有登记工位链")
	}
	w := owners[i]
	if w.Owner != KernelOwner {
		t.Errorf("工位链是 %s 登记的，应为 %s", w.Owner, KernelOwner)
	}
	if len(w.Decl.Rules) != 1 || !slices.Equal(w.Decl.Rules[0].Events, []string{WorkerRegistered, WorkerRevoked, WorkerGroupMoved}) {
		t.Errorf("工位链的登记是 %+v", w.Decl)
	}
	for _, part := range []string{"FROM workers w", "e.chain_id IN (SELECT w.worker_id::text", "w.tenant_id = CAST(:tenant_id AS uuid)"} {
		if !strings.Contains(w.Decl.Rules[0].Owner, part) {
			t.Errorf("工位链的归属条件里没有 %q：%s", part, w.Decl.Rules[0].Owner)
		}
	}
	if ChainOwnersVersion() == 0 {
		t.Error("登记过之后版本号不应是 0")
	}
	// 给出去的是副本：改它不影响登记表
	owners[0].Decl.Kind = "changed"
	if ChainOwners()[0].Decl.Kind == "changed" {
		t.Error("ChainOwners 给出的不是副本")
	}
}

// 登记时查各项（见 RegisterChainOwners）；有不合规的时整次都不登记。
func TestRegisterChainOwners_RejectsBadDeclarations(t *testing.T) {
	const owner = "xtest_chain"
	if err := RegisterEventTypes(owner, []domain.EventTypeDecl{{Name: "xtest_chain.event"}}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterChainOwners(owner, []domain.ChainOwnerDecl{{Kind: "xtest_k0", Rules: []domain.ChainOwnerRule{{Events: []string{"xtest_chain.event"}}}}}); err != nil {
		t.Fatal(err)
	}
	base := ChainOwnersVersion()
	for _, c := range []struct {
		name  string
		owner string
		decls []domain.ChainOwnerDecl
		want  string
	}{
		{"没有给功能包的名字", "", []domain.ChainOwnerDecl{{Kind: "xtest_k1", Rules: ruleOf("task.created")}}, "没有给功能包的名字"},
		{"类别的名字不合规", owner, []domain.ChainOwnerDecl{{Kind: "Xtest-K", Rules: ruleOf("task.created")}}, "不是合规的写法"},
		{"没有归属规则", owner, []domain.ChainOwnerDecl{{Kind: "xtest_k1"}}, "没有归属规则"},
		{"一段规则没有事件名", owner, []domain.ChainOwnerDecl{{Kind: "xtest_k1", Rules: []domain.ChainOwnerRule{{Owner: "TRUE"}}}}, "没有事件名"},
		{"事件名没有登记", owner, []domain.ChainOwnerDecl{{Kind: "xtest_k1", Rules: ruleOf("xtest_chain.never_registered")}}, "没有登记为审计事件名"},
		{"同一个事件名算在两段里", owner, []domain.ChainOwnerDecl{{Kind: "xtest_k1", Rules: append(ruleOf("task.created"),
			ruleOf("task.created", "task.claimed")...)}}, "已经算在链的类别 xtest_k1 里"},
		{"事件名已经算在别的类别里", owner, []domain.ChainOwnerDecl{{Kind: "xtest_k1", Rules: ruleOf("xtest_chain.event")}}, "已经算在链的类别 xtest_k0 里"},
		{"归属条件用了 :tenant_id 之外的参数", owner, []domain.ChainOwnerDecl{{Kind: "xtest_k1", Rules: []domain.ChainOwnerRule{
			{Events: []string{"task.created"}, Owner: "e.actor = :actor"},
		}}}, "只能用参数 :tenant_id"},
		{"类别是别的功能包登记的", "xtest_chain_other", []domain.ChainOwnerDecl{{Kind: "xtest_k0", Rules: ruleOf("task.created")}}, "已经由功能包 xtest_chain 登记"},
		{"类别是内核自己的", "xtest_chain_other", []domain.ChainOwnerDecl{{Kind: "worker", Rules: ruleOf("task.created")}}, "已经由功能包 kernel 登记"},
	} {
		err := RegisterChainOwners(c.owner, c.decls)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：出错 = %v，应包含 %q", c.name, err, c.want)
		}
		if got := ChainOwnersVersion(); got != base {
			t.Errorf("%s：登记表的版本号变成了 %d（应为 %d）——不合规的登记不该改登记表", c.name, got, base)
			base = got
		}
	}
	// 一次登记里有不合规的一项时，合规的那一项也不登记
	err := RegisterChainOwners(owner, []domain.ChainOwnerDecl{
		{Kind: "xtest_k1", Rules: ruleOf("task.created")},
		{Kind: "xtest_k2", Rules: ruleOf("xtest_chain.never_registered")},
	})
	if err == nil {
		t.Fatal("带着没有登记的事件名的那一项，整次登记应当报错")
	}
	if slices.ContainsFunc(ChainOwners(), func(c ChainOwner) bool { return c.Decl.Kind == "xtest_k1" || c.Decl.Kind == "xtest_k2" }) {
		t.Error("报错的那次登记里有类别留在了登记表里")
	}
}

// 同一个功能包再次登记同一个类别时换掉它之前的那一条，位置不变；腾出来的事件名可以登记到别的类别里。
func TestRegisterChainOwners_ReplacesTheOwnersOwnKind(t *testing.T) {
	const owner = "xtest_chain_replace"
	if err := RegisterEventTypes(owner, []domain.EventTypeDecl{{Name: "xtest_chain_replace.a"}, {Name: "xtest_chain_replace.b"}}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterChainOwners(owner, []domain.ChainOwnerDecl{{Kind: "xtest_kr", Rules: []domain.ChainOwnerRule{{
		Events: []string{"xtest_chain_replace.a", "xtest_chain_replace.b"}, Owner: "TRUE",
	}}}}); err != nil {
		t.Fatal(err)
	}
	position := slices.IndexFunc(ChainOwners(), func(c ChainOwner) bool { return c.Decl.Kind == "xtest_kr" })
	// a 挪到另一个类别：先把它从原来的那一段里拿掉
	if err := RegisterChainOwners(owner, []domain.ChainOwnerDecl{
		{Kind: "xtest_kr", Rules: []domain.ChainOwnerRule{{Events: []string{"xtest_chain_replace.b"}}}},
		{Kind: "xtest_kr2", Rules: []domain.ChainOwnerRule{{Events: []string{"xtest_chain_replace.a"}}}},
	}); err != nil {
		t.Fatal(err)
	}
	owners := ChainOwners()
	if got := slices.IndexFunc(owners, func(c ChainOwner) bool { return c.Decl.Kind == "xtest_kr" }); got != position {
		t.Errorf("再次登记之后类别的位置从 %d 变成了 %d", position, got)
	}
	i := slices.IndexFunc(owners, func(c ChainOwner) bool { return c.Decl.Kind == "xtest_kr" })
	if got := owners[i].Decl.Rules[0].Events; !slices.Equal(got, []string{"xtest_chain_replace.b"}) {
		t.Errorf("再次登记之后类别 xtest_kr 的事件名是 %v", got)
	}
}

func ruleOf(events ...string) []domain.ChainOwnerRule {
	return []domain.ChainOwnerRule{{Events: events}}
}
