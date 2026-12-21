package audit

// 审计事件名的登记（events.go 的登记表）。这里不连库，也不引用功能包的登记内容（引用它会成环），
// 所以用一个测试用的功能包名。

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

const eventsTestOwner = "xtest_events"

// 登记之后名字被认、归属对；EventTypes 给的是副本，改它改不到登记表；「只供程序使用」随登记的内容给出。
func TestRegisterEventTypes_MakesNamesKnown(t *testing.T) {
	decls := []domain.EventTypeDecl{
		{Name: "xtest_events.created"},
		{Name: "xtest_events.program_only", ProgramOnly: true},
	}
	if KnownEventType("xtest_events.created") {
		t.Fatal("登记之前名字不该被认")
	}
	if err := RegisterEventTypes(eventsTestOwner, decls); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	for _, d := range decls {
		if !KnownEventType(d.Name) {
			t.Errorf("登记之后 %s 应当被认", d.Name)
		}
		if got := EventOwner(d.Name); got != eventsTestOwner {
			t.Errorf("%s 的归属是 %q，应为 %q", d.Name, got, eventsTestOwner)
		}
	}
	if !EventTypes()["xtest_events.created"] {
		t.Error("EventTypes 里没有登记的名字")
	}
	delete(EventTypes(), TaskCreated)
	if !KnownEventType(TaskCreated) {
		t.Error("EventTypes 给的应是副本，改它不该改到登记表")
	}
	if got := EventOwner("xtest_events.nobody"); got != "" {
		t.Errorf("没有登记的名字的归属是 %q，应为空", got)
	}
	if got := EventOwner(TaskCreated); got != "kernel" {
		t.Errorf("内核自己的事件名的归属是 %q，应为 kernel", got)
	}
	found := false
	for _, d := range EventDeclarations() {
		if d.Name == "xtest_events.program_only" {
			found = true
			if d.Owner != eventsTestOwner || !d.ProgramOnly {
				t.Errorf("登记的内容是 %+v，应为功能包 %s、只供程序使用", d, eventsTestOwner)
			}
		}
	}
	if !found {
		t.Error("EventDeclarations 里没有登记的名字")
	}
	// 同一个功能包、同样的内容再登记一次不算错
	if err := RegisterEventTypes(eventsTestOwner, decls); err != nil {
		t.Errorf("重复登记失败：%v", err)
	}
}

// 登记错误：没有给功能包的名字、名字的写法不合规、把同一个名字登记两次、登记内核的名字、登记别的功能包的名字。
// 一次登记里有不合规的名字时，这一次里合规的那些也不登记。
func TestRegisterEventTypes_RejectsBadDeclarations(t *testing.T) {
	long := strings.Repeat("a", 65)
	for _, tc := range []struct {
		owner string
		decls []domain.EventTypeDecl
		want  []string
	}{
		{"", []domain.EventTypeDecl{{Name: "xtest_events.a"}}, []string{"功能包"}},
		{eventsTestOwner, []domain.EventTypeDecl{{Name: ""}}, []string{eventsTestOwner, "写法"}},
		{eventsTestOwner, []domain.EventTypeDecl{{Name: "Bad-Name"}}, []string{"写法"}},
		{eventsTestOwner, []domain.EventTypeDecl{{Name: "1abc"}}, []string{"写法"}},
		{eventsTestOwner, []domain.EventTypeDecl{{Name: long}}, []string{"写法"}},
		{eventsTestOwner, []domain.EventTypeDecl{{Name: "xtest_events.a"}, {Name: "xtest_events.a"}}, []string{"两次"}},
		{eventsTestOwner, []domain.EventTypeDecl{{Name: TaskCreated}}, []string{eventsTestOwner, "内核"}},
		{eventsTestOwner, []domain.EventTypeDecl{{Name: AnchorCreated}}, []string{eventsTestOwner, AnchorCreated, "内核"}},
		{"xtest_other", []domain.EventTypeDecl{{Name: TaskCancelled}}, []string{"xtest_other", "内核"}},
	} {
		err := RegisterEventTypes(tc.owner, tc.decls)
		if err == nil {
			t.Errorf("登记 %v（功能包 %q）应报错", tc.decls, tc.owner)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("登记 %v 的错误 %q 里没有 %q", tc.decls, err, want)
			}
		}
	}
}

// 别的功能包不能再登记已经有人登记的名字，错误里写明两边的功能包；一次登记里有这样的名字时整次都不登记。
func TestRegisterEventTypes_RejectsOtherOwnersAndAppliesAllOrNothing(t *testing.T) {
	if err := RegisterEventTypes(eventsTestOwner, []domain.EventTypeDecl{{Name: "xtest_events.taken"}}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	err := RegisterEventTypes("xtest_other", []domain.EventTypeDecl{{Name: "xtest_events.fresh"}, {Name: "xtest_events.taken"}})
	if err == nil {
		t.Fatal("别的功能包登记已有人登记的名字应报错")
	}
	for _, want := range []string{"xtest_other", eventsTestOwner, "xtest_events.taken"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("错误 %q 里没有 %q", err, want)
		}
	}
	if KnownEventType("xtest_events.fresh") {
		t.Error("一次登记里有不合规的名字时，同一次里合规的名字也不该登记")
	}
	if got := EventOwner("xtest_events.taken"); got != eventsTestOwner {
		t.Errorf("xtest_events.taken 的归属被改成了 %q", got)
	}
}

// 内核自己的事件名：events.go 里的每个常量都在登记表里（漏了一个，发出它的代码写审计时就会被拒），登记表里没有
// 别的名字；名字都合规；按设计去掉的两个不在其中。这项核对要读源码，测试的程序不是在源码目录里运行时跳过。
func TestKernelEventTypes_MatchTheConstants(t *testing.T) {
	raw, err := os.ReadFile("events.go")
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("运行目录里没有源码（events.go），这项核对只在源码目录里做")
		}
		t.Fatalf("读 events.go：%v", err)
	}
	constants := map[string]bool{}
	for _, m := range kernelConstant.FindAllStringSubmatch(string(raw), -1) {
		constants[m[2]] = true
	}
	if len(constants) < 50 {
		t.Fatalf("从 events.go 里只认出 %d 个事件名常量，认法失效了", len(constants))
	}
	for name := range constants {
		if !kernelEventTypes[name] {
			t.Errorf("events.go 里的常量 %s 不在登记表里", name)
		}
	}
	for name := range kernelEventTypes {
		if !constants[name] {
			t.Errorf("登记表里的 %s 在 events.go 里没有常量", name)
		}
		if !eventNamePattern.MatchString(name) {
			t.Errorf("内核的事件名 %s 不是合规的写法", name)
		}
	}
	for name := range GoOnlyEventTypes {
		if !kernelEventTypes[name] {
			t.Errorf("GoOnlyEventTypes 里的 %s 不是内核的事件名", name)
		}
	}
	for name := range droppedEventTypes {
		if kernelEventTypes[name] {
			t.Errorf("%s 按设计去掉了，不该在内核的事件名里", name)
		}
	}
}

// kernelConstant：events.go 里一个事件名常量的定义（名字与值）。
var kernelConstant = regexp.MustCompile(`(?m)^\s*(\w+)\s*=\s*"([a-z][a-z0-9_.]*)"\s*$`)
