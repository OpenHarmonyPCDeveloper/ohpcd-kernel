package authz

// 角色与权限的判定：整张「角色 × 权限」的表钉在这里（ADR-008 D2 的那张表）。策略（policyText）里的每一行
// 都让这张表里的某一格成立，所以删掉或改错任何一行，这里都会有一格对不上——改策略的人先在这里看到失败。
// 这一组不连库、不起进程：判定只读编在程序里的常量。

import (
	"reflect"
	"testing"

	"github.com/casbin/casbin/v3"
)

// grant：表里的一格——某个角色对某项权限应当是允许还是拒绝。
type grant struct {
	role Role
	perm Permission
	want bool
}

// matrix：ADR-008 的表，按角色逐行列出（每个角色 × 每项权限各一格，允许的与拒绝的都列出来）。
func matrix() []grant {
	allowed := map[Permission]map[Role]bool{
		PermRead:    {RoleOwner: true, RoleMaintainer: true, RoleReader: true},
		PermOperate: {RoleOwner: true, RoleMaintainer: true},
		PermSecrets: {RoleOwner: true, RoleMaintainer: true},
		PermMembers: {RoleOwner: true},
		PermAdmin:   {RoleOwner: true},
	}
	var out []grant
	for _, role := range Roles() {
		for _, perm := range AllPermissions() {
			out = append(out, grant{role, perm, allowed[perm][role]})
		}
	}
	return out
}

// TestAllowed_FollowsTheTable：三个角色 × 五项权限，判定与 ADR-008 的表逐格相同（允许的与拒绝的都查）。
func TestAllowed_FollowsTheTable(t *testing.T) {
	for _, g := range matrix() {
		if got := Allowed(g.role, g.perm); got != g.want {
			t.Errorf("Allowed(%s, %s) = %v，应为 %v", g.role, g.perm, got, g.want)
		}
	}
}

// TestAllowed_InheritsThroughEveryLevel：继承逐级传到底——三个角色都能看（只读成员的 read）；
// 维护者拿不到负责人的 members / admin，只读成员只有 read（上一级的权限不会被下一级继承到，继承也不能反过来）。
func TestAllowed_InheritsThroughEveryLevel(t *testing.T) {
	for _, role := range Roles() {
		if !Allowed(role, PermRead) {
			t.Errorf("%s 应当能看（read）", role)
		}
	}
	for _, perm := range []Permission{PermMembers, PermAdmin} {
		if Allowed(RoleMaintainer, perm) || Allowed(RoleReader, perm) {
			t.Errorf("维护者与只读成员不应当有 %s", perm)
		}
	}
	for _, perm := range []Permission{PermOperate, PermSecrets} {
		if Allowed(RoleReader, perm) {
			t.Errorf("只读成员不应当有 %s", perm)
		}
	}
	chain := [][2]Role{
		{RoleOwner, RoleReader}, {RoleOwner, RoleMaintainer}, {RoleMaintainer, RoleReader},
		{RoleOwner, RoleOwner}, {RoleMaintainer, RoleMaintainer}, {RoleReader, RoleReader},
	}
	for _, p := range chain {
		if !Inherits(p[0], p[1]) {
			t.Errorf("%s 应当继承 %s", p[0], p[1])
		}
	}
	for _, p := range [][2]Role{{RoleReader, RoleMaintainer}, {RoleReader, RoleOwner}, {RoleMaintainer, RoleOwner}} {
		if Inherits(p[0], p[1]) {
			t.Errorf("%s 不应当继承 %s", p[0], p[1])
		}
	}
}

// TestAllowed_UnknownRoleOrPermission：认不出来的角色或权限一律拒绝，不报错、不放宽——包括空串、大小写不同的
// 写法、策略里根本没有的名字（平台管理员、审批人都不是仓库角色）。
func TestAllowed_UnknownRoleOrPermission(t *testing.T) {
	for _, c := range []struct {
		role Role
		perm Permission
	}{
		{"", PermRead},
		{"Owner", PermRead},
		{"admin", PermRead},
		{"approver", PermRead},
		{"nobody", PermAdmin},
		{RoleOwner, ""},
		{RoleOwner, "Read"},
		{RoleOwner, "write"},
		{RoleOwner, "secrets,admin"},
		{"", ""},
	} {
		if Allowed(c.role, c.perm) {
			t.Errorf("Allowed(%q, %q) 应当是 false", c.role, c.perm)
		}
	}
	if ValidRole("owner ") || ValidPermission(" admin") {
		t.Error("带空白的名字不算名单里的值")
	}
	if len(Permissions("guest")) != 0 || len(Permissions("")) != 0 {
		t.Error("认不出来的角色没有权限")
	}
	if Inherits("guest", RoleReader) || Inherits(RoleOwner, "reader ") {
		t.Error("认不出来的角色没有继承关系")
	}
}

// TestPermissions_OrderAndContent：每个角色的权限清单——内容与顺序都钉住（GET /v1/me 原样给出）。
func TestPermissions_OrderAndContent(t *testing.T) {
	want := map[Role][]Permission{
		RoleReader:     {PermRead},
		RoleMaintainer: {PermRead, PermOperate, PermSecrets},
		RoleOwner:      {PermRead, PermOperate, PermSecrets, PermMembers, PermAdmin},
	}
	for _, role := range Roles() {
		if got := Permissions(role); !reflect.DeepEqual(got, want[role]) {
			t.Errorf("Permissions(%s) = %v，应为 %v", role, got, want[role])
		}
	}
}

// TestPolicyText_OnlyKnownNames：策略文本里的每个角色、每项权限都是名单里的值——写错的拼写不会被静默忽略
// （Casbin 只是把一行加进去，永远匹配不上）。继承关系只允许那两条。
func TestPolicyText_OnlyKnownNames(t *testing.T) {
	grants, inherits, err := parsePolicy(policyText)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) == 0 || len(inherits) == 0 {
		t.Fatal("策略文本里没有权限行或继承行")
	}
	for _, g := range grants {
		if !ValidRole(Role(g[0])) || !ValidPermission(Permission(g[1])) {
			t.Errorf("权限行 %v 里有名单之外的名字", g)
		}
	}
	for _, g := range inherits {
		if !ValidRole(Role(g[0])) || !ValidRole(Role(g[1])) {
			t.Errorf("继承行 %v 里有名单之外的名字", g)
		}
	}
	if !reflect.DeepEqual(inherits, [][]string{{"maintainer", "reader"}, {"owner", "maintainer"}}) {
		t.Errorf("继承关系应当只有 维护者→只读成员、负责人→维护者 两条，得到 %v", inherits)
	}
}

// TestPolicyText_EveryLineMatters：策略里的每一行都有用处——去掉它，表里至少有一格从「允许」变成「拒绝」。
// 这就是「改坏一行策略，一定有测试失败」的保证：少给一项权限会在这里报出来，多给一项由
// TestAllowed_FollowsTheTable 报出来。
func TestPolicyText_EveryLineMatters(t *testing.T) {
	grants, inherits, err := parsePolicy(policyText)
	if err != nil {
		t.Fatal(err)
	}
	allowedCells := func(e *casbin.Enforcer) int {
		n := 0
		for _, g := range matrix() {
			if ok, err := e.Enforce(string(g.role), string(g.perm)); err == nil && ok {
				n++
			}
		}
		return n
	}
	full := enforcerWith(t, grants, inherits)
	base := allowedCells(full)
	if base != 9 { // 3 个 read + 2 个 operate + 2 个 secrets + 1 个 members + 1 个 admin
		t.Fatalf("整张表里允许的格子应当是 9 个，得到 %d", base)
	}
	for i := range grants {
		rest := append(append([][]string{}, grants[:i]...), grants[i+1:]...)
		if got := allowedCells(enforcerWith(t, rest, inherits)); got >= base {
			t.Errorf("去掉权限行 %v 之后允许的格子没有减少（%d 行里第 %d 行没有作用）", grants[i], len(grants), i+1)
		}
	}
	for i := range inherits {
		rest := append(append([][]string{}, inherits[:i]...), inherits[i+1:]...)
		if got := allowedCells(enforcerWith(t, grants, rest)); got >= base {
			t.Errorf("去掉继承行 %v 之后允许的格子没有减少（%d 行里第 %d 行没有作用）", inherits[i], len(inherits), i+1)
		}
	}
}

// TestParsePolicy_RejectsMalformedLines：策略文本的形状不对时建不起判定器（空格、空行、注释可以）。
func TestParsePolicy_RejectsMalformedLines(t *testing.T) {
	for _, bad := range []string{
		"p, reader",
		"p, reader, read, extra",
		"x, reader, read",
		"reader read",
	} {
		if _, _, err := parsePolicy(bad); err == nil {
			t.Errorf("%q 应当报错", bad)
		}
	}
	grants, inherits, err := parsePolicy("# 注释\n\n  p , reader , read \ng,owner,maintainer\n")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(grants, [][]string{{"reader", "read"}}) || !reflect.DeepEqual(inherits, [][]string{{"owner", "maintainer"}}) {
		t.Errorf("空白与注释去掉之后应当只剩规则本身，得到 %v / %v", grants, inherits)
	}
}

// TestEnforcer_HasNoAdapter：进程里的判定器不挂适配器——策略不来自文件或数据库，也不会被写回去。
func TestEnforcer_HasNoAdapter(t *testing.T) {
	if enforcer.GetAdapter() != nil {
		t.Error("判定器不应当挂适配器")
	}
}

// enforcerWith：用给定的策略建一个判定器（测试里试「去掉一行」用）。
func enforcerWith(t *testing.T, grants, inherits [][]string) *casbin.Enforcer {
	t.Helper()
	e, err := buildEnforcer(grants, inherits)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
