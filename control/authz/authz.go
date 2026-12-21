// Package authz 是「仓库里的角色能做什么」的唯一一处判定（ADR-008 的 D2）。
//
// 一个用户在一个仓库里有一个角色（owner 负责人 / maintainer 维护者 / reader 只读成员，记在库里的
// repo_members 表上），角色对应一组权限。这里只回答「某个角色有没有某项权限」；「某个用户在这个仓库里
// 是什么角色」永远由调用方从库里读出来再问这里（repos.RoleOf），不进 Casbin 的策略——所以改了成员之后
// 不存在「判定还没刷新」的窗口。
//
// 角色到权限的对应写成 Casbin（Apache 孵化项目，Apache-2.0）的策略，角色之间逐级继承：负责人继承维护者，
// 维护者继承只读成员。模型与策略都是下面的字符串常量，编在程序里：不读文件、不联网、不配适配器，进程启动后
// 策略不再变化（所以这一个判定器可以被多个请求同时用）。
//
// 五项权限（与 ADR-008 的表一致）：
//
//	read     看仓库、构建记录、作业与日志、待审查的部署、本仓库可用的工位（脱敏）、成员名单
//	operate  触发、取消、重跑构建；启用 / 停用工作流；管理环境与环境的审查人
//	secrets  新建、替换、删除仓库的密钥与变量；生成、吊销 Webhook 密钥
//	members  添加成员、改成员的角色、移除成员
//	admin    续期；签发本仓库用的一次性登记票据；设置本仓库是否对外展示
//
// 认不出来的角色或权限一律拒绝：策略里没有的（角色、权限）二元组匹配不上任何一行，判定自然为假。
package authz

import (
	"fmt"
	"strings"

	"github.com/casbin/casbin/v3"
	"github.com/casbin/casbin/v3/model"
)

// Role：仓库成员的角色（repo_members.role 的取值）。
type Role string

// 三种角色。名单的顺序是「权限从少到多」，权限清单按这个顺序排。
const (
	RoleReader     Role = "reader"
	RoleMaintainer Role = "maintainer"
	RoleOwner      Role = "owner"
)

// Permission：仓库里的一项权限。
type Permission string

// 五项权限。名单的顺序是对外展示的顺序（GET /v1/me 的 permissions、403 的 required_permission）。
const (
	PermRead    Permission = "read"
	PermOperate Permission = "operate"
	PermSecrets Permission = "secrets"
	PermMembers Permission = "members"
	PermAdmin   Permission = "admin"
)

// Roles：全部角色，权限从少到多。
func Roles() []Role { return []Role{RoleReader, RoleMaintainer, RoleOwner} }

// AllPermissions：全部权限，按展示的顺序。
func AllPermissions() []Permission {
	return []Permission{PermRead, PermOperate, PermSecrets, PermMembers, PermAdmin}
}

// ValidRole：是不是三种角色之一（区分大小写——库里的 role 列与请求体里的 role 都按原样比较）。
func ValidRole(role Role) bool { return containsRole(Roles(), role) }

// ValidPermission：是不是五项权限之一。
func ValidPermission(perm Permission) bool { return containsPerm(AllPermissions(), perm) }

// modelText：Casbin 的模型。一次判定只有两个量：角色（sub）与权限（perm）。
//
//	g(r.sub, p.sub)   请求的角色是不是策略这一行的角色，或者沿 g 继承自它（负责人 → 维护者 → 只读成员）
//	r.perm == p.perm  要的权限与这一行给的权限相同
//
// 没有 deny、没有域（一个用户在一个仓库里只有一个角色，仓库这一维由调用方从库里取角色时已经限定）。
const modelText = `
[request_definition]
r = sub, perm

[policy_definition]
p = sub, perm

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && r.perm == p.perm
`

// policyText：Casbin 的策略（每行一条：p = 角色 → 权限，g = 角色继承）。
//
// 策略只写「这个角色比下一级多出来的权限」，其余靠继承：
//
//	p, reader, read              只读成员：能看
//	p, maintainer, operate       维护者：能动手（在只读成员之上）
//	p, maintainer, secrets
//	p, owner, members            负责人：管人、管仓库（在维护者之上）
//	p, owner, admin
//	g, maintainer, reader        维护者继承只读成员
//	g, owner, maintainer         负责人继承维护者
//
// 改这里就是改权限：单测（authz_test.go）把 ADR-008 的那张表整张钉住了，删掉或改错任何一行都会有测试失败。
// 两处自定的收紧（比 GitHub 紧）也在这里：Webhook 密钥算在 secrets 里（只有负责人与维护者能动）；
// 登记工位（签发票据）算在 admin 里（只有负责人能做）。
const policyText = `p, reader, read
p, maintainer, operate
p, maintainer, secrets
p, owner, members
p, owner, admin
g, maintainer, reader
g, owner, maintainer
`

// enforcer：进程里唯一的一个判定器，第一次用到时由下面的 newEnforcer 建好（之后只读）。
var enforcer = mustNewEnforcer()

// mustNewEnforcer：用编在程序里的模型与策略建判定器。建不起来只可能是代码写错了（模型或策略的文本不对），
// 单测就会拦下，所以这里直接 panic，不让带着一份坏策略的进程启动。
func mustNewEnforcer() *casbin.Enforcer {
	e, err := newEnforcer()
	if err != nil {
		panic(fmt.Sprintf("authz: 仓库角色的权限策略建不起来：%v", err))
	}
	return e
}

// newEnforcer：模型与策略都来自字符串；不挂适配器（没有文件、没有数据库）。
func newEnforcer() (*casbin.Enforcer, error) {
	grants, inherits, err := parsePolicy(policyText)
	if err != nil {
		return nil, err
	}
	return buildEnforcer(grants, inherits)
}

// buildEnforcer：按给定的策略建判定器。单独拿出来是为了单测能换一份策略（「去掉一行看哪一格变了」）。
func buildEnforcer(grants, inherits [][]string) (*casbin.Enforcer, error) {
	m, err := model.NewModelFromString(modelText)
	if err != nil {
		return nil, fmt.Errorf("模型：%w", err)
	}
	e, err := casbin.NewEnforcer(m)
	if err != nil {
		return nil, fmt.Errorf("判定器：%w", err)
	}
	// autoSave 是给「策略存在别处、改动要写回去」用的；这里的策略是常量，关掉它，免得将来有人挂上适配器时
	// 把内存里的策略写了回去。
	e.EnableAutoSave(false)
	if _, err := e.AddPolicies(grants); err != nil {
		return nil, fmt.Errorf("权限策略：%w", err)
	}
	// 继承行（g）要走 AddGroupingPolicies：它同时把角色链接建好（v3 里 g 不能当 p 加——AddNamedPolicies 只认 p）
	if _, err := e.AddGroupingPolicies(inherits); err != nil {
		return nil, fmt.Errorf("角色继承：%w", err)
	}
	return e, nil
}

// parsePolicy：策略文本 → 权限行（p）与继承行（g）。每行「p, 角色, 权限」或「g, 角色, 继承自的角色」，
// 逗号两侧的空白不算，空行与 # 开头的注释行不算；别的形状都是错。
func parsePolicy(text string) (grants, inherits [][]string, err error) {
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) != 3 {
			return nil, nil, fmt.Errorf("第 %d 行不是「p, 角色, 权限」或「g, 角色, 继承自的角色」：%q", i+1, line)
		}
		kind := strings.TrimSpace(parts[0])
		rule := []string{strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])}
		switch kind {
		case "p":
			grants = append(grants, rule)
		case "g":
			inherits = append(inherits, rule)
		default:
			return nil, nil, fmt.Errorf("第 %d 行的类型 %q 不认识（只有 p 与 g）", i+1, kind)
		}
	}
	return grants, inherits, nil
}

// Allowed：这个角色有没有这项权限（沿继承算：负责人有维护者与只读成员的全部权限）。
// 认不出来的角色或权限一律 false。
func Allowed(role Role, perm Permission) bool {
	if !ValidRole(role) || !ValidPermission(perm) {
		return false
	}
	ok, err := enforcer.Enforce(string(role), string(perm))
	if err != nil {
		// 策略是常量、参数都是名单里的值，走到这里只可能是程序内部出错；按拒绝处理，不放宽
		return false
	}
	return ok
}

// Permissions：这个角色有的全部权限，按展示的顺序；认不出来的角色是空列表。
// 给 GET /v1/me 用：门户按它决定显示哪些入口与按钮（控制面自己每一次请求仍然重新判定）。
func Permissions(role Role) []Permission {
	out := []Permission{}
	for _, perm := range AllPermissions() {
		if Allowed(role, perm) {
			out = append(out, perm)
		}
	}
	return out
}

// Inherits：role 是不是 ancestor 或者沿继承来自 ancestor（负责人继承维护者，维护者继承只读成员）。
// 认不出来的角色一律 false。
func Inherits(role, ancestor Role) bool {
	if !ValidRole(role) || !ValidRole(ancestor) {
		return false
	}
	roles, err := enforcer.GetImplicitRolesForUser(string(role))
	if err != nil {
		return false
	}
	for _, one := range roles {
		if one == string(ancestor) {
			return true
		}
	}
	return role == ancestor
}

func containsRole(roles []Role, role Role) bool {
	for _, one := range roles {
		if one == role {
			return true
		}
	}
	return false
}

func containsPerm(perms []Permission, perm Permission) bool {
	for _, one := range perms {
		if one == perm {
			return true
		}
	}
	return false
}
