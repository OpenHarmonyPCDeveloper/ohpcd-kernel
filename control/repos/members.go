// 仓库成员、角色与权限判定（ADR-008 的 D1–D4）。
//
// 一个仓库的访问按「成员 + 角色」判定：
//   - 身份：Membership——查看的这个用户在一个仓库里是管理员（viewer 为空：平台管理员 / 服务令牌，在所有仓库上
//     什么都能做）、申请人（永远是负责人 owner）、成员表里的某个角色，或者不是成员。
//   - 判定：repoFor 是唯一的入口。它先看仓库在不在、这个人是不是成员（不是成员按「对象不存在」回答，404，
//     文案与仓库真的不存在时一字不差——不透露仓库是否存在），再看角色够不够（不够 403，错误码
//     repository_role_insufficient，附上需要哪项权限）。角色到权限的对应不在这里，在 authz 包。
//   - 名单：ListMembers / AddMember / SetMemberRole / RemoveMember。能改名单的只有负责人与平台管理员。
//
// 被拒的两种情况（不是成员、角色不够）都在返回的错误上留一个标记（domain.Error.AuthzDenied）：接口层在这次
// 请求的事务回滚之后另开事务记一条 authz_denied 审计（谁、哪条路由、为什么）。服务层自己不记——被拒的请求
// 整个事务都要回滚，记在同一个事务里的审计行也会一起回滚。
//
// 事务边界由调用方负责：这里的函数只在传入的 tx 上执行语句、记审计，不 commit。
// 不连库的部分（类型、校验、错误）在 members.go，SQL 与连库的函数在 members_pg.go。

package repos

import (
	"fmt"
	"net/http"
	"time"
	"unicode"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 仓库成员相关的错误码（ADR-008）。
const (
	// CodeRoleInsufficient：是成员，但角色没有这项权限（403；error 对象里带 required_permission）。
	CodeRoleInsufficient = "repository_role_insufficient"
	// CodeMemberExists：要加的用户已经是成员（409）。
	CodeMemberExists = "member_exists"
	// CodeLastOwner：仓库里最后一个负责人不能被移除或降级（409）。
	CodeLastOwner = "last_owner"
	// CodeApplicantIsOwner：申请人永远是负责人，不能被移除，也不能改成别的角色（409）。
	CodeApplicantIsOwner = "applicant_is_owner"
	// CodeRepoNotPublic：仓库在托管平台上不是公开的（或识别不出来），不能设成对外展示（409）。
	CodeRepoNotPublic = "repository_not_public"
	// CodeNoUsableWorkerGroup：这个仓库没有可用的工位组，签不出登记票据（409）。
	CodeNoUsableWorkerGroup = "no_usable_worker_group"
)

// MaxMemberNameChars：成员用户名的长度上限（字符）。
const MaxMemberNameChars = 64

// Membership：一个查看者在一个仓库里的身份。
type Membership struct {
	// Role：在仓库成员表里的角色；不是成员时为空。
	Role authz.Role
	// Admin：平台管理员 / 服务令牌（viewer 为空）——不按仓库角色判，在所有仓库上什么都能做。
	Admin bool
	// Applicant：这个仓库的申请人。申请人永远是负责人，不论成员表里有没有他这一行。
	Applicant bool
}

// Member：是不是「自己人」——管理员、申请人，或成员表里有记录。不是成员的人看不到这个仓库。
func (m Membership) Member() bool {
	return m.Admin || m.Applicant || authz.ValidRole(m.Role)
}

// Can：有没有某项权限。管理员什么都能做；其余按角色查权限表（authz）。不是成员一律没有。
func (m Membership) Can(perm authz.Permission) bool {
	if !m.Member() {
		return false
	}
	return m.Admin || authz.Allowed(m.Role, perm)
}

// roleName：对外的角色名。管理员的仓库角色没有意义（不在成员表里），给空串；申请人按实际记录（负责人）。
func (m Membership) roleName() string {
	if m.Admin {
		return ""
	}
	if m.Applicant {
		return string(authz.RoleOwner)
	}
	return string(m.Role)
}

// Member：repo_members 的一行。
type Member struct {
	Username  string
	Role      authz.Role
	AddedBy   *string
	AddedAt   time.Time
	Applicant bool
}

// memberDict：一行成员的对外表示——{username, role, added_by, added_at, is_applicant}。
func memberDict(m *Member) *py.OD {
	return py.NewOD(
		"username", m.Username,
		"role", string(m.Role),
		"added_by", textValue(m.AddedBy),
		"added_at", isoformat(m.AddedAt),
		"is_applicant", m.Applicant,
	)
}

// ─────────────────────────────────────────────────────────────
// 错误
// ─────────────────────────────────────────────────────────────

// hiddenNotFound：不是这个仓库的成员——按「对象不存在」回答。文案与对象真的不存在时一字不差（调用方给的
// missing），只在错误上留鉴权拒绝的标记，供接口层记 authz_denied 审计。
func hiddenNotFound(missing, repoID string) *domain.Error {
	err := domain.NotFound(missing)
	err.AuthzDenied = &domain.AuthzDenial{Reason: domain.AuthzDeniedHidden, RepoID: repoID}
	return err
}

// RoleInsufficient：是成员，但角色没有这项权限（403）——仓库接入之外的模块（环境）判角色不够时用它，
// 口径与 repoFor 一致：同一个错误码、同样附上 required_permission、同样留鉴权拒绝的标记。
func RoleInsufficient(perm authz.Permission, repoID string) *domain.Error {
	return roleInsufficient(perm, repoID)
}

// roleInsufficient：是成员，但角色没有这项权限（403）。error 对象里带 required_permission。
func roleInsufficient(perm authz.Permission, repoID string) *domain.Error {
	err := domain.NewError(http.StatusForbidden, CodeRoleInsufficient,
		fmt.Sprintf("仓库里的角色权限不够：这项操作需要 %s 权限", perm))
	err.WithExtrasOD("required_permission", string(perm))
	err.AuthzDenied = &domain.AuthzDenial{
		Reason: domain.AuthzDeniedRole, RepoID: repoID, RequiredPermission: string(perm),
	}
	return err
}

// ─────────────────────────────────────────────────────────────
// 入参
// ─────────────────────────────────────────────────────────────

// MemberNameArg：成员的用户名——去掉首尾空白后 1–MaxMemberNameChars 个字符，中间不能有空白（登录名里
// 不会有空格；有空格的多半是把「张三 李四」当成一个名字填进来了）。用户名不分大小写地比较，这里不改大小写
// （界面照添加时的写法显示），比较用的小写一份由 SQL 写进 username_lower。
func MemberNameArg(value any, name string) (string, error) {
	text, ok := value.(string)
	if !ok {
		return "", domain.Validation(name + " 必须是字符串")
	}
	text = py.Strip(text)
	if text == "" || py.Len(text) > MaxMemberNameChars {
		return "", domain.Validation(fmt.Sprintf("%s 必须是 1–%d 个字符的用户名", name, MaxMemberNameChars))
	}
	for _, r := range text {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", domain.Validation(name + " 不能含空白或控制字符")
		}
	}
	return text, nil
}

// RoleArg：成员的角色——owner / maintainer / reader 之一（区分大小写，与库里的 role 列一致）。
func RoleArg(value any, name string) (authz.Role, error) {
	text, ok := value.(string)
	if !ok || !authz.ValidRole(authz.Role(text)) {
		return "", domain.Validation(name + " 必须是 ['owner', 'maintainer', 'reader'] 之一")
	}
	return authz.Role(text), nil
}

// lowerName：用户名的小写形式（路径上的用户名、成员的用户名都先经过它再去比）。
func lowerName(name string) string { return py.Lower(name) }

// PubliclyListed：仓库此刻对外展示的 SQL 条件（ADR-008 D5）：平台上是公开、没有被关掉，并且仓库处在可用的状态——
// 被停用（status = suspended）或已经到期（expires_at 已过）的仓库不对外展示，恢复或续期之后不用再改设置就自动恢复
// （与 repoStateSQL 判「停用」「到期」的写法相同）。alias 是 repositories 在这条语句里的别名（没有别名时给空串）。
func PubliclyListed(alias string) string {
	if alias != "" {
		alias += "."
	}
	return "(" + alias + "public_listing IS TRUE AND " + alias + "platform_public IS TRUE" +
		" AND " + alias + "status <> 'suspended'" +
		" AND (" + alias + "expires_at IS NULL OR " + alias + "expires_at > now()))"
}
