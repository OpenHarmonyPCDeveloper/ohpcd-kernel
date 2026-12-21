package repos

// 每个仓库自己的平台访问令牌（ADR-009）——不碰数据库的部分：入参、校验与对外应答的形状。存取在 forge_token_pg.go。
//
// 接入仓库的人填写自己那个仓库在托管平台（AtomGit）上的访问令牌，平台按仓库加密保存，接入层处理这个仓库的
// 请求时按仓库来取（ForgeTokenForIngress）。明文只在收到的那一刻与交给接入层的那一刻存在：这里对外的应答里
// 只有「有没有设置、什么时候、谁设置的」，审计载荷里也不放令牌。

import (
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// MaxForgeTokenChars：访问令牌按字符数计的上限。平台的个人访问令牌是一串定长的字母数字，这里留足余量，
// 平台换了格式也不用改。
const MaxForgeTokenChars = 256

// forgeTokenValue：请求里的令牌 → 规范之后的值（去掉首尾空白）。没给（不是字符串，或全是空白）→ ("", nil)，
// 算不算错由调用方定（设置类接口必填）。
//
// 给了就要求：1–256 个字符，中间不能有空白或控制字符。令牌是一整串；带着空白或换行的值拼进请求头会被平台拒掉，
// 不会是一枚能用的令牌。
func forgeTokenValue(v any) (string, error) {
	s, _ := v.(string)
	s = py.Strip(s)
	if s == "" {
		return "", nil
	}
	if utf8.RuneCountInString(s) > MaxForgeTokenChars {
		return "", domain.Validation(fmt.Sprintf("forge_token 太长（最多 %d 个字符）", MaxForgeTokenChars))
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", domain.Validation("forge_token 不能含空白或控制字符")
		}
	}
	return s, nil
}

// forgeTokenDict：某个仓库的访问令牌现在的状态。令牌本身不在这里；can_manage 是查看的人能不能替换或删除
// （有 secrets 权限的成员与平台管理员）。
func forgeTokenDict(repoID string, set bool, updatedAt *time.Time, updatedBy *string, canManage bool) *py.OD {
	return py.NewOD(
		"repo_id", repoID,
		"forge_token_set", set,
		"updated_at", iso(updatedAt),
		"updated_by", textValue(updatedBy),
		"can_manage", canManage,
	)
}
