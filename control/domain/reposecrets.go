package domain

import (
	"fmt"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 仓库密钥（Actions 的 secrets 上下文）的几条纯规则。
// 调度（runs 包）、管理接口（repos 包）、凭证签发（credential 包）三处共用，所以放在 domain：三个包都引得到，
// 又不会互相绕成环。
//
// 仓库密钥存在租户凭证库（secrets 表）里，标签写成 repo:<仓库 id>:<密钥名>（PROTOCOL §3.10）：签发、换明文、
// 吊销、审计都走凭证库原有那一套，这里只管「名字合不合法」「标签怎么拼、怎么读」。
//
// 名字与大小的规则照 GitHub（文档「Secrets reference」）：名字只能用字母、数字、下划线，不能以数字开头，
// 不能以 GITHUB_ 开头；引用时不分大小写，库里一律按大写存；值最大 48 KB；每个仓库最多 100 个。

// RepoSecretPrefix：标签的前缀与分隔：Runner 的 protocol.ParseRepoSecretLabel 按同一个写法解析。
const RepoSecretPrefix = "repo:"

// RepoSecretMaxNameChars：标签总长受凭证标签上限（128 个字符）管：前缀 5 + 仓库 id 36 + 冒号 1 + 名字，名字留 64 够用。
const RepoSecretMaxNameChars = 64

// RepoSecretMaxValueBytes：值的上限，按 UTF-8 编码后的字节数算（同 GitHub 的 48 KB）。
const RepoSecretMaxValueBytes = 48 * 1024

// RepoSecretMaxPerRepo：每个仓库最多能存几个密钥。
const RepoSecretMaxPerRepo = 100

// RepoSecretNameProblem：密钥的名字哪里不对；能用返回空串。文案与 Python 版逐字相同。
// name 不是字符串（nil、数字……）按「没填」回答，同 Python 的 isinstance(name, str)。
func RepoSecretNameProblem(name any) string {
	text, ok := name.(string)
	if !ok || text == "" {
		return "请填写密钥的名字"
	}
	if py.Len(text) > RepoSecretMaxNameChars {
		return fmt.Sprintf("密钥的名字最长 %d 个字符", RepoSecretMaxNameChars)
	}
	if !repoSecretNameMatches(text) {
		if py.IsDigit(py.Runes(text)[0]) {
			return "密钥的名字不能以数字开头"
		}
		return "密钥的名字只能用字母、数字、下划线，并以字母或下划线开头"
	}
	if strings.HasPrefix(py.Upper(text), "GITHUB_") {
		return "密钥的名字不能以 GITHUB_ 开头"
	}
	return ""
}

// repoSecretNameMatches：正则 [A-Za-z_][A-Za-z0-9_]* 对整个名字的匹配（只认 ASCII，逐字节看就够）。
func repoSecretNameMatches(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
		case i > 0 && '0' <= c && c <= '9':
		default:
			return false
		}
	}
	return true
}

// RepoSecretValueProblem：密钥的值哪里不对；能用返回空串。文案与 Python 版逐字相同。
func RepoSecretValueProblem(value any) string {
	text, ok := value.(string)
	if !ok || text == "" {
		return "请填写密钥的值"
	}
	if py.EncodeUTF8(text) != nil {
		return "密钥的值不是合法的 Unicode 文本"
	}
	if len(text) > RepoSecretMaxValueBytes {
		return fmt.Sprintf("密钥的值最大 %d KB", RepoSecretMaxValueBytes/1024)
	}
	return ""
}

// RepoSecretStoredName：库里存的写法：一律大写（引用不分大小写）。调用前先用 RepoSecretNameProblem 校验过。
func RepoSecretStoredName(name string) string { return py.Upper(name) }

// RepoSecretLabel：仓库密钥在凭证库 / 任务 credentials_scope 里的标签。
func RepoSecretLabel(repoID, name string) string {
	return RepoSecretPrefix + repoID + ":" + RepoSecretStoredName(name)
}

// ParseRepoSecretLabel：标签 → (仓库 id, 密钥名)；不是仓库密钥的写法返回 false。
func ParseRepoSecretLabel(value string) (repoID, name string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(value, RepoSecretPrefix)
	if !hasPrefix {
		return "", "", false
	}
	repoID, name, hasSep := strings.Cut(rest, ":")
	if !hasSep || repoID == "" || name == "" || strings.Contains(name, ":") {
		return "", "", false
	}
	return repoID, name, true
}
