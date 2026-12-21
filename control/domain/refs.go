package domain

// git ref 名（分支 / 标签 / 提交号）的形状校验：纯函数，无 IO。
//
// 只回答「看着像不像一个 ref」，不判断它存不存在——那要问托管平台，是接入层的事。

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// MaxRefChars：ref 名的长度上限（字符数）。
const MaxRefChars = 200

// refForbidden：git 的 check-ref-format 明确不许出现在 ref 名里的字符（空格与控制字符另算）。
const refForbidden = "~^:?*[\\"

// RefProblem：ref 不像分支 / 标签 / 提交号时返回原因，没问题返回空串。
//
// 基本的长度与字符校验：1–200 字符；不含空白、控制字符和 git 不认的那几个字符；不含 `..`、`@{`；
// 不以 `-` 开头（命令行里会被当成选项）。中文等非 ASCII 字符是允许的（git 的 ref 名是任意字节）。
func RefProblem(ref string) string {
	if ref == "" {
		return "不能为空"
	}
	if py.Len(ref) > MaxRefChars {
		return fmt.Sprintf("过长（> %d 字符）", MaxRefChars)
	}
	if strings.HasPrefix(ref, "-") {
		return "不能以 - 开头"
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
		return "不能含 .. 或 @{"
	}
	for _, ch := range py.Runes(ref) {
		// ch < 32 已经盖住了 str.isspace() 比 White_Space 多认的 U+001C 到 U+001F，所以空白直接按 unicode.IsSpace
		// （即 White_Space）判
		if unicode.IsSpace(ch) || ch < 32 || ch == 127 || strings.ContainsRune(refForbidden, ch) {
			return "含不允许的字符 " + py.ReprStr(string(ch))
		}
	}
	if py.EncodeUTF8(ref) != nil {
		// JSON 里的孤立代理转义能解出编不成 UTF-8 的字符串：在拼请求之前就挡下，免得出站时才炸
		return "不是合法的 Unicode 文本"
	}
	return ""
}

// RefProblemf：`f"ref {ref_problem(ref)}"`——路由层报 422 时的文案（ref 可以为 nil：没给就是没有问题）。
func RefProblemf(ref *string) string {
	if ref == nil {
		return ""
	}
	if problem := RefProblem(*ref); problem != "" {
		return "ref " + problem
	}
	return ""
}
