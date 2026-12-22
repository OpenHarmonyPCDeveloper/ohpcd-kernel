package control

// 密钥配置项的打码与启动时的核对（设计文档 docs/server-split.md 第 6.1、7.2、7.3 节）。
//
// 哪些配置项的值是密钥有两个来源：内核自己的那几项（kernelSecretEnvs），与功能包登记的声明里标了「是密钥」的
// （domain.ConfigDecl.Sensitive）。打码与核对都按这两个来源来：
//
//   - MaskConfig：把一个配置项的值写进文字之前先过这里。启动摘要里属于功能包的项由内核在拼接时打码（app.SummaryItem 的 Env）。
//   - CheckMasked：进程启动时核对——每一个值是密钥的配置项，只要设置了，它的值就不能出现在启动摘要与启动告警里。
//
// 内核自己的配置回显（Settings.String）是逐项手写打码的；CheckMasked 同样核对它，以后新增的密钥项忘了打码时进程不启动。

import (
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// MaskedValue：打码后写在原值位置的文字。
const MaskedValue = "***"

// maskSearchRunes：核对时找的值至少要有这么多字符（见 CheckMasked）。
const maskSearchRunes = 8

// kernelSecretEnvs：内核自己读的、值是密钥的配置项，按核对时报错的先后。连接串与服务令牌表整项按密钥对待：回显整项的
// 值时换成星号，核对时找的是其中的口令、每一枚令牌（见 secretParts）。
var kernelSecretEnvs = []string{
	EnvPrefix + "JWT_SECRET",
	EnvPrefix + "CREDENTIAL_ENCRYPTION_KEY",
	EnvPrefix + "INTERNAL_TOKEN",
	EnvPrefix + "PORTAL_JWT_SECRET",
	EnvPrefix + "SERVICE_TOKENS",
	EnvPrefix + "DB_URL",
}

// SecretConfig：这个配置项的值是不是密钥——内核自己的密钥项，或功能包登记为密钥的项（domain.ConfigDecl.Sensitive）。
func SecretConfig(env string) bool {
	if slices.Contains(kernelSecretEnvs, env) {
		return true
	}
	decl, ok := domain.ConfigDeclOf(env)
	return ok && decl.Sensitive
}

// MaskConfig：把一个配置项的值写进摘要、日志之前先过这里：值是密钥的配置项换成 MaskedValue，其余原样。空值原样返回
// （没有值可藏）。env 为空时不打码——不知道这段文字取自哪个配置项，由 CheckMasked 在启动时兜底。
func MaskConfig(env, value string) string {
	if value == "" || env == "" || !SecretConfig(env) {
		return value
	}
	return MaskedValue
}

// CheckMasked：进程启动时的核对。text 是一段要打印或写进日志的配置文字（启动摘要、启动告警），where 说明它是哪一段
// （写进报错）。每一个值是密钥的配置项，只要设置了，它的值就不能出现在 text 里——出现了就返回 *ConfigError，
// 每一条只写配置项的名字，不写值。lookup 读配置项现在的值（nil 时用 Lookup：进程环境变量，其次当前目录的 .env 文件）。
// 没有问题返回 nil。
//
// 拆开核对的部分：服务令牌表里的每一枚令牌、连接串里的口令（按写在连接串里的原样找，百分号编码过的再按解码后的形式
// 找一遍）。连接串按打码后的样子出现（口令换成星号，redactURL）不算：找口令之前先把这样的连接串从文字里去掉，
// 口令恰好与用户名、主机名相同时才不会误报。
//
// 少于 maskSearchRunes 个字符的值不找：这么短的片段在正常的文字里也会出现（一位数字、一个单词），找到了说明不了问题。
// 内核自己的密钥在读取配置时就不允许这么短（MinSecretEntropyBytes）；功能包声明的密钥够不够长由功能包自己的校验管。
func CheckMasked(where, text string, lookup func(string) (string, bool)) error {
	if lookup == nil {
		lookup = Lookup()
	}
	var problems []string
	for _, env := range secretEnvs() {
		raw, ok := lookup(env)
		if !ok {
			continue
		}
		if env == EnvPrefix+"DB_URL" {
			text = strings.ReplaceAll(text, redactURL(raw), "")
		}
		for _, part := range secretParts(env, raw) {
			if shown(text, part) {
				problems = append(problems, where+"里出现了密钥配置项 "+env+" 的值（没有打码）：打印配置项的值时用 control.MaskConfig，"+
					"启动摘要里的项（app.SummaryItem）写上它取值的 Env")
				break
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return &ConfigError{Errors: problems}
}

// secretEnvs：值是密钥的配置项的名字——内核自己的在前（kernelSecretEnvs 的先后），功能包登记为密钥的在后（登记的先后）。
func secretEnvs() []string {
	envs := slices.Clone(kernelSecretEnvs)
	for _, d := range domain.FeatureConfigs() {
		if d.Sensitive {
			envs = append(envs, d.Env)
		}
	}
	return envs
}

// secretParts：一个密钥配置项的值里要找的几段。一般的项找整项的值；服务令牌表找每一枚令牌（表写得不合规时找整项的原值）；
// 连接串找其中的口令。
func secretParts(env, raw string) []string {
	switch env {
	case EnvPrefix + "SERVICE_TOKENS":
		entries, err := parseServiceTokens(raw)
		if err != nil {
			return []string{raw}
		}
		parts := make([]string, 0, len(entries))
		for _, e := range entries {
			parts = append(parts, e.Token)
		}
		return parts
	case EnvPrefix + "DB_URL":
		return dsnPasswords(raw)
	default:
		return []string{raw}
	}
}

// shown：value（去掉首尾空白后）够长，并且出现在 text 里。
func shown(text, value string) bool {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) < maskSearchRunes {
		return false
	}
	return strings.Contains(text, value)
}

// dsnPasswords：连接串里写的口令——`postgresql://用户:口令@主机/库` 里的「口令」；写了百分号编码的，再给出解码后的形式
// （按路径部分的规矩解码：加号还是加号）。没有口令（没写、或用户后面没有冒号）时没有。
func dsnPasswords(raw string) []string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return nil
	}
	rest := raw[schemeEnd+3:]
	authority := rest
	if cut := strings.IndexAny(rest, "/?"); cut >= 0 {
		authority = rest[:cut]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return nil
	}
	userinfo := authority[:at]
	colon := strings.IndexByte(userinfo, ':')
	if colon < 0 {
		return nil
	}
	written := userinfo[colon+1:]
	if written == "" {
		return nil
	}
	out := []string{written}
	if decoded, err := url.PathUnescape(written); err == nil && decoded != written {
		out = append(out, decoded)
	}
	return out
}
