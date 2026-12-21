package api

// /result 请求体里的 source 对象（Runner 协议 1.2）。工位在结果上报里说明这个任务的源码实际上是怎么取的；内核校验它、
// 把它随结果记进审计（reportResult）。要不要让工位直接向托管平台取源码、取法有哪几种，由 CI 功能包决定——认领应答里的
// source 是它经认领之后的补充（ClaimSupplement.Tail）给出的；这里只认协议里写定的取值（domain 包）。

import (
	"encoding/json"
	"regexp"
	"strconv"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// resultSource：/result 请求体里可选的 source 对象（协议 1.2）——这个任务的源码实际上是怎么取的。校验后的请求体
// 里没有这个键，所以从校验之前的请求体里取（同工位登记时的 protocol_version）。没给、或给了 null → nil。
//
// 取值范围按协议 1.2 校验，不合规回 422：mode 是 direct / relay；method 是 archive / git / control；fallback
// 必须是布尔值；archive_sha256（可选）是 64 位十六进制；archive_bytes（可选）是不小于 0 的整数；error（可选）
// 是不超过 200 个字符的字符串。对象里不认识的键不看（留给以后的版本）。
func resultSource(raw *py.OD) (*py.OD, error) {
	if raw == nil {
		return nil, nil
	}
	value, _ := raw.Get("source")
	if value == nil {
		return nil, nil
	}
	source, ok := value.(*py.OD)
	if !ok {
		return nil, domain.Validation("source 必须是对象")
	}
	bad := func(msg string) error { return domain.Validation("source." + msg) }

	mode, _ := source.Get("mode")
	if mode != domain.SourceModeDirect && mode != domain.SourceModeRelay {
		return nil, bad("mode 只能是 direct 或 relay")
	}
	method, _ := source.Get("method")
	if method != domain.SourceMethodArchive && method != domain.SourceMethodGit && method != domain.SourceMethodControl {
		return nil, bad("method 只能是 archive、git 或 control")
	}
	fallback, given := source.Get("fallback")
	fallbackBool, isBool := fallback.(bool)
	if !given || !isBool {
		return nil, bad("fallback 必须是布尔值")
	}
	out := py.NewOD("mode", mode, "method", method, "fallback", fallbackBool)

	if v, given := source.Get("archive_sha256"); given && v != nil {
		sum, isText := v.(string)
		if !isText || !sha256Hex.MatchString(sum) {
			return nil, bad("archive_sha256 必须是 64 位十六进制")
		}
		out.Set("archive_sha256", sum)
	}
	if v, given := source.Get("archive_bytes"); given && v != nil {
		// 只认 JSON 的整数字面量（同 rules.intLiteral）：1.5、1e3、带引号的 "5"、布尔值都不行
		number, isNumber := v.(json.Number)
		n, isInteger := int64(0), false
		if isNumber && !py.IsFloatLiteral(number.String()) {
			var err error
			if n, err = strconv.ParseInt(number.String(), 10, 64); err == nil {
				isInteger = true
			}
		}
		if !isInteger || n < 0 {
			return nil, bad("archive_bytes 必须是不小于 0 的整数")
		}
		out.Set("archive_bytes", n)
	}
	if v, given := source.Get("error"); given && v != nil {
		reason, isText := v.(string)
		if !isText || len([]rune(reason)) > resultSourceErrorMax {
			return nil, bad("error 必须是不超过 200 个字符的字符串")
		}
		out.Set("error", reason)
	}
	return out, nil
}

// sha256Hex：/result 的 source.archive_sha256——64 位十六进制。
var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// resultSourceErrorMax：source.error 的长度上限（协议 1.2：至多 200 个字符）。
const resultSourceErrorMax = 200
