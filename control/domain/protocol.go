package domain

import "fmt"

// Runner 协议版本的折算。工位登记时的 protocol_version 与任务类型的 min_protocol_version
// 都是「主版本.次版本」的文本；库里只存次版本号（1.0 → 10，1.1 → 11），认领时比较「任务要求的不大于工位讲的」
// 就是比这个数。
//
// 两处接受的写法不一样：
//   - 任务类型的 min_protocol_version（ProtocolMinor / ProtocolMinorRequired）仍只认 1.0 与 1.1——任务的协议要求
//     到 1.1 为止，库里的 CHECK 也只列了这两个值；
//   - 工位登记时的 protocol_version（ProtocolWorkerMinor）另接受 1.2（源码直连：认领应答里可以带 source，
//     任务级接口 source-ticket）与 1.3（按任务的短期凭据）。别的写法一律不认——不猜（"1"、"1.10"、"v1.1" 都按
//     入参不合法回答）。
//
// 协议 1.2 与 1.3 是两条各自独立的线：讲 1.2 的工位认领时可以得到源码直连的指示，但任务级接口仍接受工位令牌；
// 讲 1.3 的工位按任务的短期凭据调任务级接口，认领时同样可以得到源码直连的指示（1.3 的工位按 1.2 的规矩读 source）。
const (
	Protocol10    = "1.0"
	Protocol11    = "1.1"
	Protocol12    = "1.2"
	Protocol13    = "1.3"
	ProtocolMin10 = 10
	ProtocolMin11 = 11
	ProtocolMin12 = 12
	ProtocolMin13 = 13
)

// 协议 1.2 的 source 对象里几个键的取值——认领应答里告诉工位「源码怎么取」的 source，与工位在 /result 里报回来的
// source。取值是工位协议的词汇，定义在内核：内核校验 /result 里的 source 并把它记进审计；要不要给 source、给哪一种
// 取法由 CI 功能包决定（sourcedirect 包），它用的也是这几个值。
const (
	SourceModeDirect = "direct" // mode：工位直接向托管平台取
	SourceModeRelay  = "relay"  // mode（只出现在 /result 的 source 里）：经控制面转发——包括直连失败后退回的
	SourceFallback   = "relay"  // fallback：直连取不到时退回控制面转发

	SourceMethodArchive = "archive" // method：按提交号取归档
	SourceMethodGit     = "git"     // method：用 git 按提交号浅取（只用于公开仓库）
	SourceMethodControl = "control" // method（只出现在 /result 的 source 里）：经控制面转发，即协议 §3.15
)

// ProtocolMinor：协议版本文本 → 次版本号（任务类型的 min_protocol_version 用）。空串是「没给」，按 1.0（老工位
// 不带这个字段；老控制面的应答里也没有新字段，两边互不干扰）。不认的写法返回 422 的领域错误。
func ProtocolMinor(version string) (int, error) {
	switch version {
	case "", Protocol10:
		return ProtocolMin10, nil
	case Protocol11:
		return ProtocolMin11, nil
	}
	return 0, Validation(fmt.Sprintf("protocol_version 只能是 %s 或 %s", Protocol10, Protocol11))
}

// ProtocolWorkerMinor：工位登记时的 protocol_version → 次版本号。比 ProtocolMinor 多认两个：1.2（协议 1.2：源码直连，
// 讲 1.2 的工位认领时可以得到取源码的指示）与 1.3（协议 1.3：讲 1.3 的工位认领时得到任务级凭据，任务级接口
// 不接受工位令牌）。空串同样是「没给」，按 1.0。
func ProtocolWorkerMinor(version string) (int, error) {
	switch version {
	case "", Protocol10:
		return ProtocolMin10, nil
	case Protocol11:
		return ProtocolMin11, nil
	case Protocol12:
		return ProtocolMin12, nil
	case Protocol13:
		return ProtocolMin13, nil
	}
	return 0, Validation(fmt.Sprintf("protocol_version 只能是 %s、%s、%s 或 %s", Protocol10, Protocol11, Protocol12, Protocol13))
}

// ProtocolMinorRequired：同 ProtocolMinor，但空串不合法。用在「显式设置最低协议版本」的接口上（给任务类型的某个
// 版本设 min_protocol_version）：那里没给值不等于 1.0——工位登记时不带这个字段才是 1.0。
func ProtocolMinorRequired(version string) (int, error) {
	if version == "" {
		return 0, Validation(fmt.Sprintf("min_protocol_version 只能是 %s 或 %s", Protocol10, Protocol11))
	}
	return ProtocolMinor(version)
}

// ProtocolName：次版本号 → 协议版本文本（认领应答里的 task.protocol.min_version、工位列表里的 protocol_version）。
// 只用于本版认识的四个值；比它们都大的按最大的那一个写。
func ProtocolName(minor int) string {
	switch {
	case minor >= ProtocolMin13:
		return Protocol13
	case minor >= ProtocolMin12:
		return Protocol12
	case minor >= ProtocolMin11:
		return Protocol11
	}
	return Protocol10
}
