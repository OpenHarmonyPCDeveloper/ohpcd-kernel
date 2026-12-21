// Package version：构建时经 -ldflags 注入（见 ohpcd 仓库的 scripts/build.sh）。
package version

// Version 是对外的版本号：未发布期间固定为 0.0.1，不随提交变化（发布时改这一处）；区分一次构建用 Commit 与 Date。
// 三个值由程序入口与各功能包共用，所以放在内核里。
var (
	Version = "0.0.1"
	Commit  = ""
	Date    = ""
)
