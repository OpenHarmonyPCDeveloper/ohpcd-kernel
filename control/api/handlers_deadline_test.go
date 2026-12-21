package api

// 提交任务时的截止时间（deadlineOf）：不连库。

import (
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

func TestDeadlineOf(t *testing.T) {
	if at := deadlineOf(nil); at != nil {
		t.Fatalf("没给截止时间应当是 nil，得到 %v", at)
	}
	if at := deadlineOf("2026-12-31"); at != nil {
		t.Fatalf("校验没通过就不会走到这里；别的类型一律当作没给，得到 %v", at)
	}

	// 带时区的：原样
	zone := time.FixedZone("UTC+8", 8*3600)
	aware := time.Date(2026, 12, 31, 0, 0, 0, 123456000, zone)
	if got := deadlineOf(aware); got == nil || !got.Equal(aware) || got.String() != aware.String() {
		t.Fatalf("带时区的截止时间应当原样返回，得到 %v", got)
	}

	// 不带时区的：墙上时间不变，时区换成这台机器的本地时区（asyncpg 就是这样解释不带时区的值的）
	naive := pydjson.Naive(time.Date(2026, 12, 31, 0, 0, 0, 123456000, time.UTC))
	want := time.Date(2026, 12, 31, 0, 0, 0, 123456000, time.Local)
	if got := deadlineOf(naive); got == nil || !got.Equal(want) || got.String() != want.String() {
		t.Fatalf("不带时区的截止时间应当按本地时区取（期望 %v），得到 %v", want, got)
	}
}
