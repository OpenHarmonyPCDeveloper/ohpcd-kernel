package verifier

// 验收器每一轮读出的待验收清单有上限（Service.BatchLimit，缺省 DefaultBatchLimit）。
// 这里是不连库的部分：上限的取值与清单语句里带着上限；「一轮最多处理这么多」在连库测试里看。

import (
	"strings"
	"testing"
)

func TestBatchLimitBoundsEveryRound(t *testing.T) {
	if got := (&Service{}).batchLimit(); got != DefaultBatchLimit {
		t.Errorf("没设上限时取 %d，应为缺省值 %d", got, DefaultBatchLimit)
	}
	if got := (&Service{BatchLimit: 7}).batchLimit(); got != 7 {
		t.Errorf("设了 7 却取 %d", got)
	}
	if got := (&Service{BatchLimit: -3}).batchLimit(); got != DefaultBatchLimit {
		t.Errorf("负数当没设：取 %d，应为 %d", got, DefaultBatchLimit)
	}
	if DefaultBatchLimit <= 0 {
		t.Errorf("缺省上限是 %d，应为正数", DefaultBatchLimit)
	}
	// 清单语句带上限，并且按进入验收中的先后取（先来的先判；升级前就在验收中的排在最后）。源码里写的是 :limit，
	// 编译之后是 pgx 的 $1 占位，调用时把上限作为参数传进去。
	sql := strings.Join(strings.Fields(verifyingStmt.SQL), " ")
	if !strings.Contains(sql, "ORDER BY verifying_since NULLS LAST, created_at, task_id LIMIT $1") {
		t.Errorf("清单语句应按进入验收中的先后排序并带上 LIMIT：%s", sql)
	}
	if strings.Contains(strings.ToUpper(sql), " FOR UPDATE") {
		t.Error("清单语句不该加 FOR UPDATE（见 service.go 文件头的「事务」一段）")
	}
}
