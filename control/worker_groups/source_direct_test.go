package worker_groups

// 工位组的源码直连开关（source_direct，Runner 协议 1.2）——不连库的部分。
// 建组 / 改组时这个开关怎么落库，在 api 包的连库测试里（worker_groups_pgtest_test.go）。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 没给（nil）按关；给了就只认真正的布尔值——字符串、数字都不悄悄当成布尔。
func TestOptionalFlag(t *testing.T) {
	for _, c := range []struct {
		value any
		want  bool
	}{
		{nil, false}, {true, true}, {false, false},
	} {
		if got, err := optionalFlag(c.value, "source_direct"); err != nil || got != c.want {
			t.Errorf("optionalFlag(%v) = %v, %v；应为 %v", py.Repr(c.value), got, err, c.want)
		}
	}
	for _, value := range []any{"true", "yes", 1, json.Number("1"), 0, []any{}} {
		if _, err := optionalFlag(value, "source_direct"); err == nil {
			t.Errorf("source_direct = %v 应当被拒", py.Repr(value))
		} else {
			isValidation(t, "source_direct = "+py.Repr(value), err)
		}
	}
}

// 组的字典末尾带着这个开关。
func TestGroupDictCarriesTheSourceDirectSwitch(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	tx := &wgTx{rows: [][]any{wgGroupRow(now, "Builders", false)}}
	group, err := GroupNamed(context.Background(), tx, wgTenant, "Builders")
	if err != nil {
		t.Fatalf("group_named：%v", err)
	}
	if got, _ := group.Get("source_direct"); got != false {
		t.Errorf("缺省建的组 source_direct = %v，应为 false", got)
	}
	if group.Keys[len(group.Keys)-1] != "source_direct" {
		t.Errorf("source_direct 应当排在最后，键序是 %v", group.Keys)
	}
	open := wgGroupRow(now, "Builders", false)
	open[len(open)-1] = true
	group, err = GroupNamed(context.Background(), &wgTx{rows: [][]any{open}}, wgTenant, "Builders")
	if err != nil {
		t.Fatalf("group_named：%v", err)
	}
	if got, _ := group.Get("source_direct"); got != true {
		t.Errorf("打开了开关的组 source_direct = %v", got)
	}
}

// 认领时问的那一句：工位所在组的开关；工位不存在 → 404；工位号不是 UUID → 422。
func TestWorkerSourceDirect(t *testing.T) {
	for _, c := range []struct {
		row  []any
		want bool
	}{
		{[]any{true}, true}, {[]any{false}, false},
	} {
		tx := &wgTx{rows: [][]any{c.row}}
		got, err := WorkerSourceDirect(context.Background(), tx, wgWorker)
		if err != nil || got != c.want {
			t.Errorf("WorkerSourceDirect = %v, %v；应为 %v", got, err, c.want)
		}
		if len(tx.calls) != 1 || tx.calls[0] != "Q "+workerSourceDirect.SQL {
			t.Errorf("应当只发一条语句（workerSourceDirect），实际 %v", tx.calls)
		}
	}
	if _, err := WorkerSourceDirect(context.Background(), &wgTx{}, wgWorker); err == nil {
		t.Error("工位不存在时应当报 NotFound")
	} else {
		isCode(t, err, 404, domain.CodeNotFound)
	}
	if _, err := WorkerSourceDirect(context.Background(), &wgTx{}, "not-a-uuid"); err == nil {
		t.Error("工位号不是 UUID 应当被拒")
	} else {
		isValidation(t, "worker_id = 'not-a-uuid'", err)
	}
	// 工位不在任何组里时语句仍然有一行、开关是假：与组行 LEFT JOIN，空值折成假
	if !strings.Contains(workerSourceDirect.Src, "LEFT JOIN worker_groups") ||
		!strings.Contains(workerSourceDirect.Src, "COALESCE(g.source_direct, FALSE)") {
		t.Errorf("语句应当在工位没有组时也回一行假的开关：%s", workerSourceDirect.Src)
	}
}
