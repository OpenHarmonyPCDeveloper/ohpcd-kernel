package credential

// 票据记下自己指定的组。

import (
	"strings"
	"testing"
)

func TestTicketsRecordTheirGroup(t *testing.T) {
	if !strings.Contains(insertTicket.Src, "worker_group_id") {
		t.Error("_INSERT_TICKET 里没有 worker_group_id")
	}
}
