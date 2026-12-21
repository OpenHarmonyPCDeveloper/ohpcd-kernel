package registry

// 新登记的工位与票据记下自己的组：这里核对 registry 的那两条语句；票据那一条的测试在 credential 包。

import (
	"strings"
	"testing"
)

func TestNewWorkersAndTicketsRecordTheirGroup(t *testing.T) {
	for _, c := range []struct {
		name string
		src  string
	}{
		{"_INSERT_WORKER", insertWorker.Src},
		{"_LOCK_TICKET", lockTicket.Src},
	} {
		if !strings.Contains(c.src, "worker_group_id") {
			t.Errorf("%s 里没有 worker_group_id", c.name)
		}
	}
}
