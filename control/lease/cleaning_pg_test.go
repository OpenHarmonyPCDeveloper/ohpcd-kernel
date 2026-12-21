package lease

// 清理未完成的工位不派任务（协议 1.4）。

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// 工位处在「清理未完成」时领不到任务（队列里有它本来能领的任务）；清理完成之后照常领到。
func TestClaimGivesNoTaskWhileTheWorkerIsCleaning(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		worker := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})
		_, err := tx.Exec(d.ctx, "UPDATE workers SET cleaning = TRUE WHERE worker_id = $1", mustUUID(d.t, worker))
		d.must(err)

		got, runtime, err := ClaimWithState(d.ctx, tx, tid, worker, ClaimOptions{})
		d.must(err)
		if got != nil {
			t.Fatalf("清理未完成的工位不应当领到任务，得到 %s", claimedRepr(got))
		}
		if runtime == nil || !runtime.Cleaning {
			t.Fatalf("认领应答应带回「清理未完成」，得到 %+v", runtime)
		}
		if have := rowText(t, getTask(d, tx, task), "status"); have != "queued" {
			t.Fatalf("任务状态 %q，应为仍排队", have)
		}

		// Runner 上报清理完成之后
		_, err = tx.Exec(d.ctx, "UPDATE workers SET cleaning = FALSE WHERE worker_id = $1", mustUUID(d.t, worker))
		d.must(err)
		got, runtime, err = ClaimWithState(d.ctx, tx, tid, worker, ClaimOptions{})
		d.must(err)
		expectClaimed(t, got, task)
		if runtime == nil || runtime.Cleaning {
			t.Fatalf("清理完成之后认领应答不应再带「清理未完成」，得到 %+v", runtime)
		}
	})
}

// 新登记的工位不在清理中（列的缺省值）。
func TestNewWorkersAreNotCleaning(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		worker := seedWorker(d, tx, tid, workerOpts{})
		if have, ok := rowValue(t, getWorker(d, tx, worker), "cleaning").(bool); !ok || have {
			t.Fatalf("新工位的 cleaning 应为 false，得到 %v", rowValue(t, getWorker(d, tx, worker), "cleaning"))
		}
	})
}
