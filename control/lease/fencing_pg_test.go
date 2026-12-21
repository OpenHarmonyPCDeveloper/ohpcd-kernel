package lease

// I3：fencing token 拒绝旧主。
// 被拒的写操作返回 409 fencing_conflict。

import (
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestFencingCorrectTokenCanAdvance(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})
		got := mustClaim(d, tx, tid, wid)
		d.must(MarkRunning(d.ctx, tx, fencedAt(task, wid, claimedToken(t, got))))
		if have := rowText(t, getTask(d, tx, task), "status"); have != "running" {
			t.Fatalf("任务状态 %q，应为 \"running\"", have)
		}
	})
}

// I3：token 不匹配时（wrong_token = 0 / 2 / 99），每一种写操作都被拒。
func TestFencingWrongTokenRejectedForEveryWrite(t *testing.T) {
	db := newDB(t)
	for _, wrongToken := range []int64{0, 2, 99} {
		t.Run(strconv.FormatInt(wrongToken, 10), func(t *testing.T) {
			d := db.forCase(t)
			var tid, wid, task string
			d.tx(func(tx pgx.Tx) {
				tid = seedTenant(d, tx)
				wid = seedWorker(d, tx, tid, workerOpts{})
				task = seedTask(d, tx, tid, taskOpts{})
				mustClaim(d, tx, tid, wid)
			})
			d.tx(func(tx pgx.Tx) {
				_, err := Renew(d.ctx, tx, fencedAt(task, wid, wrongToken))
				expectFencing(t, err)
				err = MarkRunning(d.ctx, tx, fencedAt(task, wid, wrongToken))
				expectFencing(t, err)
			})
		})
	}
}

// I3 的另一面：token 对但不是租约主人，同样拒绝。
func TestFencingWrongWorkerRejectedEvenWithRightToken(t *testing.T) {
	d := newDB(t)
	var w2, task string
	var token int64
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		w1 := seedWorker(d, tx, tid, workerOpts{})
		w2 = seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
		token = claimedToken(t, mustClaim(d, tx, tid, w1))
	})
	d.tx(func(tx pgx.Tx) {
		_, err := Renew(d.ctx, tx, fencedAt(task, w2, token))
		expectFencing(t, err)
	})
}

// token 对，但任务不在期望状态（比如已经 running 了还想再 start）→ 拒绝。
func TestFencingStateMismatchRejected(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})
		token := claimedToken(t, mustClaim(d, tx, tid, wid))
		d.must(MarkRunning(d.ctx, tx, fencedAt(task, wid, token)))
		err := MarkRunning(d.ctx, tx, fencedAt(task, wid, token))
		expectFencing(t, err)
	})
}
