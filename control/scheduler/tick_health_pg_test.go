package scheduler

// 连库：随巡检做的周期工作在它的保存点里执行了一条出错的语句——保存点回滚、这一轮照常提交，这一项按出错的轮记，
// 类别是「数据库」；同一轮里没出错的周期工作按完全成功记。

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestLoopsTickHealth_ClassifiesADatabaseErrorFromARealStatement(t *testing.T) {
	d := newDB(t)
	loops := newLoops(d)
	loops.TickHooks = []TickHook{
		{Name: "bad_sql", Run: func(ctx context.Context, tx pgx.Tx) (any, error) {
			if _, err := tx.Exec(ctx, "UPDATE no_such_table_for_tick_health SET n = 1"); err != nil {
				return nil, err
			}
			return "做了", nil
		}},
		{Name: "fine", Run: func(context.Context, pgx.Tx) (any, error) { return "做了", nil }},
	}

	out, err := loops.Tick(d.ctx, true)
	d.must(err)
	// 出错的那一项不进这一轮的统计，其余的照常
	if value, ok := out.Hook("fine"); !ok || value != "做了" {
		t.Fatalf("fine 的统计是 (%v, %v)，应为 (做了, true)", value, ok)
	}
	if _, ok := out.Hook("bad_sql"); ok {
		t.Fatal("出错的周期工作出现在统计里")
	}
	hooks := loops.TickHealth().Hooks
	if len(hooks) != 2 || hooks[0].Name != "bad_sql" || hooks[1].Name != "fine" {
		t.Fatalf("健康状态的行是 %+v，应为 bad_sql、fine 两行", hooks)
	}
	if bad := hooks[0]; bad.NotSuccessful != 1 || bad.Errors != 1 || bad.Partial != 0 ||
		bad.ErrorClass != ErrorClassDatabase || bad.Reached || bad.LastSuccess != nil {
		t.Errorf("bad_sql 的健康状态是 %+v；应为出错 1 轮、类别 database、没有达到门槛、还没有成功过", bad)
	}
	if fine := hooks[1]; fine.NotSuccessful != 0 || fine.Errors != 0 || fine.Partial != 0 || fine.LastSuccess == nil {
		t.Errorf("fine 的健康状态是 %+v；应为完全成功", fine)
	}
}
