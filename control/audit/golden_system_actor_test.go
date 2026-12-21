package audit

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// RecordSystem 的 actor：金样里「不传」的那一行（录制时不传，取的是缺省 "system"；Go 没有缺省参数）
// 对应这里显式写 SystemActor。传了字符串就原样到 SQL（只校验非空白、不去空白）；空串 / 空白被 422 拒掉，
// Go 留空同样被拒——RecordSystem 不把空 actor 改写成 system。

type goldenTyped struct {
	Kind  string          `json:"kind"`
	Value json.RawMessage `json:"value"`
}

type goldenSystemActor struct {
	Actor    *goldenTyped `json:"actor"` // null = 录制时没传 actor
	SQLActor string       `json:"sql_actor"`
	Error    *goldenError `json:"error"`
}

var errStoppedAtEvent = errors.New("停在写事件那一条")

// systemActorTx：放行到写事件那一条——锁链行回一条空链（seq 0、链尾 = genesis），写事件时记下 actor 实参并停下。
type systemActorTx struct {
	pgx.Tx // 其余方法不该被调到：调到就是 nil 指针，测试当场崩
	n      int
	actor  string
}

func (tx *systemActorTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx.n++
	if sql != insertEvent.SQL {
		return pgconn.CommandTag{}, nil
	}
	for i, name := range insertEvent.Names {
		if name == "actor" {
			tx.actor, _ = args[i].(string)
		}
	}
	return pgconn.CommandTag{}, errStoppedAtEvent
}

func (tx *systemActorTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return emptyChainRow{}
}

type emptyChainRow struct{}

func (emptyChainRow) Scan(dest ...any) error {
	*(dest[0].(*string)) = "system"
	*(dest[1].(*int64)) = 0
	*(dest[2].(*string)) = domain.GenesisHash
	return nil
}

func TestGoldenSystemActors(t *testing.T) {
	g := loadGolden(t)
	if len(g.SystemActors) == 0 {
		t.Fatal("金样里没有 record_system 的 actor 行")
	}
	at := time.Date(2026, 12, 4, 1, 2, 3, 0, time.UTC)
	rejected, written := 0, 0
	for i := range g.SystemActors {
		row := &g.SystemActors[i]
		actor := SystemActor
		if row.Actor != nil {
			if row.Actor.Kind != "str" {
				t.Logf("第 %d 行：Python 传的是 %s，Go 的签名已经挡掉，跳过", i, row.Actor.Kind)
				continue
			}
			if err := json.Unmarshal(row.Actor.Value, &actor); err != nil {
				t.Fatalf("第 %d 行的 actor 不是字符串：%v", i, err)
			}
		}
		tx := &systemActorTx{}
		_, err := RecordSystem(context.Background(), tx, Entry{Type: AnchorCreated, Actor: actor, At: at})
		if row.Error != nil {
			rejected++
			assertBizError(t, err, row.Error.Code, row.Error.HTTPStatus, row.Error.Message, row.Error.Details)
			if tx.n != 0 {
				t.Errorf("第 %d 行：被拒的调用碰了库（%d 条语句）", i, tx.n)
			}
			continue
		}
		written++
		if !errors.Is(err, errStoppedAtEvent) {
			t.Fatalf("第 %d 行：金样里走到了写事件，Go 报 %v", i, err)
		}
		if tx.actor != row.SQLActor {
			t.Errorf("第 %d 行：写进 SQL 的 actor：Go %q，Python %q", i, tx.actor, row.SQLActor)
		}
	}
	if rejected == 0 || written == 0 {
		t.Fatalf("金样里被拒 %d 行、入链 %d 行——两边都不该是 0", rejected, written)
	}
	if SystemActor != "system" {
		t.Errorf("SystemActor = %q，应为 \"system\"", SystemActor)
	}
}
