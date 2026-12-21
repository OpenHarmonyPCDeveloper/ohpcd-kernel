package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// savepointSeq：SAVEPOINT 名字里的序号——嵌套时各用各的名字（SQLAlchemy 的 sa_savepoint_1 / _2 同理）。
var savepointSeq atomic.Uint64

// InSavepoint：session.begin_nested()——在 SAVEPOINT 里跑 fn。fn 返回错误就 ROLLBACK TO SAVEPOINT 再把错误原样
// 带回（只回滚这一段，外层事务照常可用——并发重投撞唯一索引时，输家还要在同一个事务里查赢家的行）；
// 成功就 RELEASE。
func InSavepoint(ctx context.Context, tx pgx.Tx, fn func(tx pgx.Tx) error) error {
	name := fmt.Sprintf("ohpcd_sp_%d", savepointSeq.Add(1))
	if _, err := tx.Exec(ctx, "SAVEPOINT "+name); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		if _, rbErr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+name); rbErr != nil {
			return errors.Join(err, fmt.Errorf("回滚到保存点失败: %w", rbErr))
		}
		return err
	}
	if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT "+name); err != nil {
		return err
	}
	return nil
}

// IsIntegrityError：数据库的完整性约束违例（类码 23xx：唯一键 / 外键 / 非空 / CHECK）——
// SQLAlchemy 把这类错误包成 IntegrityError，Python 那边 except IntegrityError 接的就是它。
func IsIntegrityError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "23")
}
