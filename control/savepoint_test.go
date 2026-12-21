package control

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 类码 23 开头的都是完整性约束违例（SQLAlchemy 的 IntegrityError）；别的数据库错误、普通错误、包过一层的都不算。
func TestIsIntegrityError(t *testing.T) {
	pg := func(code string) error {
		return &pgconn.PgError{Code: code, Message: "x", Severity: "ERROR"}
	}
	for _, code := range []string{"23505", "23503", "23502", "23514", "23P01"} {
		if !IsIntegrityError(pg(code)) {
			t.Errorf("类码 %s 应当算完整性错误", code)
		}
	}
	for _, code := range []string{"22P02", "42501", "42P01", "40001", "08006", ""} {
		if IsIntegrityError(pg(code)) {
			t.Errorf("类码 %q 不该算完整性错误", code)
		}
	}
	if IsIntegrityError(pgx.ErrNoRows) || IsIntegrityError(nil) {
		t.Fatal("非数据库错误不该算完整性错误")
	}
	if !IsIntegrityError(fmt.Errorf("包了一层: %w", pg("23505"))) {
		t.Fatal("包过一层的也应当认出来")
	}
	var joined error = errors.Join(errors.New("a"), pg("23505"))
	if !IsIntegrityError(joined) {
		t.Fatal("errors.Join 拼起来的也应当认出来")
	}
}
