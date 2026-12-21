package pgtest

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// 拆分前的 30 个迁移文件（001–032，登记表里 23、26 两个编号预留未用）放在 legacy/，只给测试用：比对「拆分前的版本
// 建出来的库」与「新的迁移文件建出来的库」，以及在旧库上验证升级。它们不编进程序（见 control/migrate.go 文件头的说明）。
//
// 文件名还是当时的三位编号；内容与拆分前一模一样，legacy/manifest.sha256 记着各自的摘要，由 TestLegacyMigrationsMatchManifest 核对。

//go:embed legacy/*.sql legacy/manifest.sha256
var legacyFS embed.FS

// LegacyMigration：拆分前的一个迁移文件。
type LegacyMigration struct {
	Version  int
	Filename string
	SQL      string
}

var legacyName = regexp.MustCompile(`^([0-9]{3})_[A-Za-z0-9_]+\.sql$`)

// LastLegacyVersion：拆分前的最后一个版本号。
const LastLegacyVersion = 32

// LegacyMigrations：拆分前的迁移文件，按版本号升序。
func LegacyMigrations() ([]LegacyMigration, error) {
	names, err := fs.Glob(legacyFS, "legacy/*.sql")
	if err != nil {
		return nil, err
	}
	out := make([]LegacyMigration, 0, len(names))
	for _, name := range names {
		base := path.Base(name)
		m := legacyName.FindStringSubmatch(base)
		if m == nil {
			return nil, fmt.Errorf("拆分前的迁移文件名不合规矩: %s", base)
		}
		version, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, err
		}
		data, err := legacyFS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		out = append(out, LegacyMigration{Version: version, Filename: base, SQL: string(data)})
	}
	for i := 1; i < len(out); i++ {
		if out[i].Version <= out[i-1].Version {
			return nil, fmt.Errorf("拆分前的迁移版本号重复或乱序：%d 在 %d 之后", out[i].Version, out[i-1].Version)
		}
	}
	return out, nil
}

// ApplyLegacy：按拆分前的迁移程序的做法，把 pool 指向的模式建到版本 to——先建登记表，再逐个执行还没登记的文件并登记
// （所以可以在已经建到某一版的库上接着建）。to 小于 LastLegacyVersion 时得到的是「没升到位的旧库」。
func ApplyLegacy(ctx context.Context, pool *pgxpool.Pool, to int) ([]string, error) {
	migs, err := LegacyMigrations()
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (\n    version INTEGER PRIMARY KEY,\n"+
		"    filename TEXT NOT NULL,\n    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()\n)"); err != nil {
		return nil, err
	}
	registered := map[int]bool{}
	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return nil, err
		}
		registered[v] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var applied []string
	for _, m := range migs {
		if m.Version > to {
			break
		}
		if registered[m.Version] {
			continue
		}
		// 与拆分前的迁移程序相同：含 ALTER TYPE … ADD VALUE 的文件自动提交执行，其余的放在事务里
		var err error
		if strings.Contains(m.SQL, "ALTER TYPE ") && strings.Contains(m.SQL, " ADD VALUE") {
			_, err = pool.Exec(ctx, m.SQL)
		} else {
			err = control.InTx(ctx, pool, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, m.SQL)
				return err
			})
		}
		if err != nil {
			return applied, fmt.Errorf("拆分前的迁移 %s 执行失败: %w", m.Filename, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version, filename) VALUES ($1, $2)`, m.Version, m.Filename); err != nil {
			return applied, err
		}
		applied = append(applied, m.Filename)
	}
	return applied, nil
}

// Migrate：内核的迁移，加上调用方带来的功能包的迁移（测试里给数据库补迁移、核对重复执行时用）。功能包的测试把自己
// 那一份迁移交进来：取法是功能包登记的内容（ci.Feature(nil).Migrations、ai.Feature(nil).Migrations），按装配的次序。
func Migrate(ctx context.Context, pool *pgxpool.Pool, features ...control.MigrationSet) ([]string, error) {
	return control.Migrate(ctx, pool, features...)
}

// Schema：测试库上一张一次性的空模式。连到它上的连接池把 search_path 指过去——对迁移来说就是一个单独的库。
// 不动公用的那套表；测试结束先关连接池、再删模式。
type Schema struct {
	T    *testing.T
	Pool *pgxpool.Pool
	Ctx  context.Context
	Name string
}

// NewSchema：建一张一次性的空模式，名字以 prefix 开头。db 只用来取连接串和收尾（Open 没设置连接串时已经跳过了）。
func NewSchema(t *testing.T, db *DB, prefix string) *Schema {
	t.Helper()
	raw := os.Getenv(envKey)
	name := prefix + strings.ReplaceAll(strings.ToLower(NewID(t)), "-", "")
	cfg, err := pgxpool.ParseConfig(control.NormalizeDSN(raw))
	if err != nil {
		t.Fatalf("测试库的连接串解析不了：%s", Redact(err.Error()))
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = name
	cfg.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("打开一次性模式用的连接池失败：%s", Redact(err.Error()))
	}
	s := &Schema{T: t, Pool: pool, Ctx: context.Background(), Name: name}
	t.Cleanup(func() {
		pool.Close()
		db.Exec("DROP SCHEMA IF EXISTS " + name + " CASCADE")
	})
	db.Exec("DROP SCHEMA IF EXISTS "+name+" CASCADE", "CREATE SCHEMA "+name)
	return s
}

// URL：与 Pool 指向同一张一次性模式的连接串，给要自己开连接池的被测代码用（连接串里带上 search_path）。只给被测代码
// 用：里面有账号与口令，不打印、不写进报错。
func (s *Schema) URL() string {
	s.T.Helper()
	raw := control.NormalizeDSN(os.Getenv(envKey))
	if !strings.Contains(raw, "://") {
		// key=value 形式的连接串：多加一项
		return raw + " search_path=" + s.Name
	}
	u, err := url.Parse(raw)
	if err != nil {
		s.T.Fatalf("测试库的连接串解析不了：%s", Redact(err.Error()))
	}
	q := u.Query()
	q.Set("search_path", s.Name)
	u.RawQuery = q.Encode()
	return u.String()
}

// Exec：在这个模式上执行几条无参语句（每条自动提交）。
func (s *Schema) Exec(sqls ...string) {
	s.T.Helper()
	for _, sql := range sqls {
		if _, err := s.Pool.Exec(s.Ctx, sql); err != nil {
			s.T.Fatalf("一次性模式上的语句失败：%s\n%s", Redact(err.Error()), sql)
		}
	}
}

// ExecArgs：在这个模式上执行一条带参语句（自动提交）。
func (s *Schema) ExecArgs(sql string, args ...any) {
	s.T.Helper()
	if _, err := s.Pool.Exec(s.Ctx, sql, args...); err != nil {
		s.T.Fatalf("一次性模式上的语句失败：%s\n%s", Redact(err.Error()), sql)
	}
}

// Rows：在这个模式上查询，带回每一行的值。查询里要把取的值转成文本（::text）；空值是空串，所以取值的列要写成
// COALESCE(列::text, '<null>') 之类，免得分不清空值与空串。
func (s *Schema) Rows(sql string, args ...any) [][]string {
	s.T.Helper()
	rset, err := s.Pool.Query(s.Ctx, sql, args...)
	if err != nil {
		s.T.Fatalf("一次性模式上的查询失败：%s\n%s", Redact(err.Error()), sql)
	}
	defer rset.Close()
	var out [][]string
	for rset.Next() {
		vals, err := rset.Values()
		if err != nil {
			s.T.Fatalf("一次性模式上的查询读不出来：%s", Redact(err.Error()))
		}
		row := make([]string, len(vals))
		for i, v := range vals {
			if text, ok := v.(string); ok {
				row[i] = text
			} else if v != nil {
				row[i] = fmt.Sprint(v)
			}
		}
		out = append(out, row)
	}
	if err := rset.Err(); err != nil {
		s.T.Fatalf("一次性模式上的查询没读完：%s", Redact(err.Error()))
	}
	return out
}

// One：在这个模式上读一个值（文本）。
func (s *Schema) One(sql string, args ...any) string {
	s.T.Helper()
	rows := s.Rows(sql, args...)
	if len(rows) != 1 || len(rows[0]) != 1 {
		s.T.Fatalf("应当只读到一个值，实际 %d 行：%s", len(rows), sql)
	}
	return rows[0][0]
}
