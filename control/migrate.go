package control

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 迁移按归属分三份：内核的（本包内嵌 migrations/*.sql，版本号 1–999）和各功能包带来的（CI 1001–1999，AI 2001–2999）。
// 文件名里的编号写四位（0033_baseline.sql），登记表 schema_migrations 里记整数；每份以一条基线文件开头，每条语句都写成
// 「不存在才建」，所以已升到 032 的库、全新的库、以后才加某个功能包的库走的是同一组文件。
//
// 拆分前的 30 个文件不再编进程序：迁移程序只从目录里找还没登记的文件，登记表里有、目录里没有的版本号不报错。
//
// 每个迁移文件的 SHA-256 记在各自迁移目录的 manifest.sha256，迁移程序启动时核对一遍（List）。新增迁移就把
// NNNN_名字.sql 放进迁移目录（编号接着本归属的范围往下排）；新增、删除、改动迁移文件之后重新生成清单：
//
//	go test ./control -run TestMigrationsMatchManifest -update
//
// 功能包的迁移目录由功能包自己内嵌，装配时经 MigrationSet 交给 Migrate。

// KernelOwner：内核这一份迁移的归属名；功能包的归属名是它登记的名字。
const KernelOwner = "kernel"

//go:embed migrations/*.sql migrations/manifest.sha256
var migrationFS embed.FS

// Migration：一个迁移文件。
type Migration struct {
	Version  int
	Filename string
	SQL      string
}

// MigrationSet：一份迁移文件——内核的，或某个功能包带来的。
type MigrationSet struct {
	// Owner：归属的名字。内核是 KernelOwner；功能包用它登记的名字。
	Owner string
	// Dir：Files 里放迁移文件的目录（摘要清单 manifest.sha256 也在这里）。
	Dir string
	// Files：迁移目录所在的文件系统（各自内嵌的那一个）。
	Files fs.FS
	// Min、Max：这个归属的版本号范围，含两端。
	Min, Max int
	// Statuses：这个归属登记的任务状态取值。执行它的文件之前，迁移程序先把还没有的取值加进 task_status 枚举。
	Statuses []string
}

// KernelMigrations：内核自己的迁移。
func KernelMigrations() MigrationSet {
	return MigrationSet{Owner: KernelOwner, Dir: "migrations", Files: migrationFS, Min: 1, Max: 999}
}

var (
	migrationName     = regexp.MustCompile(`^([0-9]{4})_[A-Za-z0-9_]+\.sql$`)
	manifestName      = "manifest.sha256"
	manifestLine      = regexp.MustCompile(`^([0-9a-f]{64})  ([0-9]{4}[A-Za-z0-9_]+\.sql)$`)
	statusName        = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	alterTypeAddValue = regexp.MustCompile(`(?i)\bALTER\s+TYPE\s+\S+\s+ADD\s+VALUE`)
)

// ErrSchemaNotUpgraded：登记表里有记录，却没有 032 也没有 033——库是用拆分前的版本建的，还没有升到位。
// 这样的库要先用拆分前的版本升到 032，再换拆分后的版本；拆分后的版本一个文件也不应用。
var ErrSchemaNotUpgraded = errors.New("数据库还没有升到拆分前的最后一版：请先用拆分前的版本升级到 032，再换这一个版本")

// List：这一份里的迁移文件，按版本号升序。同时核对四件事，任何一件不过都返回错误：
// 文件名是「四位编号_名字.sql」；编号在这个归属的范围内；编号不重复；摘要清单与文件一致。
func (s MigrationSet) List() ([]Migration, error) {
	if s.Files == nil || s.Dir == "" {
		return nil, fmt.Errorf("%s 的迁移没有指定目录", s.Owner)
	}
	names, err := fs.Glob(s.Files, s.Dir+"/*.sql")
	if err != nil {
		return nil, err
	}
	out := make([]Migration, 0, len(names))
	for _, name := range names {
		base := path.Base(name)
		m := migrationName.FindStringSubmatch(base)
		if m == nil {
			return nil, fmt.Errorf("%s 的迁移文件名不合规矩: %s（应为四位编号_名字.sql）", s.Owner, base)
		}
		version, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, err
		}
		if version < s.Min || version > s.Max {
			return nil, fmt.Errorf("%s 的迁移 %s 编号 %d 不在它声明的范围 %d–%d 内", s.Owner, base, version, s.Min, s.Max)
		}
		data, err := fs.ReadFile(s.Files, name)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("%s 的迁移 %s 是空文件", s.Owner, base)
		}
		out = append(out, Migration{Version: version, Filename: base, SQL: string(data)})
	}
	// fs.Glob 已按名字排序（固定位数的前缀 = 按版本号排序）；这里再核一遍版本号不重复
	for i := 1; i < len(out); i++ {
		if out[i].Version <= out[i-1].Version {
			return nil, fmt.Errorf("%s 的迁移版本号重复: %d（%s 与 %s）", s.Owner, out[i].Version, out[i-1].Filename, out[i].Filename)
		}
	}
	for _, st := range s.Statuses {
		if !statusName.MatchString(st) {
			return nil, fmt.Errorf("%s 登记的任务状态 %q 不是小写标识符", s.Owner, st)
		}
	}
	if err := s.checkManifest(out); err != nil {
		return nil, err
	}
	return out, nil
}

// checkManifest：迁移目录里的 manifest.sha256 每行「<sha256>  <文件名>」（与 sha256sum 的输出同一种排版），
// 按文件名排序，只列迁移文件本身。清单钉住的是内嵌进程序的那一份：已应用过旧版本的库不会重新应用，所以已发布的
// 迁移文件不应再改；确实要改、新增或删除迁移时，重新生成清单并一并提交。
func (s MigrationSet) checkManifest(migs []Migration) error {
	raw, err := fs.ReadFile(s.Files, s.Dir+"/"+manifestName)
	if err != nil {
		return fmt.Errorf("%s 的迁移目录里读不到摘要清单 %s: %w", s.Owner, manifestName, err)
	}
	if strings.ContainsRune(string(raw), '\r') {
		return fmt.Errorf("%s 的 %s 必须是 LF 行尾", s.Owner, manifestName)
	}
	listed := map[string]string{}
	var order []string
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		m := manifestLine.FindStringSubmatch(line)
		switch {
		case line == "":
			continue
		case m == nil:
			return fmt.Errorf("%s 的 %s 第 %d 行不是「<sha256>  <文件名>」：%q", s.Owner, manifestName, i+1, line)
		case m[2] == manifestName:
			return fmt.Errorf("%s 的 %s 把清单自己列了进去", s.Owner, manifestName)
		}
		if _, twice := listed[m[2]]; twice {
			return fmt.Errorf("%s 的 %s 里 %s 列了两次", s.Owner, manifestName, m[2])
		}
		listed[m[2]] = m[1]
		order = append(order, m[2])
	}
	if !slices.IsSorted(order) {
		return fmt.Errorf("%s 的 %s 没有按文件名排序", s.Owner, manifestName)
	}
	const regen = "（重新生成清单见 migrate.go 文件头的说明）"
	for _, m := range migs {
		sum := sha256.Sum256([]byte(m.SQL))
		want, ok := listed[m.Filename]
		switch {
		case !ok:
			return fmt.Errorf("%s 的迁移 %s 不在摘要清单里%s", s.Owner, m.Filename, regen)
		case want != hex.EncodeToString(sum[:]):
			return fmt.Errorf("%s 的迁移 %s 与摘要清单里的摘要不一致——已发布的迁移不该再改；确实要改就一并更新清单%s",
				s.Owner, m.Filename, regen)
		}
	}
	for name := range listed {
		if !slices.ContainsFunc(migs, func(m Migration) bool { return m.Filename == name }) {
			return fmt.Errorf("%s 的摘要清单里有 %s，迁移目录里却没有这个文件%s", s.Owner, name, regen)
		}
	}
	return nil
}

// migrationLockKey：迁移用的数据库级 advisory lock 的钥匙。各进程用同一个值，两个进程同时启动时后到的等前一个做完。
const migrationLockKey int64 = 202612200033

// 登记表的 DDL：跑迁移之前先建出来（还没有应用任何迁移的库上也要有它），迁移文件里的 IF NOT EXISTS 因此幂等。
const ensureMigrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    filename    TEXT NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
)`

// lastLegacyVersion：拆分前的最后一个版本。登记表里有记录、却没有它也没有内核基线（33）的，是没有升到位的旧库。
const (
	lastLegacyVersion     = 32
	kernelBaselineVersion = 33
)

// ValidateMigrationSets：核对内核与各功能包的迁移：归属名互不重复，功能包不用内核的归属名，版本号范围互不重叠
// （登记表按版本号记，范围重叠会让一个功能包的文件被当成另一个功能包已经应用过的）。返回内核的在前、
// 各功能包在后的清单，次序就是 Migrate 应用它们的次序。
func ValidateMigrationSets(features ...MigrationSet) ([]MigrationSet, error) {
	sets := make([]MigrationSet, 0, len(features)+1)
	sets = append(sets, KernelMigrations())
	owners := map[string]bool{KernelOwner: true}
	for _, f := range features {
		switch {
		case f.Owner == KernelOwner:
			return nil, errors.New("功能包的迁移不能再用内核的归属名 " + KernelOwner)
		case owners[f.Owner]:
			return nil, fmt.Errorf("迁移的归属重复：%s", f.Owner)
		}
		for _, known := range sets {
			if f.Min <= known.Max && known.Min <= f.Max {
				return nil, fmt.Errorf("迁移的版本号范围重叠：%s 的 %d–%d 与 %s 的 %d–%d", f.Owner, f.Min, f.Max, known.Owner, known.Min, known.Max)
			}
		}
		owners[f.Owner] = true
		sets = append(sets, f)
	}
	return sets, nil
}

// CheckMigrationsApplied：进程启动时核对内核与各功能包带来的迁移都已经应用。正常启动不迁移（迁移是单独的一步），缺了的
// 文件在这里报出来，进程不启动——带着缺表、缺列的库起服务，只会在用到的地方到处报错。只读登记表，不改库。
// 登记表还没有建出来的库（一个迁移都没应用）与还停在拆分前某一版的库也在这里报出来。错误里写明缺的是哪个归属的哪几个
// 文件，最多列五个。
func CheckMigrationsApplied(ctx context.Context, pool *pgxpool.Pool, features ...MigrationSet) error {
	sets, err := ValidateMigrationSets(features...)
	if err != nil {
		return err
	}
	var noTable bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NULL`).Scan(&noTable); err != nil {
		return err
	}
	if noTable {
		return errors.New("数据库还没有应用任何迁移，先运行 ohpcd-scheduler control --migrate")
	}
	if err := CheckUpgraded(ctx, pool); err != nil {
		return err
	}
	registered, err := registeredVersions(ctx, pool)
	if err != nil {
		return err
	}
	var missing []string
	for _, s := range sets {
		migs, err := s.List()
		if err != nil {
			return err
		}
		for _, m := range migs {
			if !registered[m.Version] {
				missing = append(missing, s.Owner+"："+m.Filename)
			}
		}
	}
	if len(missing) == 0 {
		return nil
	}
	shown := missing
	if len(shown) > 5 {
		shown = append(shown[:5:5], fmt.Sprintf("……共 %d 个", len(missing)))
	}
	return fmt.Errorf("数据库还没有应用这些迁移，先运行 ohpcd-scheduler control --migrate：%s", strings.Join(shown, "、"))
}

// Migrate：应用内核与给定各功能包里还没登记的迁移（幂等），返回本次应用的文件名。出错时返回的清单是失败前已经应用的。
//
// 次序：内核的文件按编号；然后每个功能包，先把它的任务状态取值加进 task_status（已有的不加，每条自动提交），再按编号
// 执行它的文件——这样新加的取值在它的文件里就能用。含 `ALTER TYPE … ADD VALUE` 的文件放在自动提交模式下执行：
// PG 12 之前它不能进事务块，PG 12+ 虽然可以，新值也要到提交之后才能用。
//
// 整个过程拿一把数据库级的 advisory lock，两个进程同时启动时不会重复执行。
func Migrate(ctx context.Context, pool *pgxpool.Pool, features ...MigrationSet) ([]string, error) {
	sets, err := ValidateMigrationSets(features...)
	if err != nil {
		return nil, err
	}
	loaded := make([][]Migration, len(sets))
	for i, s := range sets {
		migs, err := s.List()
		if err != nil {
			return nil, err
		}
		loaded[i] = migs
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return nil, fmt.Errorf("取迁移用的锁失败: %w", err)
	}
	defer func() {
		// ctx 可能已经结束：解锁用它自己的期限；解不开（连接已断）时锁随会话一起消失，把这个连接关掉不再还回池里
		uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(uctx, `SELECT pg_advisory_unlock($1)`, migrationLockKey); err != nil {
			_ = conn.Hijack().Close(uctx)
		}
	}()

	if _, err := conn.Exec(ctx, ensureMigrationsTable); err != nil {
		return nil, fmt.Errorf("建 schema_migrations 失败: %w", err)
	}
	registered, err := registeredVersions(ctx, conn)
	if err != nil {
		return nil, err
	}
	if len(registered) > 0 && !registered[lastLegacyVersion] && !registered[kernelBaselineVersion] {
		return nil, ErrSchemaNotUpgraded
	}
	var applied []string
	for i, s := range sets {
		if i > 0 {
			if err := ensureStatusValues(ctx, conn, s); err != nil {
				return applied, err
			}
		}
		for _, m := range loaded[i] {
			if registered[m.Version] {
				continue
			}
			if err := applyMigration(ctx, conn, m); err != nil {
				return applied, fmt.Errorf("迁移 %s 失败: %w", m.Filename, err)
			}
			if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations (version, filename) VALUES ($1, $2)`, m.Version, m.Filename); err != nil {
				return applied, fmt.Errorf("登记迁移 %s 失败: %w", m.Filename, err)
			}
			applied = append(applied, m.Filename)
		}
	}
	return applied, nil
}

// CheckUpgraded：进程启动时核对库升到了位。正常启动不迁移（迁移是单独的一步），所以这里只读登记表：
// 有记录、却没有 032 也没有 033 的库返回 ErrSchemaNotUpgraded，进程不启动。登记表还没有建出来的库（全新的库）算通过。
func CheckUpgraded(ctx context.Context, pool *pgxpool.Pool) error {
	var missing bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NULL`).Scan(&missing); err != nil {
		return err
	}
	if missing {
		return nil
	}
	registered, err := registeredVersions(ctx, pool)
	if err != nil {
		return err
	}
	if !registered[lastLegacyVersion] && !registered[kernelBaselineVersion] {
		return ErrSchemaNotUpgraded
	}
	return nil
}

// AppliedVersions：已登记的迁移版本号（升序）。诊断用。
func AppliedVersions(ctx context.Context, pool *pgxpool.Pool) ([]int, error) {
	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// registeredVersions：登记表里已有的版本号。
func registeredVersions(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) (map[int]bool, error) {
	rows, err := q.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("读 schema_migrations 失败: %w", err)
	}
	defer rows.Close()
	out := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// ensureStatusValues：把这个归属登记的、task_status 里还没有的取值加进去，一条一条自动提交。
// 内核的基线文件先执行，所以到这里 task_status 一定已经存在；已升到 032 的库上这些取值都在，什么都不做。
func ensureStatusValues(ctx context.Context, conn *pgxpool.Conn, s MigrationSet) error {
	if len(s.Statuses) == 0 {
		return nil
	}
	rows, err := conn.Query(ctx, `SELECT e.enumlabel FROM pg_enum e WHERE e.enumtypid = 'task_status'::regtype`)
	if err != nil {
		return fmt.Errorf("读 task_status 的取值失败: %w", err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var label string
		if err := rows.Scan(&label); err != nil {
			rows.Close()
			return err
		}
		have[label] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, st := range s.Statuses {
		if have[st] {
			continue
		}
		// 取值在 List 里核过：只含小写字母、数字与下划线，可以直接写成字符串字面量（这一条语句不接受参数）
		if _, err := conn.Exec(ctx, "ALTER TYPE task_status ADD VALUE '"+st+"'"); err != nil {
			return fmt.Errorf("给 task_status 加取值 %s（%s 登记的状态）失败: %w", st, s.Owner, err)
		}
	}
	return nil
}

// applyMigration：在拿着锁的那一条连接上执行一个文件。放在事务里的文件，中途出错时整个文件回滚。
// 只用这一条连接：同一个进程里两处同时迁移时，后到的各占一条连接等锁，先到的不用再向连接池要连接。
func applyMigration(ctx context.Context, conn *pgxpool.Conn, m Migration) error {
	if alterTypeAddValue.MatchString(stripSQLLiterals(m.SQL)) {
		_, err := conn.Exec(ctx, m.SQL)
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, m.SQL); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

// stripSQLLiterals：把字符串字面量与注释换成空格，免得注释里的一句「ALTER TYPE … ADD VALUE」把文件判成自动提交。
func stripSQLLiterals(sql string) string {
	var b strings.Builder
	n := len(sql)
	for i := 0; i < n; {
		switch {
		case sql[i] == '\'':
			// 跳过开引号；'' 是转义的单引号，到落单的闭引号为止
			i++
			for i < n {
				if sql[i] == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteByte(' ')
		case sql[i] == '-' && i+1 < n && sql[i+1] == '-':
			for i < n && sql[i] != '\n' {
				i++
			}
		case sql[i] == '/' && i+1 < n && sql[i+1] == '*':
			for i+1 < n && !(sql[i] == '*' && sql[i+1] == '/') {
				i++
			}
			i += 2
		default:
			b.WriteByte(sql[i])
			i++
		}
	}
	return b.String()
}
