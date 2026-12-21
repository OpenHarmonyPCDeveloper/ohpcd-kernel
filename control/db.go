package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 数据库引擎与事务边界。
//
// 只支持 PostgreSQL——SQL 里放心用 SKIP LOCKED / jsonb / 枚举类型 / RETURNING。
// 开发 / 测试用真 PG，不用 SQLite 模拟。

// 连接池参数：控制面是单进程，连接数 = poolSize + maxOverflow；
// 生产 PG 默认 max_connections=100，这里留足余量给其它服务。
const (
	poolSize    = 10
	maxOverflow = 10
	poolRecycle = 30 * time.Minute // 空闲连接 30 分钟回收（中间的 pgbouncer / 防火墙可能会掐）
	poolTimeout = 10 * time.Second // 连接全忙时，等一个空闲连接的最长时间（见 InTx）
	pingTimeout = 3 * time.Second
)

// NormalizeDSN：配置里的 `postgresql+asyncpg://` 是 SQLAlchemy 的方言前缀，pgx 只认 `postgresql://`。
func NormalizeDSN(dbURL string) string {
	return strings.Replace(dbURL, "postgresql+asyncpg://", "postgresql://", 1)
}

// OpenPool：打开连接池并探活一次（配置错误、库不可达在这里就炸）。
// 「取连接先 ping 一下」由 pgxpool 在每次 Acquire 时自检（默认每分钟后台探活 + 取出时校验）。
func OpenPool(ctx context.Context, dbURL string) (*pgxpool.Pool, error) {
	return OpenPoolWithLimit(ctx, dbURL, poolSize+maxOverflow)
}

// OpenPoolWithLimit：同 OpenPool，连接数上限由调用方定。验收器独立进程用这个：它拿 ohpcd_verifier 角色连库，
// 那个角色有 CONNECTION LIMIT 5（deploy/verifier-role.sql），一轮里同时只用到两条连接。
func OpenPoolWithLimit(ctx context.Context, dbURL string, maxConns int32) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(NormalizeDSN(dbURL))
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = maxConns
	cfg.MaxConnLifetime = poolRecycle
	cfg.MaxConnIdleTime = poolRecycle
	cfg.HealthCheckPeriod = time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// DBUnreachable：启动时连不上库的报错（连不上库的进程起不来）。正文只有 database unreachable at startup 一句，
// 外加一个粗分类，方便看日志的人分辨
// 是连接串写错、网络不通、超时还是数据库拒绝——不带地址、账号、连接串。控制面与验收器两个进程共用。
func DBUnreachable(err error) error {
	return errors.New("database unreachable at startup" + DBFailureReason(err))
}

// DBFailureReason：连不上库的原因分类（中文，前面带全角冒号；分不出来是空串）——不带地址、账号、连接串。
// 不起控制面、只连一次库的命令（control issue-ticket）拿它拼自己的报错。
func DBFailureReason(err error) string {
	var (
		pgErr    *pgconn.PgError
		parseErr *pgconn.ParseConfigError
		opErr    *net.OpError
		dnsErr   *net.DNSError
	)
	switch {
	case errors.As(err, &parseErr):
		return "：连接串写错了"
	case errors.Is(err, context.DeadlineExceeded):
		return "：连接超时"
	case errors.As(err, &pgErr):
		return fmt.Sprintf("：数据库拒绝了连接（SQLSTATE %s）", pgErr.Code)
	case errors.As(err, &dnsErr):
		return "：主机名解析不出来"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return "：连不上数据库的地址与端口"
	}
	return ""
}

// Ping：健康检查用：SELECT 1。失败只记日志（不带 DSN），返回 false。
func Ping(ctx context.Context, pool *pgxpool.Pool) bool {
	pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		slog.Warn("db ping failed", "err", err)
		return false
	}
	return true
}

// InTx：一个事务边界——正常退出 commit，异常 rollback。
//
// 等空闲连接最多 poolTimeout（连接全忙超过这个时间就报错，而不是无限等），
// 事务本身不受这个时限约束，用调用方的 ctx。fn 返回 *domain.Error 时原样往外传，由 API 层转成信封；其它错误是 500。
//
// fn 拿到的事务对象带「提交之后再做」的机制（AfterCommit）。
//
// fn 里发生 panic 时：先回滚，连接随事务结束归还连接池，再把 panic 原样继续抛出。
func InTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	beginCtx, cancel := context.WithTimeout(ctx, poolTimeout)
	opened, err := pool.Begin(beginCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("取数据库连接 / 开事务失败: %w", err)
	}
	return runTx(ctx, &commitTx{Tx: opened}, fn)
}

// runTx：InTx 在拿到事务之后的那一段——正常退出 commit，fn 返回错误或 panic 都 rollback。拆出来是为了不连库也能测
// panic 的那条路（tx 换成假的）。
func runTx(ctx context.Context, tx pgx.Tx, fn func(tx pgx.Tx) error) error {
	// settled：事务已经由下面的某一条路收尾。fn 里 panic 出来时它还是 false，这里替它回滚；
	// 不调用 recover，panic 照旧往外抛
	settled := false
	defer func() {
		if !settled {
			rollbackQuietly(ctx, tx)
		}
	}()
	if err := fn(tx); err != nil {
		settled = true
		rollbackQuietly(ctx, tx)
		return err
	}
	settled = true
	return tx.Commit(ctx)
}

// rollbackQuietly：回滚；已经结束的事务不算错，别的失败只记日志（不带连接串）。
func rollbackQuietly(ctx context.Context, tx pgx.Tx) {
	if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
		slog.Warn("db rollback failed", "err", rbErr)
	}
}

// JSONArg：进 jsonb 列的实参——先序列化成 JSON 文本（ensure_ascii=False、紧凑分隔符）再绑定。PG 的 jsonb 会按自己的规矩
// 重排键序与空白，存进去的文本形式不影响读回。
func JSONArg(v any) (string, error) {
	return py.Dumps(v)
}

// JSONValue：jsonb 列读回的文本 → 值（数字保留原文，键序按 PG 的输出）。
func JSONValue(text string) (any, error) {
	return py.DecodeJSON([]byte(text))
}
