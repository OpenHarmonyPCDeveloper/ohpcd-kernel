// 仓库「能不能让工位直接向托管平台取源码」的记录与刷新（Runner 协议 1.2）。
//
// 控制面在认领应答里要不要带 source，取决于这个仓库在托管平台上是公开还是私有、平台支持哪种取法。这两件事只有
// 托管平台知道，所以由接入层去问（POST /v1/repos/source-direct，平台令牌只在接入层进程里用），控制面把答案记在
// 仓库登记表上（repositories.visibility、source_supported、source_method、source_archive_prefix、source_git_url，
// 外加 visibility_checked_at）。认领与换限时下载地址时只读这张表，不在请求里回调接入层。
//
// 答案怎么来：
//   - 登记仓库时叫醒刷新循环（registry.UpsertRepository → control.NotifySourceRefresh），它马上问一次；
//   - 之后定时刷新：每个仓库至多 24 小时问一次（visibility_checked_at 超过 24 小时才算到期），每轮至多问
//     SourceRefreshBatch 个，到期最久的排在前面；
//   - 问不到（接入层没配、连不上、平台限流或故障）不动这一行——上一次问到的答案原样留着用，过一会儿再问。
//
// 问接入层是 HTTP 调用，所以不放进登记仓库的事务，也不放进巡检循环（scheduler.Loops.Run）的事务：刷新是独立
// 的一个循环（SourceRefresh.Run，同功能包登记的放行循环一样），由 app.Start 起在另一个协程里。

package repos

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
)

// 刷新的节奏。
const (
	// SourceRefreshMaxAge：问到的答案按多长时间算过期。每个仓库至多这么久问一次。
	SourceRefreshMaxAge = 24 * time.Hour
	// SourceRefreshBatch：一轮至多问几个仓库（接入层每个仓库要向托管平台发一次请求，不能一口气全问）。
	SourceRefreshBatch = 50
	// SourceRefreshInterval：没有人叫醒时，隔多久看一眼有没有到期的仓库。没有到期的一轮只有一条查询。
	SourceRefreshInterval = time.Minute
	// SourceRefreshRetryWait：问失败的仓库过多久再问。连续失败就一次比一次等得久（翻倍，最长到 MaxAge）。
	SourceRefreshRetryWait = 5 * time.Minute
)

// SourceDirectAnswer：向接入层问到的答案——这个仓库能不能让工位直连取源码、用什么取法（接入层
// POST /v1/repos/source-direct 的应答）。
type SourceDirectAnswer struct {
	// Provider：接入层认定的托管平台（github / atomgit）。
	Provider string
	// Visibility：public / private。接入层回答 unknown（仓库不存在、令牌无权看到它、本地目录模式）时是空串。
	Visibility string
	// Supported：能不能直连。为假时下面三项是空串。
	Supported        bool
	Method           string // archive（按提交号取归档）/ git（用 git 按提交号浅取）
	ArchiveURLPrefix string
	GitURL           string
}

// SourceDirectAsker：问接入层的那一步。实现由功能包带来（CI 的接入层出站客户端），装配时交给 api.Services.SourceAsker；
// 本包不认识任何功能包，由装配层转一道。
type SourceDirectAsker interface {
	RepoSourceDirect(ctx context.Context, repo, provider string) (*SourceDirectAnswer, error)
}

// SourceAskReady：问接入层的入口可以另外实现这一个方法，说明「现在能不能问」。接入层没配齐时批准接入与手动重新识别照常经
// 入口去问、得到入口给的「没配接入层」那个错；仓库目录的刷新循环（SourceRefresh）据此不起——问了只会一遍遍地得到同一个错。
// 入口没有实现时当作能问。
type SourceAskReady interface {
	SourceAskReady() bool
}

// AskReady：问接入层的入口现在能不能问（见 SourceAskReady）。
func AskReady(asker SourceDirectAsker) bool {
	ready, ok := asker.(SourceAskReady)
	return !ok || ready.SourceAskReady()
}

// ─────────────────────────────────────────────────────────────
// 读：认领与换限时下载地址时用
// ─────────────────────────────────────────────────────────────

// sourceCols：仓库登记表上与源码直连有关的几列。repoCols 的列集被金样钉着，不加列。
// 这几列都是可空的（空 = 还没问到），读出来时折成「不知道 / 不能直连 / 空串」。
const sourceCols = `
    SELECT repo_id, provider, full_name, COALESCE(visibility, ''), COALESCE(source_supported, FALSE),
           COALESCE(source_method, ''), COALESCE(source_archive_prefix, ''), COALESCE(source_git_url, '')
    FROM repositories `

var (
	sourceDirectFor = control.MustCompile(sourceCols +
		"WHERE tenant_id = CAST(:tenant_id AS uuid) AND provider = :provider AND full_name = :full_name")
	// 任务描述里没写平台的是加这个字段之前入库的：只在租户里按仓库名找
	sourceDirectByName = control.MustCompile(sourceCols +
		"WHERE tenant_id = CAST(:tenant_id AS uuid) AND full_name = :full_name ORDER BY repo_id LIMIT 1")

	// 到期的仓库：从没问过的排在最前面，其次最久没问的。多取一些——其中有的还在失败后的等待期里（见 Once）。
	sourceRefreshDue = control.MustCompile(`
    SELECT repo_id, provider, full_name FROM repositories
    WHERE visibility_checked_at IS NULL OR visibility_checked_at < :before
    ORDER BY visibility_checked_at ASC NULLS FIRST, full_name, repo_id
    LIMIT :limit`)

	// 把问到的答案记下来。visibility 空 = 不知道（NULL）。
	sourceRefreshSave = control.MustCompile(`
    UPDATE repositories
    SET visibility = :visibility, visibility_checked_at = :checked_at,
        source_supported = :supported, source_method = :method,
        source_archive_prefix = :archive_prefix, source_git_url = :git_url
    WHERE repo_id = CAST(:repo_id AS uuid)`)
)

// SourceDirectFacts：一个仓库记住的源码直连信息。
type SourceDirectFacts struct {
	RepoID   string
	Provider string
	FullName string
	// Visibility：public / private；空串 = 还不知道（没问过，或上次接入层回答 unknown）。
	Visibility       string
	Supported        bool
	Method           string
	ArchiveURLPrefix string
	GitURL           string
}

// SourceDirectFor：按平台与仓库名取一个仓库的源码直连信息（认领时决定应答里带不带 source、换限时下载地址时用）。
// provider 是空串时只按仓库名在租户里找。没有登记过这个仓库 → (nil, nil)。
func SourceDirectFor(ctx context.Context, tx pgx.Tx, tenantID, provider, fullName string) (*SourceDirectFacts, error) {
	var (
		stmt *control.Stmt
		args map[string]any
	)
	if provider != "" {
		stmt, args = sourceDirectFor, map[string]any{"tenant_id": tenantID, "provider": provider, "full_name": fullName}
	} else {
		stmt, args = sourceDirectByName, map[string]any{"tenant_id": tenantID, "full_name": fullName}
	}
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	var (
		facts  SourceDirectFacts
		repoID control.UUID
	)
	err = tx.QueryRow(ctx, stmt.SQL, values...).Scan(&repoID, &facts.Provider, &facts.FullName, &facts.Visibility,
		&facts.Supported, &facts.Method, &facts.ArchiveURLPrefix, &facts.GitURL)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	facts.RepoID = repoID.String()
	return &facts, nil
}

// ─────────────────────────────────────────────────────────────
// 刷新循环
// ─────────────────────────────────────────────────────────────

// SourceRefresh：仓库源码直连信息的刷新循环（见文件头的说明）。
type SourceRefresh struct {
	// Pool：控制面库。取到期仓库、记答案各开一个很短的事务；问接入层时不占连接。
	Pool *pgxpool.Pool
	// Ask：问接入层的那一步。
	Ask SourceDirectAsker
	// Interval / Batch / MaxAge / RetryWait：见上面的常量；0 = 用常量的值。
	Interval  time.Duration
	Batch     int
	MaxAge    time.Duration
	RetryWait time.Duration
	// Now：时钟。nil → time.Now。
	Now func() time.Time
	// Wake：登记仓库后的唤醒信号。nil → control.SourceRefreshWake()。
	Wake <-chan struct{}
	// OnRound：一轮结束时的回调（问了几个、记下几个、失败几个，以及这一轮本身的错误）。nil → slog。
	OnRound func(asked, refreshed, failed int, err error)

	// 测试口子（同包的单测换）：取到期仓库、记答案。nil = 真函数。
	testDue  func(ctx context.Context, before time.Time, limit int) ([]sourceCandidate, error)
	testSave func(ctx context.Context, repoID string, answer *SourceDirectAnswer, at time.Time) error

	mu    sync.Mutex
	retry map[string]sourceRetry // 还在失败后的等待期里的仓库
}

// sourceCandidate：一个到期该问的仓库。
type sourceCandidate struct {
	repoID, provider, fullName string
}

// sourceRetry：问失败之后什么时候可以再问、已经连续失败了几次。
type sourceRetry struct {
	at       time.Time
	failures int
}

// Validate：接线检查——连接池与问接入层的那一步都必须有。
func (r *SourceRefresh) Validate() error {
	if r.Pool == nil && r.testDue == nil {
		return errWiring("源码直连刷新：没有给数据库连接池")
	}
	if r.Ask == nil {
		return errWiring("源码直连刷新：没有接「问接入层」的那一步")
	}
	return nil
}

func (r *SourceRefresh) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *SourceRefresh) interval() time.Duration {
	if r.Interval > 0 {
		return r.Interval
	}
	return SourceRefreshInterval
}

func (r *SourceRefresh) batch() int {
	if r.Batch > 0 {
		return r.Batch
	}
	return SourceRefreshBatch
}

func (r *SourceRefresh) maxAge() time.Duration {
	if r.MaxAge > 0 {
		return r.MaxAge
	}
	return SourceRefreshMaxAge
}

func (r *SourceRefresh) retryWait() time.Duration {
	if r.RetryWait > 0 {
		return r.RetryWait
	}
	return SourceRefreshRetryWait
}

func (r *SourceRefresh) wake() <-chan struct{} {
	if r.Wake != nil {
		return r.Wake
	}
	return control.SourceRefreshWake()
}

// due：到期该问的仓库（至多 limit 个）。
func (r *SourceRefresh) due(ctx context.Context, before time.Time, limit int) ([]sourceCandidate, error) {
	if r.testDue != nil {
		return r.testDue(ctx, before, limit)
	}
	var out []sourceCandidate
	err := control.InTx(ctx, r.Pool, func(tx pgx.Tx) error {
		values, err := sourceRefreshDue.Args(map[string]any{"before": before, "limit": limit})
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, sourceRefreshDue.SQL, values...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c sourceCandidate
			var repoID control.UUID
			if err := rows.Scan(&repoID, &c.provider, &c.fullName); err != nil {
				return err
			}
			c.repoID = repoID.String()
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// save：把问到的答案记到仓库行上（visibility 等几列，以及 ADR-008 的公开 / 私有与对外展示，见 visibility_pg.go）。
// 后台刷新没有经手人：审计里的 actor 是 system。
func (r *SourceRefresh) save(ctx context.Context, repoID string, answer *SourceDirectAnswer, at time.Time) error {
	if r.testSave != nil {
		return r.testSave(ctx, repoID, answer, at)
	}
	rid, err := control.ParseUUID(repoID)
	if err != nil {
		return err
	}
	return control.InTx(ctx, r.Pool, func(tx pgx.Tx) error {
		_, err := RecordSourceDirect(ctx, tx, rid, answer, at, audit.SystemActor)
		return err
	})
}

// waiting：这个仓库是否还在失败后的等待期里。
func (r *SourceRefresh) waiting(repoID string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.retry == nil {
		return false
	}
	wait, ok := r.retry[repoID]
	return ok && now.Before(wait.at)
}

// waitingCount：还在失败后的等待期里的仓库数（取到期仓库时按它多取几行）。
func (r *SourceRefresh) waitingCount() int {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, wait := range r.retry {
		if now.Before(wait.at) {
			n++
		}
	}
	return n
}

// failed：记下一次失败——从现在起等一会儿再问；连续失败越多次等得越久（翻倍，最长 MaxAge）。
func (r *SourceRefresh) failed(repoID string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.retry == nil {
		r.retry = map[string]sourceRetry{}
	}
	failures := r.retry[repoID].failures + 1
	wait := r.retryWait()
	for i := 1; i < failures && wait < r.maxAge(); i++ {
		wait *= 2
	}
	if wait > r.maxAge() {
		wait = r.maxAge()
	}
	r.retry[repoID] = sourceRetry{at: now.Add(wait), failures: failures}
}

// succeeded：问到了就不再等。
func (r *SourceRefresh) succeeded(repoID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.retry, repoID)
}

// Once：刷新的一轮。返回这一轮问了几个仓库、记下了几个、失败几个。单个仓库问不到不算这一轮失败（只是留在
// 等待期里，下次再问）；这一轮自己的错误只有「取到期仓库时数据库出错」与「调用方取消了请求」两种。
func (r *SourceRefresh) Once(ctx context.Context) (asked, refreshed, failed int, err error) {
	if err := r.Validate(); err != nil {
		return 0, 0, 0, err
	}
	now := r.now()
	limit := r.batch()
	// 还在等待期里的仓库也会被取出来（它们的上次询问时间没有变，排在最前面），所以多取一些，等待期里的不占名额
	due, err := r.due(ctx, now.Add(-r.maxAge()), limit+r.waitingCount())
	if err != nil {
		return 0, 0, 0, err
	}
	consecutive := 0 // 连着几个没问到：接入层多半连不上，这一轮不再往下问
	for _, one := range due {
		if asked >= limit {
			break
		}
		if r.waiting(one.repoID, now) {
			continue // 上次没问到，还在等：这一轮不问它，也不占这一轮的名额
		}
		if consecutive >= sourceGiveUp {
			break
		}
		asked++
		answer, askErr := r.Ask.RepoSourceDirect(ctx, one.fullName, one.provider)
		if askErr == nil {
			askErr = r.save(ctx, one.repoID, answer, now)
		}
		if askErr != nil {
			if ctx.Err() != nil {
				// 调用方取消了：不再问下去，取消的原因原样交回
				return asked, refreshed, failed, ctx.Err()
			}
			failed++
			consecutive++
			r.failed(one.repoID, now)
			slog.Warn("仓库的源码直连信息没有刷新，上一次的答案留着用", "repo_id", one.repoID,
				"provider", one.provider, "err", askErr)
			continue
		}
		consecutive = 0
		refreshed++
		r.succeeded(one.repoID)
	}
	return asked, refreshed, failed, nil
}

// sourceGiveUp：一轮里连着这么多个仓库都没问到就停——多半是接入层连不上或者托管平台出了故障，不必把这一轮的
// 名额都用超时耗完。它们各自进入等待期，下一轮先问排在后面的。
const sourceGiveUp = 3

// Run：常驻的刷新循环。有人叫醒（登记了仓库）就看一轮；没有人叫醒时每隔 Interval 看一眼有没有到期的。一轮失败
// 只记日志，不影响下一轮；ctx 取消后返回 nil。接线不对立即返回（app 装配时总是接好的）。
func (r *SourceRefresh) Run(ctx context.Context) error {
	if err := r.Validate(); err != nil {
		return err
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		asked, refreshed, failed, err := r.Once(ctx)
		if err != nil && ctx.Err() == nil {
			r.roundError(err)
		} else if err == nil && (asked > 0 || failed > 0) {
			r.roundDone(asked, refreshed, failed)
		}
		timer := time.NewTimer(r.interval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-r.wake():
			// 几个仓库接连登记时合成一轮；登记的事务提交之后才会叫醒，这里不必再等提交
			timer.Stop()
			settle := time.NewTimer(sourceWakeSettle)
			select {
			case <-ctx.Done():
				settle.Stop()
				return nil
			case <-settle.C:
			}
		case <-timer.C:
		}
	}
}

// sourceWakeSettle：被叫醒之后稍等一下再问，把同一批登记的仓库合成一轮。
const sourceWakeSettle = 200 * time.Millisecond

func (r *SourceRefresh) roundDone(asked, refreshed, failed int) {
	if r.OnRound != nil {
		r.OnRound(asked, refreshed, failed, nil)
		return
	}
	slog.Info("刷新了仓库的源码直连信息", "asked", asked, "refreshed", refreshed, "failed", failed)
}

func (r *SourceRefresh) roundError(err error) {
	if r.OnRound != nil {
		r.OnRound(0, 0, 0, err)
		return
	}
	slog.Error("control-plane source refresh round failed", "err", err)
}
