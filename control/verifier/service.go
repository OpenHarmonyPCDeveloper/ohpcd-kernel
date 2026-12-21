package verifier

// verifier.service——扫描 verifying 任务，逐条判定，推进状态。
//
// 核心不变量：执行侧没有任何写验收结论的入口；completed 只能由本包经 lease 包进入。工位最多把自己的结果
// 标成 verifying（lease.MarkVerifying）。从 verifying 往后只有两条路，都在这里：complete（通过）/
// fail_verification（不过 → 退避重入队或死信）。
//
// 两种运行形态，由 RunOnce 的 commit 参数区分：
//
//	commit == nil   单进程 / 测试：本包在调用方的事务里直接调 lease 包。
//	commit != nil   独立进程：进程用 ohpcd_verifier 角色连库（写不了 tasks），把结论交给 commit；
//	                由它 POST 给控制面内部接口，控制面拿着结论里的 (worker_id, fencing_token) 调
//	                lease 包。fencing 校验在控制面，过期的结论（租约已被回收 / 重派）会被 409 拒掉。
//
// 单个任务的顺序（独立进程形态下这个顺序就是安全性）：
//
//	1 取产物 → 2 求值 → 3 写 verifications（证据）→ 4 审计 verification.passed / failed
//	→ 5 [commit 形态] 提交事务，证据先落库 → 6 推进状态（本地调 lease，或 commit）
//	→ 7 [单进程] 审计 task.completed / requeued / dead_letter
//
// 证据先于状态：控制面在 6 之后、应答之前崩溃的话，任务下一轮会被重新验收、再提交一次；不会出现「任务已完成
// 却查不到验收证据」。
//
// 隔离：每个任务包在一个 SAVEPOINT 里。单个任务的异常（产物读不了、租约已易主、审计被拒……）只回滚它自己，
// 记一条 verification.failed（reason=error / not_applied）后继续下一个。验收器自身的故障**不消耗任务的
// attempts**：出错的任务留在 verifying 下一轮重试；它若持续出错，由 deadline_at 与租约机制兜底，而不是被
// 误判成任务失败。
//
// 事务：commit == nil 时整轮一个事务，由调用方提交；commit 形态下每个任务的证据在自己的事务里写完后提交
// （见上），出错路径的事件也即时提交。不 SELECT ... FOR UPDATE：verifier 角色没有 UPDATE tasks 权限，
// 行锁还会挡住控制面的代续租（lease.SystemRenew）。并发安全全靠 fencing_token——两个验收器同时处理
// 同一任务时，后到的那个被租约守卫拒掉。
//
// 值的形状：规则函数产出的是值模型（整数是 *big.Int）。写进 verifications 用 DumpsJSON（json.dumps 的写法）；
// 进审计链之前换成 JSON 形状（jsonShaped）——审计模块的规范化只认 JSON 形状的值。

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 错误码（verifier_*）。
const (
	// CodeInvalidID：run_once 的入参校验——verifier_id 必须是非空字符串，422。
	CodeInvalidID = "verifier_invalid_id"
	// CodeTaskWithoutOwner：verifying 任务没有租约主人，无法推进状态，409。
	CodeTaskWithoutOwner = "verifier_task_without_owner"
)

const (
	// ActorPrefix：验收器在审计链上的署名前缀——事件署名是 verifier:<verifier_id>。
	ActorPrefix = "verifier"
	// ErrorTextLimit：进 error 的自由文本上限。
	ErrorTextLimit = 300
	// RefTextLimit：detail.result_ref 的上限。
	RefTextLimit = 200
)

// 一个任务的处理结果，直接对应 Stats 的统计键。
const (
	outcomePassed = "passed"
	outcomeFailed = "failed"
	outcomeErrors = "errors"
)

// DefaultBatchLimit：每一轮最多验收多少个任务（Service.BatchLimit 为 0 时的取值）。
// 待验收的任务数不会超过工位的并发位之和，这个上限只是不让清单在一次异常堆积时无界地读进来。
const DefaultBatchLimit = 200

// verifyingStmt：待验收的任务清单。不加 FOR UPDATE（见文件头的「事务」一段）；按进入验收中的先后处理，
// 先进来的先判（verifying_since 为空的排在最后）。
// 每轮最多取 :limit 条。
var verifyingStmt = control.MustCompile(
	"SELECT task_id, result_ref, result_summary, cost, payload, attempts, max_attempts, " +
		"deadline_at, lease_owner, fencing_token FROM tasks WHERE status = 'verifying' " +
		"ORDER BY verifying_since NULLS LAST, created_at, task_id LIMIT :limit")

var insertVerificationStmt = control.MustCompile(
	"INSERT INTO verifications (verification_id, task_id, verifier_id, ruleset_version, " +
		"started_at, finished_at, passed, detail) VALUES " +
		"(:verification_id, CAST(:task_id AS uuid), :verifier_id, :ruleset_version, :started_at, " +
		":finished_at, :passed, CAST(:detail AS jsonb))")

// VerdictSubmission：一次验收的结论——交给控制面去推进状态。字段与请求体模型 VerificationBody 一一对应。
//
// WorkerID / FencingToken 是任务当前的租约主人与令牌：控制面据此调 lease 包，任务若已被回收 / 重派，
// 令牌对不上，这条结论作废。Attempts 是任务**当前**的 attempts（失败处置会在它基础上 +1）。
type VerdictSubmission struct {
	TaskID         string
	WorkerID       string
	FencingToken   int64
	Passed         bool
	Detail         *py.OD // 值模型（整数是 *big.Int）；发请求体前换成 JSON 形状（jsonShaped）
	Attempts       int
	RulesetVersion string
}

// CommitFunc：独立进程形态下交结论的回调（Python 的 commit）——收到错误即视为结论没被采纳。
type CommitFunc func(ctx context.Context, submission *VerdictSubmission) error

// ArtifactGetter：读产物。*storage.ArtifactStore 满足它；测试可以换成一个会出错的替身。
type ArtifactGetter interface {
	Get(ref string) ([]byte, error)
}

// ArtifactDigester：不把产物整个读进内存，只算它的大小与 sha256（*storage.ArtifactStore.Digest）。
// 验收规则对产物只要这两项（见 ArtifactFacts），所以验收器走这个口；只实现 ArtifactGetter 的替身
// 会退回「整份读出来再算」。
type ArtifactDigester interface {
	Digest(ref string) (storage.ArtifactDigest, error)
}

// Stats：一轮的统计。Checked = 本轮处理的任务数 = Passed + Failed + Errors。Passed / Failed 是形成了结论
// 并推进了状态的；Errors 是验收器自己出错的（任务留在 verifying，下一轮重试）。
type Stats struct {
	Checked int
	Passed  int
	Failed  int
	Errors  int
}

// Service：验收服务。零值可用（单进程形态）；独立进程形态还要给 Pool。
//
// 函数字段都是 nil = 真函数。留成字段是为了让测试能替换它们，模拟各种故障（Python 测试里的 monkeypatch）。
type Service struct {
	// Pool：独立进程形态（commit != nil）下，每个任务的事务从这里开。单进程形态不要求。
	Pool *pgxpool.Pool

	// BatchLimit：每一轮最多验收多少个任务（按进入验收中的先后取）；0 = DefaultBatchLimit。
	BatchLimit int

	// Complete / FailVerification：推进状态的两个门面（Python 的 lease.complete / lease.fail_verification）。
	Complete         func(ctx context.Context, tx pgx.Tx, f lease.Fenced) error
	FailVerification func(ctx context.Context, tx pgx.Tx, in lease.Failure) (string, error)

	// Evaluate：规则求值（Python 的 rules.evaluate）。
	Evaluate func(acceptance any, artifact []byte, resultSummary, cost any) (*Verdict, error)

	// RecordTask：往任务链上记事件（Python 的 audit.record_task）。
	RecordTask func(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error)

	// Now / NewID：时钟与主键。
	Now   func() time.Time
	NewID func() (control.UUID, error)
}

func (s *Service) complete(ctx context.Context, tx pgx.Tx, f lease.Fenced) error {
	if s.Complete != nil {
		return s.Complete(ctx, tx, f)
	}
	return lease.Complete(ctx, tx, f)
}

// completeChecked：验收通过时推进状态，返回任务的结局（lease.OutcomeCompleted / lease.OutcomeCancelled）。
// 注入了 Complete 替身的测试照旧走替身，结局一律按「完成」。
func (s *Service) completeChecked(ctx context.Context, tx pgx.Tx, f lease.Fenced) (string, error) {
	if s.Complete != nil {
		if err := s.Complete(ctx, tx, f); err != nil {
			return "", err
		}
		return lease.OutcomeCompleted, nil
	}
	return lease.CompleteChecked(ctx, tx, f)
}

func (s *Service) failVerification(ctx context.Context, tx pgx.Tx, in lease.Failure) (string, error) {
	if s.FailVerification != nil {
		return s.FailVerification(ctx, tx, in)
	}
	return lease.FailVerification(ctx, tx, in)
}

func (s *Service) evaluate(acceptance any, artifact []byte, resultSummary, cost any) (*Verdict, error) {
	if s.Evaluate != nil {
		return s.Evaluate(acceptance, artifact, resultSummary, cost)
	}
	return Evaluate(acceptance, artifact, resultSummary, cost)
}

func (s *Service) recordTask(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
	if s.RecordTask != nil {
		return s.RecordTask(ctx, tx, taskID, e)
	}
	return audit.RecordTask(ctx, tx, taskID, e)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Service) newID() (control.UUID, error) {
	if s.NewID != nil {
		return s.NewID()
	}
	return control.NewUUID4()
}

// verifyingRow：_VERIFYING 读出的一行。JSON 列已经解成 py.DecodeJSONOrdered 的形状（数字是 json.Number），
// 用之前过 FromJSON 换成值模型；SQL NULL 与 JSON null 都是 nil。
type verifyingRow struct {
	TaskID        control.UUID
	ResultRef     *string
	ResultSummary any
	Cost          any
	Payload       any
	Attempts      int
	MaxAttempts   int
	DeadlineAt    *time.Time
	LeaseOwner    *string
	FencingToken  int64
}

// RunOnce：跑一轮，验收所有 status='verifying' 的任务。单个任务的异常只影响它自己的统计，不影响其它任务，
// 也不向外抛。
//
// tx：读任务清单用的事务。
//
// commit == nil（单进程形态）：所有任务都在 tx 里处理，RunOnce 不提交——调用方负责在返回后提交或回滚。
//
// commit != nil（独立进程形态）：tx 只用来读清单；每个任务的证据写完后即提交（事务从 s.Pool 开），再去推进
// 状态——提交结论时证据已经对别的连接可见。出错路径的事件也另开事务写、即时提交。
//
// 证据在另一个事务里写入，所以 tx 里不能留着未提交的改动——外键检查会等那些改动提交，而 tx 的主人正等着这一轮结束。
func (s *Service) RunOnce(ctx context.Context, tx pgx.Tx, store ArtifactGetter, verifierID string, commit CommitFunc) (Stats, error) {
	if strings.TrimSpace(verifierID) == "" {
		return Stats{}, domain.Validation("verifier_id 必须是非空字符串").WithCode(CodeInvalidID)
	}
	if commit != nil && s.Pool == nil {
		return Stats{}, errors.New("独立进程形态需要连接池：Service.Pool 没有设置")
	}
	rows, err := s.verifying(ctx, tx)
	if err != nil {
		return Stats{}, err
	}
	stats := Stats{}
	for i := range rows {
		stats.Checked++
		switch s.verifyOne(ctx, tx, &rows[i], store, verifierID, commit) {
		case outcomePassed:
			stats.Passed++
		case outcomeFailed:
			stats.Failed++
		default:
			stats.Errors++
		}
	}
	return stats, nil
}

// batchLimit：每一轮的清单上限。
func (s *Service) batchLimit() int {
	if s.BatchLimit > 0 {
		return s.BatchLimit
	}
	return DefaultBatchLimit
}

// verifying：读出待验收的任务（rows 全部读完再放下一条语句——同一个事务里留着没读完的结果集，下一条会卡住）。
func (s *Service) verifying(ctx context.Context, tx pgx.Tx) ([]verifyingRow, error) {
	rows, err := tx.Query(ctx, verifyingStmt.SQL, s.batchLimit())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []verifyingRow{}
	for rows.Next() {
		var (
			row      verifyingRow
			ref      pgtype.Text
			summary  *string
			cost     string
			payload  string
			deadline pgtype.Timestamptz
			owner    pgtype.UUID
		)
		if err := rows.Scan(&row.TaskID, &ref, &summary, &cost, &payload, &row.Attempts, &row.MaxAttempts,
			&deadline, &owner, &row.FencingToken); err != nil {
			return nil, err
		}
		if ref.Valid {
			text := ref.String
			row.ResultRef = &text
		}
		if summary != nil {
			if row.ResultSummary, err = py.DecodeJSONOrdered([]byte(*summary)); err != nil {
				return nil, fmt.Errorf("任务的 result_summary 不是合法 JSON: %w", err)
			}
		}
		if row.Cost, err = py.DecodeJSONOrdered([]byte(cost)); err != nil {
			return nil, fmt.Errorf("任务的 cost 不是合法 JSON: %w", err)
		}
		if row.Payload, err = py.DecodeJSONOrdered([]byte(payload)); err != nil {
			return nil, fmt.Errorf("任务的 payload 不是合法 JSON: %w", err)
		}
		if deadline.Valid {
			at := deadline.Time.UTC()
			row.DeadlineAt = &at
		}
		if owner.Valid {
			text := owner.String()
			row.LeaseOwner = &text
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// verifyOne：验收一个任务，返回 outcomePassed / outcomeFailed / outcomeErrors。
func (s *Service) verifyOne(ctx context.Context, tx pgx.Tx, row *verifyingRow, store ArtifactGetter, verifierID string, commit CommitFunc) string {
	durable := commit != nil
	actor := ActorPrefix + ":" + verifierID
	startedAt := s.now()
	var (
		submission *VerdictSubmission
		verdictErr *string // Python 的 error：None（通过）或一句文案
	)
	// 1–5：取产物 → 求值 → 写证据 → 审计。独立进程形态下这一步的事务在结束时提交——证据先落库，再去推进状态。
	err := s.step(ctx, tx, durable, func(tx pgx.Tx) error {
		var err error
		submission, verdictErr, err = s.judge(ctx, tx, row, store, verifierID, actor, startedAt)
		return err
	})
	if err != nil {
		s.recordError(ctx, tx, row, verifierID, err, "error", durable)
		return outcomeErrors
	}
	// 6（单进程形态连同 7）：推进状态。
	if commit == nil {
		err = control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
			_, err := s.applyLocally(ctx, tx, submission, row, actor, verdictErr)
			return err
		})
	} else {
		err = commit(ctx, submission)
	}
	if err != nil {
		s.recordError(ctx, tx, row, verifierID, err, "not_applied", durable)
		return outcomeErrors
	}
	if submission.Passed {
		return outcomePassed
	}
	return outcomeFailed
}

// step：一个任务的一步。单进程形态：在调用方的事务里包一个保存点，不提交；独立进程形态：从连接池开一个事务，
// fn 正常结束就提交，出错整个回滚（Python 里是回滚到保存点、再由后面的步骤提交——证据一行都不留，结果相同）。
func (s *Service) step(ctx context.Context, tx pgx.Tx, durable bool, fn func(tx pgx.Tx) error) error {
	if !durable {
		return control.InSavepoint(ctx, tx, fn)
	}
	return control.InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		return control.InSavepoint(ctx, tx, fn)
	})
}

// judge：形成结论——取产物、求值、写证据、审计。在保存点里跑；任何错误都交给调用方按「这个任务出错」处理。
// 返回结论，以及不过时的 error 文案（通过时为 nil）。
func (s *Service) judge(ctx context.Context, tx pgx.Tx, row *verifyingRow, store ArtifactGetter, verifierID, actor string,
	startedAt time.Time) (*VerdictSubmission, *string, error) {
	taskID := row.TaskID.String()
	acceptance := acceptanceOf(FromJSON(row.Payload))
	resultSummary, cost := FromJSON(row.ResultSummary), FromJSON(row.Cost)
	var (
		verdict *Verdict
		missing string
		present bool // 产物在不在（Python 的 artifact is not None）
		err     error
	)
	if s.Evaluate != nil {
		// 测试替身按字节收产物（规则金样逐字对着 Evaluate 的入参）：这一条路把产物整个读进内存。
		var artifact []byte
		if artifact, missing, err = loadArtifact(store, row.ResultRef); err != nil {
			return nil, nil, err
		}
		present = artifact != nil
		verdict, err = s.evaluate(acceptance, artifact, resultSummary, cost)
	} else {
		// 生产路径：产物流式读过一遍，内存里只留大小与 sha256
		var facts ArtifactFacts
		if facts, missing, err = loadArtifactFacts(store, row.ResultRef); err != nil {
			return nil, nil, err
		}
		present = facts.Present
		verdict, err = EvaluateFacts(acceptance, facts, resultSummary, cost)
	}
	if err != nil {
		return nil, nil, err
	}
	if !present {
		verdict = ForceArtifactMissing(verdict, missing)
	}
	var verdictErr *string
	if !verdict.Passed {
		// 规格书约定：产物缺失的 error 就是这一句；其余列出没过的规则
		text := "artifact missing"
		if present {
			text = FailureReason(verdict)
		}
		verdictErr = &text
	}
	checks := make([]any, 0, len(verdict.Checks))
	for _, check := range verdict.Checks {
		checks = append(checks, check.Dict())
	}
	// detail 是值模型里的字典：整数用 *big.Int（DumpsJSON 只认值模型里的类型）
	detail := py.NewOD(
		"result_ref", briefOpt(row.ResultRef, RefTextLimit),
		"fencing_token", new(big.Int).SetInt64(row.FencingToken),
		"attempts", new(big.Int).SetInt64(int64(row.Attempts)),
		"checks", checks,
	)
	if verdictErr != nil {
		detail.Set("error", *verdictErr)
	}
	detailText, err := DumpsJSON(detail)
	if err != nil {
		return nil, nil, err
	}
	verificationID, err := s.newID()
	if err != nil {
		return nil, nil, err
	}
	values, err := insertVerificationStmt.Args(map[string]any{
		"verification_id": verificationID,
		"task_id":         row.TaskID,
		"verifier_id":     verifierID,
		"ruleset_version": RulesetVersion,
		"started_at":      startedAt,
		"finished_at":     s.now(),
		"passed":          verdict.Passed,
		"detail":          detailText,
	})
	if err != nil {
		return nil, nil, err
	}
	if _, err = tx.Exec(ctx, insertVerificationStmt.SQL, values...); err != nil {
		return nil, nil, err
	}
	// 审计载荷与 detail 里的 checks 是同一份内容；这里要是 JSON 形状的值
	checksJSON, err := jsonShaped(checks)
	if err != nil {
		return nil, nil, err
	}
	eventType := audit.VerificationFailed
	if verdict.Passed {
		eventType = audit.VerificationPassed
	}
	if _, err = s.recordTask(ctx, tx, taskID, audit.Entry{
		Type:  eventType,
		Actor: actor,
		Payload: py.NewOD(
			"verifier_id", verifierID,
			"ruleset_version", RulesetVersion,
			"verification_id", verificationID.String(),
			"passed", verdict.Passed,
			"fencing_token", row.FencingToken,
			"attempts", row.Attempts,
			"checks", checksJSON,
		),
	}); err != nil {
		return nil, nil, err
	}
	owner, err := ownerOf(row)
	if err != nil {
		return nil, nil, err
	}
	return &VerdictSubmission{
		TaskID:         taskID,
		WorkerID:       owner,
		FencingToken:   row.FencingToken,
		Passed:         verdict.Passed,
		Detail:         detail,
		Attempts:       row.Attempts,
		RulesetVersion: RulesetVersion,
	}, verdictErr, nil
}

// applyLocally：单进程形态——直接经 lease 门面推进状态，并记下任务链上的落点事件。返回最终状态名。
func (s *Service) applyLocally(ctx context.Context, tx pgx.Tx, submission *VerdictSubmission, row *verifyingRow,
	actor string, verdictErr *string) (string, error) {
	fenced := lease.Fenced{TaskID: submission.TaskID, WorkerID: submission.WorkerID, FencingToken: submission.FencingToken}
	var (
		final string
		err   error
	)
	if submission.Passed {
		final, err = s.completeChecked(ctx, tx, fenced)
	} else {
		// 没通过时 error 一定已赋值；这里只是兜底
		text := "verification failed"
		if verdictErr != nil {
			text = *verdictErr
		}
		final, err = s.failVerification(ctx, tx, lease.Failure{
			Fenced:      fenced,
			Error:       text,
			MaxAttempts: row.MaxAttempts,
			DeadlineAt:  row.DeadlineAt,
			Attempts:    submission.Attempts,
		})
	}
	if err != nil {
		return "", err
	}
	var event string
	switch final {
	case "completed":
		event = audit.TaskCompleted
	case lease.OutcomeCancelled:
		// 验收通过时任务已被请求取消：按取消终结了
		event = audit.TaskCancelled
	case "queued":
		event = audit.TaskRequeued
	case "dead_letter":
		event = audit.TaskDeadLetter
	}
	if _, err = s.recordTask(ctx, tx, submission.TaskID, audit.Entry{
		Type:    event,
		Actor:   actor,
		Payload: py.NewOD("final_status", final, "fencing_token", submission.FencingToken),
	}); err != nil {
		return "", err
	}
	return final, nil
}

// recordError：出错的任务留痕后继续。连留痕都失败（库也坏了）只打日志——不再往上抛。
//
// reason：error = 还没来得及形成结论（取产物 / 求值 / 写证据时出错）；
// not_applied = 结论已入库，但没能推进状态（租约易主、控制面拒收或不可达）。
//
// durable：独立进程形态——留痕另开事务写、即时提交。单进程形态写进调用方的事务，不提交。
func (s *Service) recordError(ctx context.Context, tx pgx.Tx, row *verifyingRow, verifierID string, exc error, reason string, durable bool) {
	taskID := row.TaskID.String()
	slog.Warn("verification "+reason+" for task "+taskID, "err", briefText(exc.Error(), ErrorTextLimit))
	var err error
	if durable {
		err = control.InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			return s.recordErrorIn(ctx, tx, row, verifierID, exc, reason)
		})
	} else {
		err = s.recordErrorIn(ctx, tx, row, verifierID, exc, reason)
	}
	if err != nil {
		slog.Error("cannot record verification error for task "+taskID, "err", err)
	}
}

func (s *Service) recordErrorIn(ctx context.Context, tx pgx.Tx, row *verifyingRow, verifierID string, exc error, reason string) error {
	return control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
		_, err := s.recordTask(ctx, tx, row.TaskID.String(), audit.Entry{
			Type:  audit.VerificationFailed,
			Actor: ActorPrefix + ":" + verifierID,
			Payload: py.NewOD(
				"verifier_id", verifierID,
				"ruleset_version", RulesetVersion,
				"reason", reason,
				"error", briefText(errorBrief(exc), ErrorTextLimit),
				"fencing_token", row.FencingToken,
			),
		})
		return err
	})
}

// briefText：进 error / detail 的自由文本——有界，且不含 NUL（JSONB 不接受）。按字符截，与 Python 同长。
func briefText(text string, limit int) string {
	text = strings.ReplaceAll(text, "\x00", "")
	if py.Len(text) <= limit {
		return text
	}
	return py.Trunc(text, limit) + "…"
}

// briefOpt：briefText 的可空版本——nil 还是 nil（detail.result_ref 在引用为空时是 None）。
func briefOpt(text *string, limit int) any {
	if text == nil {
		return nil
	}
	return briefText(*text, limit)
}

// errorBrief：Python 写的是 f"{type(exc).__name__}: {exc}"。Go 这边领域错误同属一个类型，区分它们的是
// 错误码——所以领域错误写成「错误码: 文案」，其余错误写「类型名: 文案」。
func errorBrief(err error) string {
	var e *domain.Error
	if errors.As(err, &e) {
		return e.Code + ": " + e.Message
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", err), "*") + ": " + err.Error()
}

// acceptanceOf：payload.acceptance；缺失或不是对象 → {}（只要求有产物）。
func acceptanceOf(payload any) *py.OD {
	dict, ok := payload.(*py.OD)
	if !ok || dict == nil {
		return py.NewOD()
	}
	acceptance, _ := dict.Get("acceptance")
	section, ok := acceptance.(*py.OD)
	if !ok || section == nil {
		return py.NewOD()
	}
	return section
}

// ownerOf：任务当前的租约主人。verifying 任务一定有租约；没有就是数据坏了，无法推进状态。
func ownerOf(row *verifyingRow) (string, error) {
	if row.LeaseOwner == nil {
		return "", domain.NewError(409, CodeTaskWithoutOwner, "verifying 任务没有租约主人，无法推进状态")
	}
	return *row.LeaseOwner, nil
}

// loadArtifact：返回 (产物字节, 缺失原因)。
//
// 引用为空 / 文件不存在 / 引用不合约定都算「缺失」——这是执行侧的问题，计进任务的 attempts；
// 磁盘 IO 错误、文件超限则是验收器这边的问题，原样向上抛（任务不动）。
func loadArtifact(store ArtifactGetter, ref *string) ([]byte, string, error) {
	if ref == nil || strings.TrimSpace(*ref) == "" {
		return nil, "result_ref is empty", nil
	}
	data, err := store.Get(*ref)
	if err == nil {
		return data, "", nil
	}
	var e *domain.Error
	if errors.As(err, &e) {
		switch {
		case e.Status == 404: // Python 接的是 NotFound 这个类
			return nil, "artifact not found in store", nil
		case e.Status == 422 && e.Code == storage.CodeInvalidRef:
			return nil, "invalid artifact ref", nil
		}
	}
	return nil, "", err
}

// loadArtifactFacts：同 loadArtifact 的判定，但不把产物读进内存——返回 (产物的大小与摘要, 缺失原因)。
// 「缺失」与「验收器出错」的划分与 loadArtifact 完全相同：引用为空 / 文件不存在 / 引用不合约定算缺失，
// 磁盘 IO 错误、文件超限原样向上抛。store 只实现 ArtifactGetter 时退回整份读取（测试替身）。
func loadArtifactFacts(store ArtifactGetter, ref *string) (ArtifactFacts, string, error) {
	if ref == nil || strings.TrimSpace(*ref) == "" {
		return ArtifactFacts{}, "result_ref is empty", nil
	}
	digester, ok := store.(ArtifactDigester)
	if !ok {
		data, missing, err := loadArtifact(store, ref)
		if err != nil || data == nil {
			return ArtifactFacts{}, missing, err
		}
		return factsOf(data), "", nil
	}
	digest, err := digester.Digest(*ref)
	if err == nil {
		return ArtifactFacts{Present: true, Size: digest.Size, SHA256: digest.SHA256}, "", nil
	}
	var e *domain.Error
	if errors.As(err, &e) {
		switch {
		case e.Status == 404: // 与 loadArtifact 同：NotFound 算缺失
			return ArtifactFacts{}, "artifact not found in store", nil
		case e.Status == 422 && e.Code == storage.CodeInvalidRef:
			return ArtifactFacts{}, "invalid artifact ref", nil
		}
	}
	return ArtifactFacts{}, "", err
}

// jsonShaped：值模型里的值换成 JSON 形状（整数与小数都是 json.Number、对象是保序字典）——审计模块只认这种形状。
func jsonShaped(v any) (any, error) {
	text, err := DumpsJSON(v)
	if err != nil {
		return nil, err
	}
	return py.DecodeJSONOrdered([]byte(text))
}
