package credential

// 按任务的短期凭据（Runner 协议 1.3）里连库的部分：签发、校验、心跳换新、吊销与审计。
//
// 凭据能不能用分两层：真正起作用的是「任务此刻仍在这台工位手上、并且是同一代」——
// AuthenticateTask 每个请求都查一遍；到期时间只是兜底。所以任务以任何方式离开工位（上报结果或失败、被取消、
// 租约过期、交还工位、被重新认领、管理员吊销工位），凭据立刻不能用，与到期时间无关。显式吊销（下面的一组
// revoke）是为了收尾和留痕：吊销语句写在 RevokeForTask、RevokeWorker 与重新认领时作废上一轮授权的那一段里
// （见 service_pg.go），现有的调用点不用改、也不会漏。
//
// 数据库里只有令牌的摘要（task_credentials.token_hash，取证用），认证按令牌里的签发编号 jti 查记录。
// 审计只记标识、时间与原因，永不记凭据：task_credential.issued / revoked 记在任务链上，
// task_credential.rejected 记在凭据里那个工位的工位链上。
//
// 事务边界由调用方负责：这里只执行语句、不 commit（函数收 pgx.Tx）。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// ─────────────────────────────────────────────────────────────
// SQL
// ─────────────────────────────────────────────────────────────

// taskForCredential：签发与换新之前看一眼任务——此刻是不是这台工位拿着、哪一代、有没有截止时间。
var taskForCredential = control.MustCompile(`
    SELECT tenant_id, lease_owner, fencing_token, status, deadline_at
    FROM tasks WHERE task_id = CAST(:task_id AS uuid)
`)

var insertTaskCredential = control.MustCompile(`
    INSERT INTO task_credentials (credential_id, task_id, worker_id, fencing_token, jti, issued_at,
                                  expires_at, token_hash, issued_for)
    VALUES (CAST(:credential_id AS uuid), CAST(:task_id AS uuid), CAST(:worker_id AS uuid), :fencing_token,
            :jti, :issued_at, :expires_at, :token_hash, :issued_for)
`)

// taskCredentialRecord：认证用——记录在不在、吊没吊销，与任务此刻的状态，一次查到（同 grantWithTask 的思路）。
// 记录里的任务、工位、代数必须与令牌里写的一致；工位若被挪到别的租户，凭据随之作废（同工位令牌）。
var taskCredentialRecord = control.MustCompile(`
    SELECT c.status, c.expires_at, c.revoked_at, t.lease_owner, t.fencing_token AS task_fencing,
           t.status AS task_status, w.protocol_minor
    FROM task_credentials c
    JOIN tasks t ON t.task_id = c.task_id
    JOIN workers w ON w.worker_id = c.worker_id
    WHERE c.jti = :jti
      AND c.task_id = CAST(:task_id AS uuid) AND c.worker_id = CAST(:worker_id AS uuid)
      AND c.fencing_token = :fencing_token AND w.tenant_id = CAST(:tenant_id AS uuid)
`)

// latestTaskCredential：这台工位手上这个任务、这一代里最近签发的那一张（心跳换新时看它的剩余有效期）。
var latestTaskCredential = control.MustCompile(`
    SELECT jti, issued_at, expires_at
    FROM task_credentials
    WHERE task_id = CAST(:task_id AS uuid) AND worker_id = CAST(:worker_id AS uuid)
      AND fencing_token = :fencing_token AND status = 'active'
    ORDER BY issued_at DESC, jti DESC
    LIMIT 1
`)

var revokeTaskCredentialsOfTask = control.MustCompile(`
    UPDATE task_credentials
    SET status = 'revoked', revoked_at = :now, revoke_reason = :reason
    WHERE task_id = CAST(:task_id AS uuid) AND status = 'active'
    RETURNING worker_id, jti
`)

var revokeTaskCredentialsOfWorker = control.MustCompile(`
    UPDATE task_credentials
    SET status = 'revoked', revoked_at = :now, revoke_reason = :reason
    WHERE worker_id = CAST(:worker_id AS uuid) AND status = 'active'
    RETURNING task_id, jti
`)

// ─────────────────────────────────────────────────────────────
// 签发
// ─────────────────────────────────────────────────────────────

// IssueTaskCredential：给「此刻由这台工位拿着」的任务签发一张任务级凭据（认领时下发，或心跳换新）。
//
// 与 IssueForClaim 同一个前提：任务此刻必须由这台工位、这一代持有，否则 409 credential_task_not_claimed。
// 到期时间按 TaskCredentialExpiry 算（任务有截止时间时取「截止时间 + 余量」与「签发时间 + 上限」里较早的一个）。
// 同一个任务可以同时有多张没过期的凭据：换新之后旧的那张到它自己的到期时间为止。
func (s *Service) IssueTaskCredential(ctx context.Context, tx pgx.Tx, taskID, workerID string, fencing int64,
	issuedFor string) (*TaskCredential, error) {
	secret, err := s.jwtSecret()
	if err != nil {
		return nil, err
	}
	if issuedFor != IssuedForClaim && issuedFor != IssuedForRenew {
		return nil, fmt.Errorf("任务级凭据的签发起因只能是 %s 或 %s", IssuedForClaim, IssuedForRenew)
	}
	task, err := uuidArg(taskID, "task_id")
	if err != nil {
		return nil, err
	}
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return nil, err
	}
	tenant, deadline, err := s.heldTask(ctx, tx, task, wid, fencing)
	if err != nil {
		return nil, err
	}
	credentialID, err := control.NewUUID4()
	if err != nil {
		return nil, err
	}
	jti, err := tokenHex(jtiNBytes)
	if err != nil {
		return nil, err
	}
	now := s.now()
	expiresAt := TaskCredentialExpiry(now, deadline, s.taskCredentialTTL())
	token, err := Sign(TaskClaims(wid.String(), tenant.String(), task.String(), fencing, jti,
		now.Unix(), expiresAt.Unix()), secret, TaskTyp)
	if err != nil {
		return nil, err
	}
	if err := run(ctx, tx, insertTaskCredential, map[string]any{
		"credential_id": credentialID, "task_id": task, "worker_id": wid, "fencing_token": fencing,
		"jti": jti, "issued_at": now, "expires_at": expiresAt, "token_hash": sha256Hex(token),
		"issued_for": issuedFor,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordTask(ctx, tx, task.String(), audit.Entry{
		Type: audit.TaskCredentialIssued, Actor: "system",
		Payload: map[string]any{
			"task_id": task.String(), "worker_id": wid.String(), "fencing_token": fencing, "jti": jti,
			"issued_at": isoformat(now), "expires_at": isoformat(expiresAt), "issued_for": issuedFor,
		},
	}); err != nil {
		return nil, err
	}
	return &TaskCredential{Token: token, JTI: jti, ExpiresAt: expiresAt}, nil
}

// RenewTaskCredential：带任务的心跳里的那一步——这张凭据剩余有效期不足三分之一时换一张新的（签发起因 renew），
// 不用换时返回 (nil, nil)。旧的那张不作废：到它自己的到期时间为止，Runner 收到新的就换用新的。
//
// 这台工位手上没有这个任务的凭据时（例如总开关是在任务执行途中打开的：认领时没有下发，此后工位令牌又被任务级
// 接口拒收）也签一张，免得任务卡住。
//
// 与签发同一个前提：任务此刻必须由这台工位、这一代持有，否则 409 credential_task_not_claimed——先核对，再回答
// 「不用换」（接口层的心跳在续租那一步已经核对过一次；这里是函数自己的保证，直接调用它的地方也不会漏）。
func (s *Service) RenewTaskCredential(ctx context.Context, tx pgx.Tx, taskID, workerID string, fencing int64) (
	*TaskCredential, error) {
	task, err := uuidArg(taskID, "task_id")
	if err != nil {
		return nil, err
	}
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return nil, err
	}
	if _, _, err := s.heldTask(ctx, tx, task, wid, fencing); err != nil {
		return nil, err
	}
	values, err := latestTaskCredential.Args(map[string]any{
		"task_id": task, "worker_id": wid, "fencing_token": fencing,
	})
	if err != nil {
		return nil, err
	}
	var jti string
	var issuedAt, expiresAt time.Time
	err = tx.QueryRow(ctx, latestTaskCredential.SQL, values...).Scan(&jti, &issuedAt, &expiresAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	case !TaskCredentialNeedsRenew(s.now(), issuedAt, expiresAt):
		return nil, nil
	}
	return s.IssueTaskCredential(ctx, tx, taskID, workerID, fencing, IssuedForRenew)
}

// heldTask：签发与换新共用的前提——任务此刻由这台工位、这一代持有（lease_owner 是它、fencing_token 相同、
// 状态属于持有租约的几种之一）。是则带回它所属的租户与截止时间；否则 409 credential_task_not_claimed。
func (s *Service) heldTask(ctx context.Context, tx pgx.Tx, task, wid control.UUID, fencing int64) (
	control.UUID, *time.Time, error) {
	values, err := taskForCredential.Args(map[string]any{"task_id": task})
	if err != nil {
		return control.UUID{}, nil, err
	}
	var (
		tenant      control.UUID
		leaseOwner  pgtype.UUID
		taskFencing int64
		status      string
		deadline    pgtype.Timestamptz
	)
	err = tx.QueryRow(ctx, taskForCredential.SQL, values...).Scan(&tenant, &leaseOwner, &taskFencing, &status, &deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return control.UUID{}, nil, taskNotClaimed(fmt.Sprintf("task %s 不存在，不能为它签发任务级凭据", task))
	}
	if err != nil {
		return control.UUID{}, nil, err
	}
	if !leaseOwner.Valid || leaseOwnerOf(leaseOwner) != wid.String() || taskFencing != fencing ||
		!domain.IsLeased(status) {
		return control.UUID{}, nil, taskNotClaimed(
			fmt.Sprintf("task %s 当前不由工位 %s 持有，不能为它签发任务级凭据", task, wid))
	}
	return tenant, timeOf(deadline), nil
}

// ─────────────────────────────────────────────────────────────
// 校验
// ─────────────────────────────────────────────────────────────

// TaskCredentialInvalidMessage：任务级凭据「验不了」时的统一文案。签名不对、写法不对、类型不对、载荷形状不对、
// 记录不在库里，应答都是这一句（401 auth_invalid_token）——拒绝时不区分「签名不对」与「记录不存在」这类可以
// 用来探测的细节。到期与已吊销是另外两类应答（auth_token_expired / auth_token_revoked），不在此列。
const TaskCredentialInvalidMessage = "任务级凭据无效"

func taskCredentialInvalid() *domain.Error {
	return invalid(TaskCredentialInvalidMessage)
}

// unverifiableTaskCredential：验签这一关没过时的应答。到期原样带出；其余（签名、写法、类型）一律换成统一的文案。
func unverifiableTaskCredential(fault *domain.Error) *domain.Error {
	if fault.Code == CodeExpired {
		return fault
	}
	return taskCredentialInvalid()
}

// AuthenticateTask：任务级接口带来的凭据能不能用。按下面的顺序，任何一步不过就拒绝：
//
//  1. 签名正确、类型是 task、没有过期——失败是 401 auth_invalid_token / auth_token_expired，不记审计
//     （签名都没过，载荷里的工位是冒充的，没有可信的归属）；
//  2. 数据库里的记录存在、没有被吊销——401 auth_invalid_token / auth_token_revoked；
//  3. 任务此刻仍在这台工位手上、并且是同一代（tasks.lease_owner / tasks.fencing_token / 任务状态属于持有租约的
//     四种之一）——409 fencing_conflict，与租约冲突是同一种应答，Runner 沿用「收到 409 就停下任务、丢弃本地状态」。
//
// 第 2、3 步不过时返回的 rejection 不是 nil：调用方据此记审计（NoteTaskCredentialRejected）。
// 第 4 步（请求路径里的任务编号、请求头里的栅栏代数与凭据里写的一致）由接口层做，它看得到路径与请求头。
//
// 凡是「验不了」的凭据（第 1 步不过、记录不在库里、工位被挪到别的租户）应答逐字相同，
// 见 TaskCredentialInvalidMessage。
func (s *Service) AuthenticateTask(ctx context.Context, tx pgx.Tx, token string) (*TaskIdentity, *TaskRejection, error) {
	secret, err := s.jwtSecret()
	if err != nil {
		return nil, nil, err
	}
	claims, fault := s.verify(token, secret, TaskTyp)
	if fault != nil {
		return nil, nil, unverifiableTaskCredential(fault)
	}
	wid, fault := tokenUUID(claim(claims, "wid"), "wid")
	if fault != nil {
		return nil, nil, taskCredentialInvalid()
	}
	tid, fault := tokenUUID(claim(claims, "tid"), "tid")
	if fault != nil {
		return nil, nil, taskCredentialInvalid()
	}
	task, fault := tokenUUID(claim(claims, "task"), "task")
	if fault != nil {
		return nil, nil, taskCredentialInvalid()
	}
	// fence 是我们自己签进去的整数（签名通过之后才解释载荷）；不是整数就是一张坏凭据
	fenceNumber, ok := claim(claims, "fence").(json.Number)
	if !ok {
		return nil, nil, taskCredentialInvalid()
	}
	fence, err := fenceNumber.Int64()
	if err != nil {
		return nil, nil, taskCredentialInvalid()
	}
	jti, _ := claim(claims, "jti").(string) // Verify 已保证 jti 是非空字符串
	rejection := TaskRejection{WorkerID: wid.String(), TaskID: task.String(), JTI: jti}

	values, err := taskCredentialRecord.Args(map[string]any{
		"jti": jti, "task_id": task, "worker_id": wid, "fencing_token": fence, "tenant_id": tid,
	})
	if err != nil {
		return nil, nil, err
	}
	var (
		status       string
		expiresAt    time.Time
		revokedAt    pgtype.Timestamptz
		leaseOwner   pgtype.UUID
		taskFencing  int64
		taskStatus   string
		protocolMini int
	)
	err = tx.QueryRow(ctx, taskCredentialRecord.SQL, values...).Scan(&status, &expiresAt, &revokedAt,
		&leaseOwner, &taskFencing, &taskStatus, &protocolMini)
	if errors.Is(err, pgx.ErrNoRows) {
		// 记录不在库里（或工位已被挪到别的租户）：与签名不对同一个应答，不能拿来探测
		rejection.Reason = CodeInvalid
		return nil, &rejection, taskCredentialInvalid()
	}
	if err != nil {
		return nil, nil, err
	}
	if revokedAt.Valid || status != "active" {
		rejection.Reason = CodeTokenRevoked
		return nil, &rejection, revoked("任务级凭据已吊销")
	}
	if !expiresAt.After(s.now()) {
		rejection.Reason = CodeExpired
		return nil, &rejection, expired("任务级凭据已过期")
	}
	if !leaseOwner.Valid || leaseOwnerOf(leaseOwner) != wid.String() || taskFencing != fence ||
		!domain.IsLeased(taskStatus) {
		rejection.Reason = CodeFencingConflict
		return nil, &rejection, domain.Plain(409, CodeFencingConflict,
			fmt.Sprintf("fenced update rejected: task=%s token=%d", task, fence))
	}
	return &TaskIdentity{
		Worker: WorkerIdentity{
			WorkerID: wid.String(), TenantID: tid.String(), JTI: jti, ExpiresAt: expiresAt,
			ProtocolMinor: protocolMini,
		},
		TaskID:    task.String(),
		Fencing:   fence,
		JTI:       jti,
		ExpiresAt: expiresAt,
	}, nil, nil
}

// NoteTaskCredentialRejected：把一次拒绝记进凭据里那个工位的工位链（审计事件 task_credential.rejected）。
// 只记标识：被拒绝的接口路径（路由表里的写法，不带编号）、原因、凭据里声称的任务与工位、签发编号。
//
// 同一张凭据、同一个原因只记第一次（rememberTaskRejection）。要记返回 true；这次不用记（已经记过，或者凭据里的
// 工位编号不是 UUID、没有链可记）返回 false。调用方在另外的会话里调用它：记不上也不改变拒绝本身的应答。
func (s *Service) NoteTaskCredentialRejected(ctx context.Context, tx pgx.Tx, r TaskRejection, path string) (bool, error) {
	if !s.rememberTaskRejection(r.JTI, r.Reason) {
		return false, nil
	}
	wid, err := uuidArg(r.WorkerID, "worker_id")
	if err != nil {
		return false, nil
	}
	if _, err := audit.RecordWorker(ctx, tx, wid.String(), audit.Entry{
		Type: audit.TaskCredentialRejected, Actor: "system",
		Payload: map[string]any{
			"path": path, "reason": r.Reason, "task_id": r.TaskID, "worker_id": wid.String(), "jti": r.JTI,
		},
	}); err != nil {
		return false, err
	}
	return true, nil
}

// ─────────────────────────────────────────────────────────────
// 吊销
// ─────────────────────────────────────────────────────────────

// taskCredentialRef：一张被吊销的凭据的标识（审计用）。
type taskCredentialRef struct{ taskID, workerID, jti string }

// RevokeTaskCredentials：吊销一个任务名下全部还没吊销的任务级凭据，每张记一条 task_credential.revoked（任务链）。
// 返回吊销了几张；没有可吊销的返回 0，也不写审计。幂等。
func (s *Service) RevokeTaskCredentials(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error) {
	task, err := uuidArg(taskID, "task_id")
	if err != nil {
		return 0, err
	}
	why, err := reasonArg(reason)
	if err != nil {
		return 0, err
	}
	now := s.now()
	values, err := revokeTaskCredentialsOfTask.Args(map[string]any{"task_id": task, "now": now, "reason": why})
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, revokeTaskCredentialsOfTask.SQL, values...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var refs []taskCredentialRef
	for rows.Next() {
		var workerID control.UUID
		var jti string
		if err := rows.Scan(&workerID, &jti); err != nil {
			return 0, err
		}
		refs = append(refs, taskCredentialRef{taskID: task.String(), workerID: workerID.String(), jti: jti})
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := s.auditTaskCredentialsRevoked(ctx, tx, refs, why); err != nil {
		return 0, err
	}
	return len(refs), nil
}

// revokeTaskCredentialsOfWorkerID：吊销一个工位名下全部还没吊销的任务级凭据（RevokeWorker 的一步）。
// 返回吊销的凭据的标识，由调用方接着写审计（与它写的其它链保持固定的先后顺序）。
func (s *Service) revokeTaskCredentialsOfWorkerID(ctx context.Context, tx pgx.Tx, wid control.UUID, why string,
	now time.Time) ([]taskCredentialRef, error) {
	values, err := revokeTaskCredentialsOfWorker.Args(map[string]any{"worker_id": wid, "now": now, "reason": why})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, revokeTaskCredentialsOfWorker.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var refs []taskCredentialRef
	for rows.Next() {
		var taskID control.UUID
		var jti string
		if err := rows.Scan(&taskID, &jti); err != nil {
			return nil, err
		}
		refs = append(refs, taskCredentialRef{taskID: taskID.String(), workerID: wid.String(), jti: jti})
	}
	return refs, rows.Err()
}

// auditTaskCredentialsRevoked：每张凭据一条 task_credential.revoked，记在它所属任务的链上。顺序固定
// （先按任务编号、再按签发编号），避免与别的并发事务交叉加锁。
func (s *Service) auditTaskCredentialsRevoked(ctx context.Context, tx pgx.Tx, refs []taskCredentialRef,
	why string) error {
	if len(refs) == 0 {
		return nil
	}
	ordered := append(make([]taskCredentialRef, 0, len(refs)), refs...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].taskID != ordered[j].taskID {
			return ordered[i].taskID < ordered[j].taskID
		}
		return ordered[i].jti < ordered[j].jti
	})
	for _, ref := range ordered {
		if _, err := audit.RecordTask(ctx, tx, ref.taskID, audit.Entry{
			Type: audit.TaskCredentialRevoked, Actor: "system",
			Payload: map[string]any{
				"task_id": ref.taskID, "worker_id": ref.workerID, "jti": ref.jti, "reason": why,
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

// leaseOwnerOf：tasks.lease_owner（可空的 UUID 列）的规范写法。
func leaseOwnerOf(v pgtype.UUID) string { return control.UUID{UUID: v}.String() }

// timeOf：可空的时间列 → 指针（NULL → nil）。
func timeOf(v pgtype.Timestamptz) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time
	return &t
}
