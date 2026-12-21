package credential

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 本文件是凭证服务里连库的部分：SQL 用 :name 绑定（由 control.Stmt 展开成 $n），
// 服务函数一律收 pgx.Tx——只执行语句，不 commit。

// ─────────────────────────────────────────────────────────────
// SQL
// ─────────────────────────────────────────────────────────────

var tenantExists = control.MustCompile("SELECT 1 FROM tenants WHERE tenant_id = CAST(:tenant_id AS uuid)")

// 同一 (tenant_id, label) 重复 put = 轮换：换密文、推进 updated_at，secret_id 不变。
// description 传 None 时保留原描述——只知道自己手里新值的轮换脚本不该把描述抹掉。
var upsertSecret = control.MustCompile(`
    INSERT INTO secrets (secret_id, tenant_id, label, ciphertext, iv, key_id, description,
                         created_at, updated_at, updated_by)
    VALUES (:secret_id, CAST(:tenant_id AS uuid), :label, :ciphertext, :iv, :key_id,
            :description, now(), now(), :updated_by)
    ON CONFLICT (tenant_id, label) DO UPDATE
    SET ciphertext = EXCLUDED.ciphertext, iv = EXCLUDED.iv, key_id = EXCLUDED.key_id,
        description = COALESCE(EXCLUDED.description, secrets.description),
        updated_at = now(), updated_by = EXCLUDED.updated_by
    RETURNING secret_id
`)

// hostname：票据限定的主机名；空 = 不限定
var insertTicket = control.MustCompile(
	"INSERT INTO join_tickets (ticket_id, tenant_id, secret_hash, max_uses, expires_at, " +
		"created_by, worker_group_id, hostname) VALUES (:ticket_id, CAST(:tenant_id AS uuid), :secret_hash, " +
		":max_uses, :expires_at, :created_by, CAST(:worker_group_id AS uuid), :hostname)")

// 票据指定的工位组必须属于票据的租户
var groupInTenant = control.MustCompile(
	"SELECT 1 FROM worker_groups WHERE group_id = CAST(:group_id AS uuid) " +
		"AND tenant_id = CAST(:tenant_id AS uuid)")

var workerInTenant = control.MustCompile(
	"SELECT 1 FROM workers WHERE worker_id = CAST(:worker_id AS uuid) " +
		"AND tenant_id = CAST(:tenant_id AS uuid)")

var insertWorkerCredential = control.MustCompile(
	"INSERT INTO worker_credentials (worker_id, jti, token_hash, issued_at, expires_at, " +
		"lineage_since) VALUES (CAST(:worker_id AS uuid), :jti, :token_hash, :issued_at, " +
		":expires_at, :lineage_since)")

// 令牌里的 tid 也必须等于工位实际的租户：工位若被挪到别的租户，旧令牌随之作废。
// 顺带读出工位登记的协议次版本号（协议 1.3：决定认领时要不要下发任务级凭据、任务级接口还认不认工位令牌）。
var workerCredential = control.MustCompile(`
    SELECT wc.jti, wc.expires_at, wc.revoked_at, w.protocol_minor
    FROM worker_credentials wc
    JOIN workers w ON w.worker_id = wc.worker_id
    WHERE wc.worker_id = CAST(:worker_id AS uuid) AND wc.jti = :jti
      AND w.tenant_id = CAST(:tenant_id AS uuid)
`)

// 仓库密钥与环境密钥发不发要看任务的类型与所在的仓库（判定见 scoped_secret.go），所以连这两项一起读出来
var taskForIssue = control.MustCompile(
	"SELECT tenant_id, lease_owner, status, credentials_scope, repo_id, payload->>'type' AS task_type " +
		"FROM tasks WHERE task_id = CAST(:task_id AS uuid)")

var revokeActiveForTask = control.MustCompile(`
    UPDATE credential_grants
    SET status = 'revoked', revoked_at = :now, revoke_reason = :reason
    WHERE task_id = CAST(:task_id AS uuid) AND status = 'active'
    RETURNING grant_id
`)

var labelsInTenant = control.MustCompile(
	"SELECT label FROM secrets WHERE tenant_id = CAST(:tenant_id AS uuid) " +
		"AND label = ANY(:labels)")

var insertGrant = control.MustCompile(
	"INSERT INTO credential_grants (grant_id, task_id, worker_id, label, jti, issued_at, " +
		"expires_at) VALUES (CAST(:grant_id AS uuid), CAST(:task_id AS uuid), " +
		"CAST(:worker_id AS uuid), :label, :jti, :issued_at, :expires_at)")

// 一次查询同时拿到 grant 与它所属任务的当前状态：凭证是否可用，取决于两者。
var grantWithTask = control.MustCompile(`
    SELECT g.task_id, g.worker_id, g.label, g.jti, g.status, g.expires_at, g.revoked_at,
           t.status AS task_status, t.tenant_id
    FROM credential_grants g
    JOIN tasks t ON t.task_id = g.task_id
    WHERE g.grant_id = CAST(:grant_id AS uuid)
`)

var revokeWorkerTokens = control.MustCompile(
	"UPDATE worker_credentials SET revoked_at = :now " +
		"WHERE worker_id = CAST(:worker_id AS uuid) AND revoked_at IS NULL RETURNING jti")

// 续期链：出示的令牌此刻的状态 + 血统起点（认证是在另一个事务里做的，这里必须重查）
var tokenLineage = control.MustCompile(
	"SELECT issued_at, expires_at, revoked_at, lineage_since FROM worker_credentials " +
		"WHERE worker_id = CAST(:worker_id AS uuid) AND jti = :jti")

// 续期：该工位除「本次出示的这一枚」之外，仍有效的令牌全部立即作废
var revokeOtherWorkerTokens = control.MustCompile(
	"UPDATE worker_credentials SET revoked_at = :now " +
		"WHERE worker_id = CAST(:worker_id AS uuid) AND jti <> :keep AND revoked_at IS NULL " +
		"AND expires_at > :now RETURNING jti")

// 续期：出示的这一枚只再活一个宽限期（已经更早到期的保持不变）
var shortenWorkerToken = control.MustCompile(
	"UPDATE worker_credentials SET expires_at = :expires_at " +
		"WHERE worker_id = CAST(:worker_id AS uuid) AND jti = :jti AND expires_at > :expires_at")

var revokeGrantsOfWorker = control.MustCompile(`
    UPDATE credential_grants
    SET status = 'revoked', revoked_at = :now, revoke_reason = :reason
    WHERE worker_id = CAST(:worker_id AS uuid) AND status = 'active'
    RETURNING grant_id, task_id
`)

// 明文只能经由「grant → 任务所属租户 → 同名 secret」这一条路径取到：
// 别的租户里同名 label 在这里根本 Join 不上。
var secretForGrant = control.MustCompile(`
    SELECT s.ciphertext, s.iv, s.key_id
    FROM credential_grants g
    JOIN tasks t ON t.task_id = g.task_id
    JOIN secrets s ON s.tenant_id = t.tenant_id AND s.label = g.label
    WHERE g.grant_id = CAST(:grant_id AS uuid)
`)

// ─────────────────────────────────────────────────────────────
// 查询小工具
// ─────────────────────────────────────────────────────────────

// requireTenant：租户必须存在（404）。
func requireTenant(ctx context.Context, tx pgx.Tx, tenantID control.UUID) error {
	values, err := tenantExists.Args(map[string]any{"tenant_id": tenantID})
	if err != nil {
		return err
	}
	var one int
	err = tx.QueryRow(ctx, tenantExists.SQL, values...).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.NotFound("tenant not found: " + tenantID.String())
	}
	return err
}

// returningText / returningUUID：执行一条 RETURNING 单列的语句，收回全部行。
// 行读完才返回——同一事务里结果集没读完就再发查询，pgx 会报 conn busy。
func returningText(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, m map[string]any) ([]string, error) {
	values, err := stmt.Args(m)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, stmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func returningUUID(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, m map[string]any) ([]control.UUID, error) {
	values, err := stmt.Args(m)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, stmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []control.UUID
	for rows.Next() {
		var u control.UUID
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func actorOf(by pgtype.Text) string {
	if by.Valid {
		return by.String
	}
	return "system"
}

// auditRevoked：_audit_revoked——任务链上的 credential.revoked（只记 id 与原因）。
func auditRevoked(ctx context.Context, tx pgx.Tx, taskID, reason string, grantIDs []string) error {
	_, err := audit.RecordTask(ctx, tx, taskID, audit.Entry{
		Type: audit.CredentialRevoked, Actor: "system",
		Payload: map[string]any{"task_id": taskID, "reason": reason, "grant_ids": grantIDs, "count": len(grantIDs)},
	})
	return err
}

// ─────────────────────────────────────────────────────────────
// 凭证库
// ─────────────────────────────────────────────────────────────

// StoreSecret：store_secret——把一个明文加密后写入租户的凭证库，返回 secret_id。不记审计：由调用方按各自的
// 事由记（租户凭证库的接口 PutSecret 记 credential.stored，仓库密钥 repos.PutRepoSecret 记 repository.secret_stored）。
//
// 同一 (tenant_id, label) 再写即替换：secret_id 不变、密文更新、每次新 iv。
// 明文不进日志、不进审计、不进任何返回值——这里只有密文落库。
func (s *Service) StoreSecret(ctx context.Context, tx pgx.Tx, tenantID, label, plaintext string,
	description, updatedBy *string) (string, error) {
	tid, err := uuidArg(tenantID, "tenant_id")
	if err != nil {
		return "", err
	}
	lbl, err := LabelArg(label, "label")
	if err != nil {
		return "", err
	}
	if plaintext == "" {
		return "", domain.Validation("plaintext 必须是非空字符串")
	}
	if py.Len(plaintext) > MaxSecretChars {
		return "", domain.Validation(fmt.Sprintf("plaintext 过长（> %d 字符）", MaxSecretChars))
	}
	desc, err := noteOf(description, "description")
	if err != nil {
		return "", err
	}
	by, err := noteOf(updatedBy, "updated_by")
	if err != nil {
		return "", err
	}
	master, err := s.masterKey()
	if err != nil {
		return "", err
	}
	if err := requireTenant(ctx, tx, tid); err != nil {
		return "", err
	}

	ciphertext, iv, keyID, err := Encrypt([]byte(plaintext), master)
	if err != nil {
		return "", err
	}
	secretID, err := control.NewUUID4()
	if err != nil {
		return "", err
	}
	values, err := upsertSecret.Args(map[string]any{
		"secret_id": secretID, "tenant_id": tid, "label": lbl, "ciphertext": ciphertext, "iv": iv,
		"key_id": keyID, "description": desc, "updated_by": by,
	})
	if err != nil {
		return "", err
	}
	var returned control.UUID
	if err := tx.QueryRow(ctx, upsertSecret.SQL, values...).Scan(&returned); err != nil {
		return "", err
	}
	return returned.String(), nil
}

// PutSecret：put_secret——租户凭证库的入口：把一个明文密钥加密后存入租户的凭证库，返回 secret_id，
// 记 credential.stored（审计只记 id 与标签——明文与密文都不进链）。
//
// 标签不能以 repo: 或 env: 开头（422 label_reserved）：这两个写法留给仓库密钥与环境密钥，只能经仓库接入的
// 接口写（repos.PutRepoSecret、environments.PutSecret，走 StoreSecret），免得有租户凭证库写权限的人绕过
// 仓库那一层给某个仓库或环境塞一把密钥。这道闸在碰数据库之前。
func (s *Service) PutSecret(ctx context.Context, tx pgx.Tx, tenantID, label, plaintext string,
	description, updatedBy *string) (string, error) {
	if strings.HasPrefix(label, domain.RepoSecretPrefix) || strings.HasPrefix(label, domain.EnvSecretPrefix) {
		return "", domain.Validation("label 不能以 repo: 或 env: 开头——这两个写法留给仓库密钥与环境密钥，请走仓库接入的接口").
			WithCode(CodeLabelReserved)
	}
	secretID, err := s.StoreSecret(ctx, tx, tenantID, label, plaintext, description, updatedBy)
	if err != nil {
		return "", err
	}
	// StoreSecret 已经校验过这两项，这里只是取规范写法进审计载荷
	tid, err := uuidArg(tenantID, "tenant_id")
	if err != nil {
		return "", err
	}
	lbl, err := LabelArg(label, "label")
	if err != nil {
		return "", err
	}
	by, err := noteOf(updatedBy, "updated_by")
	if err != nil {
		return "", err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.CredentialStored, Actor: actorOf(by),
		Payload: map[string]any{"secret_id": secretID, "tenant_id": tid.String(), "label": lbl},
	}); err != nil {
		return "", err
	}
	return secretID, nil
}

// CreateJoinTicket 签发一张注册票据。Secret 只在返回值里出现这一次，库里只存 sha256(secret)。
//
// workerGroupID：用这张票据登记的工位进哪个工位组；nil 就是租户的默认组。
// 组不存在或不属于这个租户 → 422（抛出时还没有任何写入）。
//
// hostname：这张票据只能用来登记这个主机名；nil = 不限定主机名。与登记时的主机名同一条规矩
// （hostnameArg），不合法 → 422。审计 ticket.created 的载荷里记着限定了哪个主机名（没限定是 null）。
// 登记时怎么用它见 registry.RegisterWorker；应答里没有 hostname。
func (s *Service) CreateJoinTicket(ctx context.Context, tx pgx.Tx, tenantID string, maxUses int,
	ttl time.Duration, createdBy *string, workerGroupID *string, hostname *string) (*JoinTicket, error) {
	return s.CreateJoinTicketFor(ctx, tx, tenantID, maxUses, ttl, createdBy, workerGroupID, hostname, nil)
}

// CreateJoinTicketFor：同 CreateJoinTicket，只是审计 ticket.created 的载荷里另带 extra 的几项。给「同一种票据、
// 由别的入口签发」的那条路用（ADR-008 D7：仓库负责人为自己的仓库签发，载荷多带仓库编号）——事件不另起名字，
// 查「谁签过票据」时仍然只看这一种。extra 为空时与 CreateJoinTicket 完全一样。
func (s *Service) CreateJoinTicketFor(ctx context.Context, tx pgx.Tx, tenantID string, maxUses int,
	ttl time.Duration, createdBy *string, workerGroupID *string, hostname *string, extra map[string]any,
) (*JoinTicket, error) {
	tid, err := uuidArg(tenantID, "tenant_id")
	if err != nil {
		return nil, err
	}
	if maxUses < 1 {
		return nil, domain.Validation("max_uses 必须是 >= 1 的整数")
	}
	ttl, err = TTLArg(ttl, "ttl")
	if err != nil {
		return nil, err
	}
	by, err := noteOf(createdBy, "created_by")
	if err != nil {
		return nil, err
	}
	host, err := hostnameArg(hostname)
	if err != nil {
		return nil, err
	}
	if err := requireTenant(ctx, tx, tid); err != nil {
		return nil, err
	}
	var groupID control.UUID
	if workerGroupID != nil {
		if groupID, err = uuidArg(*workerGroupID, "worker_group_id"); err != nil {
			return nil, err
		}
		values, err := groupInTenant.Args(map[string]any{"group_id": groupID, "tenant_id": tid})
		if err != nil {
			return nil, err
		}
		var one int
		err = tx.QueryRow(ctx, groupInTenant.SQL, values...).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.Validation("worker_group_id 不存在或不属于该租户: " + groupID.String())
		}
		if err != nil {
			return nil, err
		}
	}

	ticketID, err := control.NewUUID4()
	if err != nil {
		return nil, err
	}
	secret, err := tokenURLSafe(ticketSecretNBytes)
	if err != nil {
		return nil, err
	}
	expiresAt := s.now().Add(ttl)
	if err := run(ctx, tx, insertTicket, map[string]any{
		"ticket_id": ticketID, "tenant_id": tid, "secret_hash": sha256Hex(secret),
		"max_uses": maxUses, "expires_at": expiresAt, "created_by": by, "worker_group_id": groupID,
		"hostname": host,
	}); err != nil {
		return nil, err
	}
	// 限定了哪个主机名：没限定是 null（键总在——看得出这张票据签发时就是不限定的）
	var hostJSON any
	if host.Valid {
		hostJSON = host.String
	}
	payload := map[string]any{
		"ticket_id": ticketID.String(), "tenant_id": tid.String(),
		"max_uses": maxUses, "expires_at": isoformat(expiresAt), "hostname": hostJSON,
	}
	if workerGroupID != nil {
		payload["worker_group_id"] = groupID.String()
	}
	for key, value := range extra {
		payload[key] = value
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.TicketCreated, Actor: actorOf(by), Payload: payload,
	}); err != nil {
		return nil, err
	}
	ticket := &JoinTicket{
		TicketID: ticketID.String(), TenantID: tid.String(), Secret: secret,
		MaxUses: maxUses, ExpiresAt: expiresAt,
	}
	if workerGroupID != nil {
		group := groupID.String()
		ticket.WorkerGroupID = &group
	}
	return ticket, nil
}

// ─────────────────────────────────────────────────────────────
// 工位令牌
// ─────────────────────────────────────────────────────────────

// IssueWorkerToken 给一个已登记的工位签发 worker_token，并登记其 jti（供吊销与过期判定）。
//
// 供 registry 在注册成功后调用；worker.registered 审计由 registry 记。
// 本函数不吊销该工位之前的令牌：首次登记时没有旧令牌；重新登记时由 registry 先调 RevokeWorkerTokens；
// 续期时由 RenewWorkerToken 作废其余令牌。要提前作废一个工位的全部凭证用 RevokeWorker。
// lineageSince 是续期链的起点：nil = 一次全新的注册（起点 = 现在），续期时由 RenewWorkerToken
// 传入被续期那枚令牌的起点。
func (s *Service) IssueWorkerToken(ctx context.Context, tx pgx.Tx, workerID, tenantID string,
	ttl time.Duration, lineageSince *time.Time) (*IssuedToken, error) {
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return nil, err
	}
	tid, err := uuidArg(tenantID, "tenant_id")
	if err != nil {
		return nil, err
	}
	ttl, err = TTLArg(ttl, "ttl")
	if err != nil {
		return nil, err
	}
	secret, err := s.jwtSecret()
	if err != nil {
		return nil, err
	}
	values, err := workerInTenant.Args(map[string]any{"worker_id": wid, "tenant_id": tid})
	if err != nil {
		return nil, err
	}
	var one int
	err = tx.QueryRow(ctx, workerInTenant.SQL, values...).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound(fmt.Sprintf("worker %s is not registered under tenant %s", wid, tid))
	}
	if err != nil {
		return nil, err
	}

	issuedAt := s.now()
	expiresAt := issuedAt.Add(ttl)
	jti, err := tokenHex(jtiNBytes)
	if err != nil {
		return nil, err
	}
	token, err := Sign(WorkerClaims(wid.String(), tid.String(), jti, issuedAt.Unix(), expiresAt.Unix()),
		secret, WorkerTyp)
	if err != nil {
		return nil, err
	}
	// lineageSince 截掉微秒：与 issuedAt 同一种整秒写法
	lineage := issuedAt
	if lineageSince != nil {
		lineage = lineageSince.Truncate(time.Second)
	}
	if err := run(ctx, tx, insertWorkerCredential, map[string]any{
		"worker_id": wid, "jti": jti, "token_hash": sha256Hex(token),
		"issued_at": issuedAt, "expires_at": expiresAt, "lineage_since": lineage,
	}); err != nil {
		return nil, err
	}
	return &IssuedToken{Token: token, JTI: jti, ExpiresAt: expiresAt}, nil
}

// RenewWorkerToken 持仍有效的 worker_token 换一把新的（C6）。不需要票据；返回的新令牌只出现一次。
//
// 边界：
//   - 只认仍有效的令牌。认证是在另一个事务里完成的，所以这里按 jti 重查一遍状态：
//     已吊销 → 401 auth_token_revoked；已过期 → 401 auth_token_expired。
//   - 续期链有上限：离 lineage_since 超过配置的上限（MaxLineageDays）→ 401 auth_token_lineage_expired，
//     Runner 只能带票据重新注册。
//   - 成功后：该工位其余仍有效的令牌立即作废（续期链被劫持时，正品工位一续期就把对方踢出去）；
//     出示的这枚只再活 WorkerTokenRenewGrace（响应丢了还能再续一次）。
//
// 审计记在工位链：worker.token_renewed，payload 只有 jti 与到期时间，永不含令牌。
func (s *Service) RenewWorkerToken(ctx context.Context, tx pgx.Tx, identity WorkerIdentity) (*IssuedToken, error) {
	wid, err := uuidArg(identity.WorkerID, "worker_id")
	if err != nil {
		return nil, err
	}
	tid, err := uuidArg(identity.TenantID, "tenant_id")
	if err != nil {
		return nil, err
	}
	if identity.JTI == "" {
		return nil, invalid("工位令牌载荷缺少 jti")
	}
	jti := identity.JTI
	now := s.now()

	values, err := tokenLineage.Args(map[string]any{"worker_id": wid, "jti": jti})
	if err != nil {
		return nil, err
	}
	var (
		issuedAt     time.Time
		expiresAt    time.Time
		revokedAt    pgtype.Timestamptz
		lineageSince pgtype.Timestamptz
	)
	err = tx.QueryRow(ctx, tokenLineage.SQL, values...).Scan(&issuedAt, &expiresAt, &revokedAt, &lineageSince)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, invalid("工位令牌未登记")
	}
	if err != nil {
		return nil, err
	}
	if revokedAt.Valid {
		return nil, revoked("工位令牌已吊销")
	}
	if !expiresAt.After(now) {
		return nil, expired("工位令牌已过期")
	}
	lineage := issuedAt
	if lineageSince.Valid {
		// lineage_since 为空的行不会走进这个分支：上面已经按一次全新的注册算了
		lineage = lineageSince.Time
	}
	if limit, capped := s.maxLineage(); capped && now.Sub(lineage) >= limit {
		return nil, lineageExpired("续期链已达上限，必须带票据重新注册")
	}

	others, err := returningText(ctx, tx, revokeOtherWorkerTokens,
		map[string]any{"worker_id": wid, "keep": jti, "now": now})
	if err != nil {
		return nil, err
	}
	graceUntil := now.Add(WorkerTokenRenewGrace)
	if expiresAt.Before(graceUntil) {
		graceUntil = expiresAt
	}
	if err := run(ctx, tx, shortenWorkerToken, map[string]any{
		"worker_id": wid, "jti": jti, "expires_at": graceUntil,
	}); err != nil {
		return nil, err
	}
	issued, err := s.IssueWorkerToken(ctx, tx, wid.String(), tid.String(), WorkerTokenTTL, &lineage)
	if err != nil {
		return nil, err
	}
	if _, err := audit.RecordWorker(ctx, tx, wid.String(), audit.Entry{
		Type: audit.WorkerTokenRenewed, Actor: "worker:" + wid.String(),
		Payload: map[string]any{
			"worker_id": wid.String(), "from_jti": jti, "to_jti": issued.JTI,
			"revoked_jtis": sortedCopy(others), "lineage_since": isoformat(lineage),
			"expires_at": isoformat(issued.ExpiresAt),
		},
	}); err != nil {
		return nil, err
	}
	return issued, nil
}

// AuthenticateWorker 校验 worker_token：验签 + exp，且 worker_credentials 里该 jti 未吊销、未过期。
//
// 任何一步不过都是 401：auth_invalid_token（签名 / 结构 / 未登记）、auth_token_expired、auth_token_revoked。
func (s *Service) AuthenticateWorker(ctx context.Context, tx pgx.Tx, token string) (*WorkerIdentity, error) {
	secret, err := s.jwtSecret()
	if err != nil {
		return nil, err
	}
	claims, fault := s.verify(token, secret, WorkerTyp)
	if fault != nil {
		return nil, fault
	}
	wid, fault := tokenUUID(claim(claims, "wid"), "wid")
	if fault != nil {
		return nil, fault
	}
	tid, fault := tokenUUID(claim(claims, "tid"), "tid")
	if fault != nil {
		return nil, fault
	}
	jti, _ := claim(claims, "jti").(string) // Verify 已保证 jti 是非空字符串
	values, err := workerCredential.Args(map[string]any{"worker_id": wid, "jti": jti, "tenant_id": tid})
	if err != nil {
		return nil, err
	}
	var (
		dbJTI         string
		expiresAt     time.Time
		revokedAt     pgtype.Timestamptz
		protocolMinor int
	)
	err = tx.QueryRow(ctx, workerCredential.SQL, values...).Scan(&dbJTI, &expiresAt, &revokedAt, &protocolMinor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, invalid("工位令牌未登记")
	}
	if err != nil {
		return nil, err
	}
	if revokedAt.Valid {
		return nil, revoked("工位令牌已吊销")
	}
	if !expiresAt.After(s.now()) {
		return nil, expired("工位令牌已过期")
	}
	return &WorkerIdentity{
		WorkerID: wid.String(), TenantID: tid.String(), JTI: jti, ExpiresAt: expiresAt,
		ProtocolMinor: protocolMinor,
	}, nil
}

// ─────────────────────────────────────────────────────────────
// 任务级 scoped 令牌
// ─────────────────────────────────────────────────────────────

// IssueForClaim 任务被认领后，为 scope 里每个（本租户）存在的 label 颁一张 scoped 令牌。
//
// 三道闸：
//   - 任务此刻必须由这个工位持有（claimed / running / verifying / waiting_human）；
//   - 要签的每个 label 都必须在任务自己的 credentials_scope 里——工位只能拿到任务声明过的凭证，
//     调用方传错也拿不到更多；
//   - label 在本租户凭证库里必须存在；不存在的跳过并记 credential.missing。
//
// credentialsScope 传 nil 表示「就用任务自己声明的 scope」——推荐这样调，API 层不必再读一次任务行，
// 也不可能传错；传了列表则逐项受第二道闸约束。
// 每次调用先作废这个任务名下上一轮的 grant（退避重领 / 过期重派之后，旧工位的 scoped 令牌不该再能用），
// 然后逐个颁发并记 credential.issued。返回的顺序与 scope 一致（去重后）。ttl 由调用方对齐租约。
func (s *Service) IssueForClaim(ctx context.Context, tx pgx.Tx, taskID, workerID, tenantID string,
	credentialsScope []string, ttl time.Duration) ([]ScopedGrant, error) {
	task, err := uuidArg(taskID, "task_id")
	if err != nil {
		return nil, err
	}
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return nil, err
	}
	tid, err := uuidArg(tenantID, "tenant_id")
	if err != nil {
		return nil, err
	}
	ttl, err = TTLArg(ttl, "ttl")
	if err != nil {
		return nil, err
	}
	var requested []string
	if credentialsScope != nil {
		requested, err = dedupeLabels(anySlice(credentialsScope), "credentials_scope")
		if err != nil {
			return nil, err
		}
	}
	secret, err := s.jwtSecret()
	if err != nil {
		return nil, err
	}

	values, err := taskForIssue.Args(map[string]any{"task_id": task})
	if err != nil {
		return nil, err
	}
	var (
		taskTenant control.UUID
		owner      control.UUID
		taskRepo   control.UUID
		status     string
		scopeText  *string
		taskType   *string
	)
	err = tx.QueryRow(ctx, taskForIssue.SQL, values...).Scan(
		&taskTenant, &owner, &status, &scopeText, &taskRepo, &taskType)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if errors.Is(err, pgx.ErrNoRows) || taskTenant.String() != tid.String() {
		return nil, domain.NotFound(fmt.Sprintf("task not found in tenant %s: %s", tid, task))
	}
	if !domain.IsLeased(status) || !owner.Valid || owner.String() != wid.String() {
		return nil, taskNotClaimed(
			fmt.Sprintf("task %s 当前不由工位 %s 持有，不能为它签发 scoped 令牌", task, wid))
	}
	declaredValue, err := decodeScope(scopeText)
	if err != nil {
		return nil, err
	}
	declared, isList := declaredValue.([]any)
	if !isList {
		return nil, domain.Validation(fmt.Sprintf("task %s 的 credentials_scope 不是数组", task))
	}
	var labels []string
	if requested == nil {
		labels, err = dedupeLabels(declared, "任务的 credentials_scope")
		if err != nil {
			return nil, err
		}
	} else {
		labels = requested
	}
	var outside []string
	for _, lbl := range labels {
		if !containsAny(declared, lbl) {
			outside = append(outside, lbl)
		}
	}
	if len(outside) > 0 {
		return nil, domain.Validation("labels 不在任务的 credentials_scope 内: " + py.Repr(anySlice(outside)))
	}

	now := s.now()
	stale, err := returningUUID(ctx, tx, revokeActiveForTask,
		map[string]any{"task_id": task, "now": now, "reason": Superseded})
	if err != nil {
		return nil, err
	}
	if len(stale) > 0 {
		ids := make([]string, len(stale))
		for i, g := range stale {
			ids[i] = g.String()
		}
		if err := auditRevoked(ctx, tx, task.String(), Superseded, ids); err != nil {
			return nil, err
		}
	}
	// 上一轮的任务级凭据（Runner 协议 1.3）同样作废：任务被重新认领，上一代签发的凭据不能再用
	if _, err := s.RevokeTaskCredentials(ctx, tx, task.String(), Superseded); err != nil {
		return nil, err
	}
	if len(labels) == 0 {
		return []ScopedGrant{}, nil
	}

	found, err := returningText(ctx, tx, labelsInTenant, map[string]any{"tenant_id": tid, "labels": labels})
	if err != nil {
		return nil, err
	}
	existing := make(map[string]bool, len(found))
	for _, lbl := range found {
		existing[lbl] = true
	}
	expiresAt := now.Add(ttl)
	grants := make([]ScopedGrant, 0, len(labels))
	for _, lbl := range labels {
		problem, err := s.scopedSecretProblem(ctx, tx, ScopedSecretTask{ID: task, Repo: taskRepo, Type: taskType}, lbl)
		if err != nil {
			return nil, err
		}
		if problem == "" && !existing[lbl] {
			// 凭证库里没有：载荷的形状一直只有 task_id 与 label，保持不变
			if _, err := audit.RecordTask(ctx, tx, task.String(), audit.Entry{
				Type: audit.CredentialMissing, Actor: "system",
				Payload: map[string]any{"task_id": task.String(), "label": lbl},
			}); err != nil {
				return nil, err
			}
			continue
		}
		if problem != "" {
			// 仓库密钥、环境密钥的标签不该发给这个任务：同样当它不存在，审计里带上原因
			if _, err := audit.RecordTask(ctx, tx, task.String(), audit.Entry{
				Type: audit.CredentialMissing, Actor: "system",
				Payload: map[string]any{"task_id": task.String(), "label": lbl, "reason": problem},
			}); err != nil {
				return nil, err
			}
			continue
		}
		grantID, err := control.NewUUID4()
		if err != nil {
			return nil, err
		}
		jti, err := tokenHex(jtiNBytes)
		if err != nil {
			return nil, err
		}
		token, err := Sign(ScopedClaims(wid.String(), tid.String(), task.String(), grantID.String(), lbl, jti,
			now.Unix(), expiresAt.Unix()), secret, ScopedTyp)
		if err != nil {
			return nil, err
		}
		if err := run(ctx, tx, insertGrant, map[string]any{
			"grant_id": grantID, "task_id": task, "worker_id": wid, "label": lbl, "jti": jti,
			"issued_at": now, "expires_at": expiresAt,
		}); err != nil {
			return nil, err
		}
		if _, err := audit.RecordTask(ctx, tx, task.String(), audit.Entry{
			Type: audit.CredentialIssued, Actor: "system",
			Payload: map[string]any{
				"grant_id": grantID.String(), "label": lbl, "task_id": task.String(), "worker_id": wid.String(),
			},
		}); err != nil {
			return nil, err
		}
		grants = append(grants, ScopedGrant{Label: lbl, GrantID: grantID.String(), Token: token, ExpiresAt: expiresAt})
	}
	return grants, nil
}

// decodeScope：credentials_scope 列（JSONB）读回的文本 → 值（数字保留原文、键序照 PG 的输出）。
func decodeScope(text *string) (any, error) {
	if text == nil {
		return nil, nil
	}
	return py.DecodeJSONOrdered([]byte(*text))
}

func containsAny(items []any, s string) bool {
	for _, item := range items {
		if lbl, ok := item.(string); ok && lbl == s {
			return true
		}
	}
	return false
}

// grantRow：一行 grant + 它所属任务的当前状态（_GRANT_WITH_TASK）。
type grantRow struct {
	taskID, workerID, tenantID control.UUID
	label, jti, status         string
	expiresAt                  time.Time
	revokedAt                  pgtype.Timestamptz
	taskStatus                 string
}

// loadGrant：_load_grant——grant 不存在返回 nil。
func loadGrant(ctx context.Context, tx pgx.Tx, grantID control.UUID) (*grantRow, error) {
	values, err := grantWithTask.Args(map[string]any{"grant_id": grantID})
	if err != nil {
		return nil, err
	}
	var r grantRow
	err = tx.QueryRow(ctx, grantWithTask.SQL, values...).Scan(&r.taskID, &r.workerID, &r.label, &r.jti,
		&r.status, &r.expiresAt, &r.revokedAt, &r.taskStatus, &r.tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// requireGrantUsable：grant 必须与令牌逐字段一致、active、未过期，且任务仍在持有租约的状态。
func (s *Service) requireGrantUsable(row *grantRow, taskID, workerID, label, jti string) *domain.Error {
	if row == nil {
		return invalid("scoped 令牌未登记")
	}
	if row.jti != jti || row.taskID.String() != taskID || row.workerID.String() != workerID || row.label != label {
		return invalid("scoped 令牌与登记不符")
	}
	if row.status != "active" || row.revokedAt.Valid {
		return revoked("scoped 令牌已吊销")
	}
	if !row.expiresAt.After(s.now()) {
		return expired("scoped 令牌已过期")
	}
	if !domain.IsLeased(row.taskStatus) {
		return revoked("任务已离开持有租约的状态，scoped 令牌随之失效")
	}
	return nil
}

// AuthenticateScoped 校验 scoped 令牌：验签 + exp + grant 仍 active、未过期、任务仍在持有租约。
//
// 否则 401。返回的 ScopedIdentity 是换明文的凭据（见 ResolveSecret）。
func (s *Service) AuthenticateScoped(ctx context.Context, tx pgx.Tx, token string) (*ScopedIdentity, error) {
	secret, err := s.jwtSecret()
	if err != nil {
		return nil, err
	}
	claims, fault := s.verify(token, secret, ScopedTyp)
	if fault != nil {
		return nil, fault
	}
	wid, fault := tokenUUID(claim(claims, "wid"), "wid")
	if fault != nil {
		return nil, fault
	}
	tid, fault := tokenUUID(claim(claims, "tid"), "tid")
	if fault != nil {
		return nil, fault
	}
	task, fault := tokenUUID(claim(claims, "task"), "task")
	if fault != nil {
		return nil, fault
	}
	gid, fault := tokenUUID(claim(claims, "gid"), "gid")
	if fault != nil {
		return nil, fault
	}
	lbl, _ := claim(claims, "lbl").(string)
	if lbl == "" {
		return nil, invalid("令牌载荷缺少 label")
	}
	jti, _ := claim(claims, "jti").(string) // Verify 已保证 jti 是非空字符串
	row, err := loadGrant(ctx, tx, gid)
	if err != nil {
		return nil, err
	}
	if fault := s.requireGrantUsable(row, task.String(), wid.String(), lbl, jti); fault != nil {
		return nil, fault
	}
	// 令牌里的租户也必须等于任务所属的租户：grant、任务、令牌三方对同一个租户负责
	if row.tenantID.String() != tid.String() {
		return nil, invalid("scoped 令牌与登记不符")
	}
	return &ScopedIdentity{
		TaskID: task.String(), WorkerID: wid.String(), GrantID: gid.String(), Label: lbl, JTI: jti,
	}, nil
}

// ResolveSecret 拿着 scoped 令牌换到的 ScopedIdentity 来换明文。每次换都记 credential.used。
//
// 不会只凭 identity 就给明文：这里重新核对 grant 仍可用（active、未过期、任务仍在持有租约的状态）
// 且与 identity 逐字段一致——即使调用方把 AuthenticateScoped 和 ResolveSecret 放在两个事务里，
// 中间发生的吊销也拦得住。只有 harness 该走这条路。
func (s *Service) ResolveSecret(ctx context.Context, tx pgx.Tx, identity ScopedIdentity) (string, error) {
	gid, err := uuidArg(identity.GrantID, "identity.grant_id")
	if err != nil {
		return "", err
	}
	row, err := loadGrant(ctx, tx, gid)
	if err != nil {
		return "", err
	}
	if fault := s.requireGrantUsable(row, identity.TaskID, identity.WorkerID, identity.Label, identity.JTI); fault != nil {
		return "", fault
	}
	master, err := s.masterKey()
	if err != nil {
		return "", err
	}
	values, err := secretForGrant.Args(map[string]any{"grant_id": gid})
	if err != nil {
		return "", err
	}
	var (
		ciphertext []byte
		iv         []byte
		keyID      string
	)
	err = tx.QueryRow(ctx, secretForGrant.SQL, values...).Scan(&ciphertext, &iv, &keyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", domain.NotFound(fmt.Sprintf("secret %s no longer exists", py.ReprStr(identity.Label)))
	}
	if err != nil {
		return "", err
	}
	plaintext, err := Decrypt(ciphertext, iv, keyID, master)
	if err != nil {
		return "", err
	}
	if _, err := audit.RecordTask(ctx, tx, identity.TaskID, audit.Entry{
		Type: audit.CredentialUsed, Actor: identity.WorkerID,
		Payload: map[string]any{
			"task_id": identity.TaskID, "grant_id": gid.String(), "label": identity.Label,
			"worker_id": identity.WorkerID,
		},
	}); err != nil {
		return "", err
	}
	return plaintext, nil
}

// ─────────────────────────────────────────────────────────────
// 吊销
// ─────────────────────────────────────────────────────────────

// RevokeForTask 吊销任务名下全部 active 的 grant（任务任一终态时调用）。返回吊销了几条（只数 grant）。
//
// 幂等：没有可吊销的返回 0，也不写审计。链仍可被 verify：每条 revoked 事件只记 id。
//
// 任务级凭据（Runner 协议 1.3）也在这里一并吊销（RevokeTaskCredentials）：调用方不必另外吊销，也不会漏。
func (s *Service) RevokeForTask(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error) {
	task, err := uuidArg(taskID, "task_id")
	if err != nil {
		return 0, err
	}
	why, err := reasonArg(reason)
	if err != nil {
		return 0, err
	}
	revoked, err := returningUUID(ctx, tx, revokeActiveForTask,
		map[string]any{"task_id": task, "now": s.now(), "reason": why})
	if err != nil {
		return 0, err
	}
	// 先各任务链的 credential.revoked，再同一任务链上的 task_credential.revoked——固定的先后顺序
	grantIDs := make([]string, len(revoked))
	for i, g := range revoked {
		grantIDs[i] = g.String()
	}
	sortStrings(grantIDs)
	if len(grantIDs) > 0 {
		if err := auditRevoked(ctx, tx, task.String(), why, grantIDs); err != nil {
			return 0, err
		}
	}
	if _, err := s.RevokeTaskCredentials(ctx, tx, task.String(), why); err != nil {
		return 0, err
	}
	return len(grantIDs), nil
}

// RevokeWorkerTokens：作废一个工位名下所有还没作废的 worker_token，返回作废的枚数
// （重新登记成功时由 registry 调用——同一台主机重新登记之后，此前签发的令牌都不该再有效）。
//
// 只动 worker_credentials：任务级的 scoped grant 跟着任务走，这里不碰；也不另记 credential.revoked_worker，
// 事由与枚数记在 worker.registered 的审计载荷里（revoked_tokens）。要作废一个工位的全部凭证（连 scoped grant）
// 用 RevokeWorker。
func (s *Service) RevokeWorkerTokens(ctx context.Context, tx pgx.Tx, workerID string) (int, error) {
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return 0, err
	}
	jtis, err := returningText(ctx, tx, revokeWorkerTokens, map[string]any{"worker_id": wid, "now": s.now()})
	if err != nil {
		return 0, err
	}
	return len(jtis), nil
}

// RevokeWorker 吊销一个工位的全部凭证：worker_token、它名下仍 active 的 scoped grant，以及任务级凭据
// （Runner 协议 1.3；吊销原因同为管理员填写的这一个，每张记一条 task_credential.revoked）。
//
// 工位失联或被判定不可信时调用。返回吊销的条目数（worker_token 数 + grant 数；任务级凭据不计入这个数）。
// 审计顺序：先各任务链的 credential.revoked 与 task_credential.revoked（按 task_id 排序），再工位链的
// credential.revoked_worker——固定顺序，避免与别的并发事务交叉加锁。
func (s *Service) RevokeWorker(ctx context.Context, tx pgx.Tx, workerID, reason string) (int, error) {
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return 0, err
	}
	why, err := reasonArg(reason)
	if err != nil {
		return 0, err
	}
	now := s.now()
	tokenJTIs, err := returningText(ctx, tx, revokeWorkerTokens, map[string]any{"worker_id": wid, "now": now})
	if err != nil {
		return 0, err
	}
	taskCredentials, err := s.revokeTaskCredentialsOfWorkerID(ctx, tx, wid, why, now)
	if err != nil {
		return 0, err
	}
	values, err := revokeGrantsOfWorker.Args(map[string]any{"worker_id": wid, "now": now, "reason": why})
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, revokeGrantsOfWorker.SQL, values...)
	if err != nil {
		return 0, err
	}
	type grantRef struct{ grantID, taskID control.UUID }
	var grantRows []grantRef
	for rows.Next() {
		var r grantRef
		if err := rows.Scan(&r.grantID, &r.taskID); err != nil {
			rows.Close()
			return 0, err
		}
		grantRows = append(grantRows, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	byTask := map[string][]string{}
	var taskIDs []string
	for _, g := range grantRows {
		key := g.taskID.String()
		if _, seen := byTask[key]; !seen {
			taskIDs = append(taskIDs, key)
		}
		byTask[key] = append(byTask[key], g.grantID.String())
	}
	sortStrings(taskIDs)
	allGrants := make([]string, 0, len(grantRows))
	for _, taskID := range taskIDs {
		ids := byTask[taskID]
		sortStrings(ids)
		allGrants = append(allGrants, ids...)
		if err := auditRevoked(ctx, tx, taskID, why, ids); err != nil {
			return 0, err
		}
	}
	count := len(tokenJTIs) + len(grantRows)
	// 任务级凭据的审计跟着各任务链的事件排在前面（按 task_id、再按 jti）
	if err := s.auditTaskCredentialsRevoked(ctx, tx, taskCredentials, why); err != nil {
		return 0, err
	}
	if count > 0 || len(taskCredentials) > 0 {
		payload := map[string]any{
			"worker_id": wid.String(), "reason": why,
			"worker_token_jtis": sortedCopy(tokenJTIs), "grant_ids": sortedCopy(allGrants),
			"count": count,
		}
		// 只有吊销了任务级凭据时才带这个键
		if len(taskCredentials) > 0 {
			jtis := make([]string, len(taskCredentials))
			for i, ref := range taskCredentials {
				jtis[i] = ref.jti
			}
			payload["task_credential_jtis"] = sortedCopy(jtis)
		}
		if _, err := audit.RecordWorker(ctx, tx, wid.String(), audit.Entry{
			Type: audit.CredentialRevokedWorker, Actor: "system",
			Payload: payload,
		}); err != nil {
			return 0, err
		}
	}
	return count, nil
}
