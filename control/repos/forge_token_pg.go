package repos

// 每个仓库自己的平台访问令牌（ADR-009）——存取。两张表：
//   - repo_access_request_tokens：接入申请附带的令牌。申请人在申请待审期间写入或替换（SetRequestForgeToken）；
//     批准时转到仓库名下（moveRequestToken，由 DecideRequest 调用），撤回或驳回时删掉（dropRequestToken）；
//   - repo_forge_tokens：已接入的仓库自己的令牌，一个仓库一枚。有 secrets 权限的成员与平台管理员可以替换
//     （SetForgeToken）或删除（DeleteForgeToken）。
//
// 明文只在两个地方出现：写入时 Encrypt 之前、ForgeTokenForIngress 里 Decrypt 之后（直接交给接入层）。

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

var insertRequestToken = control.MustCompile(`
    INSERT INTO repo_access_request_tokens (request_id, ciphertext, iv, master_key_id, created_at)
    VALUES (CAST(:request_id AS uuid), :ciphertext, :iv, :master_key_id, :now)
    ON CONFLICT (request_id) DO UPDATE
       SET ciphertext = EXCLUDED.ciphertext, iv = EXCLUDED.iv, master_key_id = EXCLUDED.master_key_id,
           created_at = EXCLUDED.created_at
    `)

var getRequestToken = control.MustCompile(
	"SELECT ciphertext, iv, master_key_id FROM repo_access_request_tokens WHERE request_id = CAST(:request_id AS uuid)")

var hasRequestToken = control.MustCompile(
	"SELECT 1 FROM repo_access_request_tokens WHERE request_id = CAST(:request_id AS uuid)")

var deleteRequestToken = control.MustCompile(
	"DELETE FROM repo_access_request_tokens WHERE request_id = CAST(:request_id AS uuid)")

var upsertRepoToken = control.MustCompile(`
    INSERT INTO repo_forge_tokens (repo_id, ciphertext, iv, master_key_id, created_at, updated_at, updated_by)
    VALUES (CAST(:repo_id AS uuid), :ciphertext, :iv, :master_key_id, :now, :now, :updated_by)
    ON CONFLICT (repo_id) DO UPDATE
       SET ciphertext = EXCLUDED.ciphertext, iv = EXCLUDED.iv, master_key_id = EXCLUDED.master_key_id,
           updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by
    `)

var getRepoTokenMeta = control.MustCompile(
	"SELECT updated_at, updated_by FROM repo_forge_tokens WHERE repo_id = CAST(:repo_id AS uuid)")

var deleteRepoToken = control.MustCompile(
	"DELETE FROM repo_forge_tokens WHERE repo_id = CAST(:repo_id AS uuid) RETURNING repo_id")

// repoTokenByName / requestTokenByName：接入层按平台与仓库名取令牌（ForgeTokenForIngress）。仓库名不分大小写。
// 仓库那一项只认可用的仓库（未停用、未到期）；申请那一项只认待审的——审批之前接入层识别仓库公开还是私有，
// 用的就是申请人附带的那一枚。
var repoTokenByName = control.MustCompile(`
    SELECT t.ciphertext, t.iv, t.master_key_id, r.repo_id
    FROM repo_forge_tokens t
    JOIN repositories r ON r.repo_id = t.repo_id
    WHERE r.provider = :provider AND lower(r.full_name) = :full_name
      AND r.status <> 'suspended' AND (r.expires_at IS NULL OR r.expires_at > :now)
    ORDER BY r.repo_id
    LIMIT 1`)

var requestTokenByName = control.MustCompile(`
    SELECT t.ciphertext, t.iv, t.master_key_id
    FROM repo_access_request_tokens t
    JOIN repo_access_requests q ON q.request_id = t.request_id
    WHERE q.status = 'pending' AND q.provider = :provider AND lower(q.full_name) = :full_name
    ORDER BY q.created_at DESC, q.request_id
    LIMIT 1`)

// sealedToken：加密之后的三列（与 repository_webhook_keys 相同）。
type sealedToken struct {
	Ciphertext  []byte
	IV          []byte
	MasterKeyID string
}

// sealForgeToken：明文 → 三列。用的是凭证库当前的主密钥。
func (s *Service) sealForgeToken(token string) (*sealedToken, error) {
	cred, err := s.credential()
	if err != nil {
		return nil, err
	}
	master, err := cred.CurrentMasterKey()
	if err != nil {
		return nil, err
	}
	ciphertext, iv, masterKeyID, err := credential.Encrypt([]byte(token), master)
	if err != nil {
		return nil, err
	}
	return &sealedToken{Ciphertext: ciphertext, IV: iv, MasterKeyID: masterKeyID}, nil
}

// openForgeToken：三列 → 明文。只给 ForgeTokenForIngress 用。
func (s *Service) openForgeToken(sealed *sealedToken) (string, error) {
	cred, err := s.credential()
	if err != nil {
		return "", err
	}
	master, err := cred.CurrentMasterKey()
	if err != nil {
		return "", err
	}
	plain, err := credential.Decrypt(sealed.Ciphertext, sealed.IV, sealed.MasterKeyID, master)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// scanSealed：读一行密文。master_key_id 为空只可能是行被改坏：交给 Decrypt 报「key_id 不符」。
func scanSealed(row pgx.Row) (*sealedToken, error) {
	var st sealedToken
	var keyID pgtype.Text
	if err := row.Scan(&st.Ciphertext, &st.IV, &keyID); err != nil {
		return nil, err
	}
	st.MasterKeyID = ""
	if keyID.Valid {
		st.MasterKeyID = keyID.String
	}
	return &st, nil
}

// ─────────────────────────────────────────────────────────────
// 申请附带的令牌
// ─────────────────────────────────────────────────────────────

// SetRequestForgeToken：申请人在自己的待审申请上写入或替换访问令牌。申请不存在或不是自己的 → 404（文案相同）；
// 已处理 → 409 request_not_pending。替换不保留旧的。
func (s *Service) SetRequestForgeToken(ctx context.Context, tx pgx.Tx, requestID string, value any, viewer string) (*py.OD, error) {
	token, err := forgeTokenValue(value)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, domain.Validation("forge_token 必填")
	}
	rid, err := uuidArg(requestID, "request_id")
	if err != nil {
		return nil, err
	}
	// 与撤回、审批同一把锁：待审期间才能改
	row, err := requestByID(ctx, tx, lockRequest, rid)
	if err != nil {
		return nil, err
	}
	if row == nil || !sameUser(&row.RequestedBy, viewer) {
		return nil, domain.NotFound("repo access request not found: " + requestID)
	}
	if row.Status != "pending" {
		return nil, domain.Conflict("该申请已处理，不能再改访问令牌").WithCode("request_not_pending")
	}
	sealed, err := s.sealForgeToken(token)
	if err != nil {
		return nil, err
	}
	now := s.clock()
	if err := run(ctx, tx, insertRequestToken, map[string]any{
		"request_id": rid, "ciphertext": sealed.Ciphertext, "iv": sealed.IV,
		"master_key_id": sealed.MasterKeyID, "now": now,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type:    audit.RepoForgeTokenStored,
		Actor:   viewer,
		Payload: py.NewOD("request_id", rid.String(), "provider", row.Provider, "full_name", row.FullName),
	}); err != nil {
		return nil, err
	}
	return py.NewOD("request_id", rid.String(), "forge_token_set", true), nil
}

// RequestForgeTokenInfo：某条申请有没有附带访问令牌（审批的人据此知道批准之后接入层能不能读到这个仓库）。
// 可见范围与看申请本身相同：申请人自己，或管理员 / 服务令牌（viewer 为空）。
func (s *Service) RequestForgeTokenInfo(ctx context.Context, tx pgx.Tx, requestID string, viewer *string) (*py.OD, error) {
	rid, err := uuidArg(requestID, "request_id")
	if err != nil {
		return nil, err
	}
	row, err := requestByID(ctx, tx, getRequest, rid)
	if err != nil {
		return nil, err
	}
	if row == nil || (viewer != nil && !sameUser(&row.RequestedBy, *viewer)) {
		return nil, domain.NotFound("repo access request not found: " + requestID)
	}
	values, err := hasRequestToken.Args(map[string]any{"request_id": rid})
	if err != nil {
		return nil, err
	}
	var one int
	set := true
	if err := tx.QueryRow(ctx, hasRequestToken.SQL, values...).Scan(&one); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		set = false
	}
	return py.NewOD("request_id", rid.String(), "forge_token_set", set), nil
}

// dropRequestToken：申请作废（撤回 / 驳回）时删掉它附带的令牌。没有也不算错。
func dropRequestToken(ctx context.Context, tx pgx.Tx, requestID control.UUID) error {
	return run(ctx, tx, deleteRequestToken, map[string]any{"request_id": requestID})
}

// moveRequestToken：批准接入时把申请附带的令牌转到仓库名下，再删掉申请那一行。仓库原来有一枚的，被这一枚替换
// （重新申请时申请人给的是最新的）。申请没有附带令牌 → 什么都不做，仓库原有的保持不变。
func (s *Service) moveRequestToken(ctx context.Context, tx pgx.Tx, requestID, repoID control.UUID, by string,
	now time.Time) (bool, error) {
	values, err := getRequestToken.Args(map[string]any{"request_id": requestID})
	if err != nil {
		return false, err
	}
	sealed, err := scanSealed(tx.QueryRow(ctx, getRequestToken.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := run(ctx, tx, upsertRepoToken, map[string]any{
		"repo_id": repoID, "ciphertext": sealed.Ciphertext, "iv": sealed.IV,
		"master_key_id": sealed.MasterKeyID, "now": now, "updated_by": by,
	}); err != nil {
		return false, err
	}
	if err := dropRequestToken(ctx, tx, requestID); err != nil {
		return false, err
	}
	return true, nil
}

// ─────────────────────────────────────────────────────────────
// 已接入的仓库
// ─────────────────────────────────────────────────────────────

// ForgeTokenInfo：某个仓库的访问令牌现在的状态（有没有、什么时候、谁设置的）。仓库要可见（read）。
func (s *Service) ForgeTokenInfo(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) (*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermRead)
	if err != nil {
		return nil, err
	}
	values, err := getRepoTokenMeta.Args(map[string]any{"repo_id": repo.RepoID})
	if err != nil {
		return nil, err
	}
	var updatedAt pgtype.Timestamptz
	var updatedBy pgtype.Text
	set := true
	if err := tx.QueryRow(ctx, getRepoTokenMeta.SQL, values...).Scan(&updatedAt, &updatedBy); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		set = false
	}
	return forgeTokenDict(repo.RepoID.String(), set, timeOf(updatedAt), textOf(updatedBy),
		repo.member.Can(authz.PermSecrets)), nil
}

// SetForgeToken：替换某个仓库的访问令牌（有 secrets 权限的成员或管理员）。仓库必须是已接入、未到期、未停用
// （409 repository_not_active）。
func (s *Service) SetForgeToken(ctx context.Context, tx pgx.Tx, repoID string, value any, viewer *string,
	actor string) (*py.OD, error) {
	token, err := forgeTokenValue(value)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, domain.Validation("forge_token 必填")
	}
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	repo, err := s.repoFor(ctx, tx, rid.String(), viewer, true, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	if repo.State != "active" {
		return nil, domain.Conflict("仓库已停用或已到期，不能改访问令牌").WithCode("repository_not_active")
	}
	sealed, err := s.sealForgeToken(token)
	if err != nil {
		return nil, err
	}
	now := s.clock()
	if err := run(ctx, tx, upsertRepoToken, map[string]any{
		"repo_id": rid, "ciphertext": sealed.Ciphertext, "iv": sealed.IV,
		"master_key_id": sealed.MasterKeyID, "now": now, "updated_by": actor,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepoForgeTokenStored, Actor: actor,
		Payload: py.NewOD("repo_id", rid.String(), "provider", repo.Provider, "full_name", repo.FullName),
	}); err != nil {
		return nil, err
	}
	return forgeTokenDict(rid.String(), true, &now, &actor, true), nil
}

// DeleteForgeToken：删掉某个仓库的访问令牌（有 secrets 权限的成员或管理员）。幂等：本来就没有时仍是成功，
// 不重复记审计。删除之后接入层处理这个仓库时退回配置里那一枚平台级的令牌（如果有）。
func (s *Service) DeleteForgeToken(ctx context.Context, tx pgx.Tx, repoID string, viewer *string, actor string) (*py.OD, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	repo, err := s.repoFor(ctx, tx, rid.String(), viewer, false, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	values, err := deleteRepoToken.Args(map[string]any{"repo_id": rid})
	if err != nil {
		return nil, err
	}
	var gone control.UUID
	err = tx.QueryRow(ctx, deleteRepoToken.SQL, values...).Scan(&gone)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
			Type:    audit.RepoForgeTokenDeleted,
			Actor:   actor,
			Payload: py.NewOD("repo_id", rid.String(), "provider", repo.Provider, "full_name", repo.FullName),
		}); err != nil {
			return nil, err
		}
	}
	return forgeTokenDict(rid.String(), false, nil, nil, true), nil
}

// ─────────────────────────────────────────────────────────────
// 给接入层
// ─────────────────────────────────────────────────────────────

// ForgeTokenForIngress：forge_token_for_ingress——接入层处理某个仓库的请求之前，按平台与仓库名取这个仓库自己的
// 访问令牌（只给服务令牌的内部接口用）。
//
// → {repo_id, token}；这个仓库没有自己的令牌 → nil（接口层回 data 为 null），接入层退回配置里那一枚。
// 先找可用的仓库（未停用、未到期）名下的那一枚；没有再找这个仓库待审申请附带的那一枚——审批之前接入层要识别
// 仓库在平台上是公开还是私有，用的是申请人附带的令牌。调用方应缓存 ≤30 秒：替换、删除、仓库停用都靠这层缓存
// 的上限保证最迟 30 秒生效。
func (s *Service) ForgeTokenForIngress(ctx context.Context, tx pgx.Tx, provider, fullName string) (*py.OD, error) {
	prov := strings.ToLower(py.Strip(provider))
	name := strings.ToLower(py.Strip(fullName))
	if prov == "" || name == "" {
		return nil, nil
	}
	now := s.clock()
	values, err := repoTokenByName.Args(map[string]any{"provider": prov, "full_name": name, "now": now})
	if err != nil {
		return nil, err
	}
	var repoID control.UUID
	sealed := &sealedToken{}
	var keyID pgtype.Text
	err = tx.QueryRow(ctx, repoTokenByName.SQL, values...).Scan(&sealed.Ciphertext, &sealed.IV, &keyID, &repoID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if keyID.Valid {
			sealed.MasterKeyID = keyID.String
		}
		token, err := s.openForgeToken(sealed)
		if err != nil {
			return nil, err
		}
		return py.NewOD("repo_id", repoID.String(), "token", token), nil
	}

	values, err = requestTokenByName.Args(map[string]any{"provider": prov, "full_name": name})
	if err != nil {
		return nil, err
	}
	sealed, err = scanSealed(tx.QueryRow(ctx, requestTokenByName.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	token, err := s.openForgeToken(sealed)
	if err != nil {
		return nil, err
	}
	return py.NewOD("repo_id", nil, "token", token), nil
}
