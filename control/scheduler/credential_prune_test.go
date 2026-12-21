package scheduler

// 任务级凭据记录的清理（不连库的部分）：删了行就在系统链上记一条事件、没删就不记、审计写不进去就报错、
// 保留期 0 或任务级凭据的总开关关闭时每一轮都不清理、清理每小时至多一轮。真正删行与回滚的用例在
// verify_limits_pg_test.go。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// pruneOnlyLoops：一轮 Tick 里事务内的几步都换成空桩，只留事务之外的清理按配置执行。任务级凭据的总开关
// 缺省打开（与配置的缺省一致）。
func pruneOnlyLoops(retentionDays int) *Loops {
	return &Loops{
		ReapInterval:            time.Second,
		AnchorInterval:          time.Hour,
		CancelGraceSeconds:      600,
		CredentialRetentionDays: retentionDays,
		TaskCredentialEnforce:   true,
		deps: loopsDeps{
			inTx:          func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
			systemRenew:   func(context.Context, pgx.Tx) (int, error) { return 0, nil },
			reapExpired:   func(context.Context, pgx.Tx) ([]lease.Reaped, error) { return nil, nil },
			cancelOverdue: func(context.Context, pgx.Tx, time.Time) ([]lease.OverdueCancel, error) { return nil, nil },
			createAnchor:  func(context.Context, pgx.Tx, time.Time) (*audit.AnchorResult, error) { return nil, nil },
		},
	}
}

// 审计事件的载荷：只记删了多少行、截止时间、保留期，顺序固定；没有敏感键，能进审计链。
func TestCredentialPrune_DeletedRowsAreAuditedOnTheSystemChain(t *testing.T) {
	cutoff := time.Date(2026, 11, 10, 8, 30, 0, 0, time.FixedZone("东八区", 8*3600))
	var recorded []audit.Entry
	l := pruneOnlyLoops(30)
	l.deps.pruneCredentialRows = func(_ context.Context, _ pgx.Tx, retentionDays, limit int) (int64, time.Time, error) {
		if retentionDays != 30 || limit != RetentionPruneBatch {
			t.Errorf("删除用的参数应是保留期 30、上限 %d，得到 %d、%d", RetentionPruneBatch, retentionDays, limit)
		}
		return 3, cutoff, nil
	}
	l.deps.recordSystem = func(_ context.Context, _ pgx.Tx, e audit.Entry) (*audit.Event, error) {
		recorded = append(recorded, e)
		return &audit.Event{}, nil
	}

	deleted, err := l.pruneTaskCredentials(context.Background(), nil, 30, RetentionPruneBatch)
	if err != nil || deleted != 3 {
		t.Fatalf("应删 3 行且不报错：删了 %d 行，错误 %v", deleted, err)
	}
	if len(recorded) != 1 {
		t.Fatalf("删了行应记 1 条审计事件，实际 %d 条", len(recorded))
	}
	e := recorded[0]
	if e.Type != audit.TaskCredentialsPruned {
		t.Errorf("事件类型应是 %s，得到 %s", audit.TaskCredentialsPruned, e.Type)
	}
	if e.Actor != "control" {
		t.Errorf("写入方应是 control，得到 %q", e.Actor)
	}
	payload, ok := e.Payload.(*py.OD)
	if !ok {
		t.Fatalf("载荷应是有序字典，得到 %T", e.Payload)
	}
	wantKeys := []string{credentialPruneDeletedKey, credentialPruneCutoffKey, credentialPruneRetentionKey}
	if len(payload.Keys) != len(wantKeys) {
		t.Fatalf("载荷应只有 %d 个键，得到 %v", len(wantKeys), payload.Keys)
	}
	for i, key := range wantKeys {
		if payload.Keys[i] != key {
			t.Errorf("载荷第 %d 个键应是 %s，得到 %s", i, key, payload.Keys[i])
		}
	}
	if payload.Vals[credentialPruneDeletedKey] != int64(3) {
		t.Errorf("载荷里的行数应是 3，得到 %v", payload.Vals[credentialPruneDeletedKey])
	}
	// 时间统一写成 UTC：东八区的 08:30 是 UTC 的 00:30
	if payload.Vals[credentialPruneCutoffKey] != "2026-11-10T00:30:00Z" {
		t.Errorf("载荷里的截止时间应是 UTC 的 ISO 文本，得到 %v", payload.Vals[credentialPruneCutoffKey])
	}
	if payload.Vals[credentialPruneRetentionKey] != 30 {
		t.Errorf("载荷里的保留期应是 30，得到 %v", payload.Vals[credentialPruneRetentionKey])
	}
	if _, err := audit.CanonicalPayload(e.Payload); err != nil {
		t.Errorf("这条事件的载荷应当能进审计链，被拒：%v", err)
	}
	// 事件类型登记过，并声明为 Go 版独有
	if !audit.KnownEventType(audit.TaskCredentialsPruned) || !audit.GoOnlyEventTypes[audit.TaskCredentialsPruned] {
		t.Errorf("%s 应当登记为 Go 版独有的事件类型", audit.TaskCredentialsPruned)
	}
}

// 没删掉行：不记审计事件。
func TestCredentialPrune_NothingDeletedMeansNoEvent(t *testing.T) {
	l := pruneOnlyLoops(30)
	l.deps.pruneCredentialRows = func(context.Context, pgx.Tx, int, int) (int64, time.Time, error) {
		return 0, time.Time{}, nil
	}
	l.deps.recordSystem = func(_ context.Context, _ pgx.Tx, e audit.Entry) (*audit.Event, error) {
		t.Errorf("没删掉行却不该记事件，记了 %s", e.Type)
		return &audit.Event{}, nil
	}
	deleted, err := l.pruneTaskCredentials(context.Background(), nil, 30, RetentionPruneBatch)
	if err != nil || deleted != 0 {
		t.Errorf("没删掉行应返回 0 且不报错：删了 %d 行，错误 %v", deleted, err)
	}
}

// 审计写不进去：清理报错（真实事务里这一轮的删除随之回滚）。
func TestCredentialPrune_AuditFailureFailsThePrune(t *testing.T) {
	l := pruneOnlyLoops(30)
	l.deps.pruneCredentialRows = func(context.Context, pgx.Tx, int, int) (int64, time.Time, error) {
		return 2, time.Now(), nil
	}
	l.deps.recordSystem = func(context.Context, pgx.Tx, audit.Entry) (*audit.Event, error) {
		return nil, errors.New("audit unavailable")
	}
	if _, err := l.pruneTaskCredentials(context.Background(), nil, 30, RetentionPruneBatch); err == nil {
		t.Fatal("审计写不进去时清理应当报错")
	}
}

// 删除这一步出错：原样报错，不去记审计事件。
func TestCredentialPrune_DeleteFailureIsReportedWithoutAnEvent(t *testing.T) {
	l := pruneOnlyLoops(30)
	l.deps.pruneCredentialRows = func(context.Context, pgx.Tx, int, int) (int64, time.Time, error) {
		return 0, time.Time{}, errors.New("delete failed")
	}
	l.deps.recordSystem = func(_ context.Context, _ pgx.Tx, e audit.Entry) (*audit.Event, error) {
		t.Errorf("删除失败时不该记事件，记了 %s", e.Type)
		return &audit.Event{}, nil
	}
	if _, err := l.pruneTaskCredentials(context.Background(), nil, 30, RetentionPruneBatch); err == nil {
		t.Fatal("删除失败时清理应当报错")
	}
}

// 保留期 0：每一轮都不清理任务级凭据；配了保留期：到时间才清理，且每小时至多一轮。
func TestCredentialPrune_RetentionZeroNeverPrunesAndPruneRunsAtMostHourly(t *testing.T) {
	var calls [][2]int
	prune := func(_ context.Context, _ *pgxpool.Pool, retentionDays, limit int) (int64, error) {
		calls = append(calls, [2]int{retentionDays, limit})
		return 0, nil
	}

	off := pruneOnlyLoops(0)
	off.deps.pruneTaskCredentials = prune
	for i := 0; i < 3; i++ {
		if _, err := off.Tick(context.Background(), false); err != nil {
			t.Fatalf("保留期 0 的一轮不应报错：%v", err)
		}
	}
	if len(calls) != 0 {
		t.Errorf("保留期 0 时不应清理任务级凭据，实际调用了 %d 次", len(calls))
	}

	on := pruneOnlyLoops(30)
	on.deps.pruneTaskCredentials = prune
	for i := 0; i < 3; i++ {
		if _, err := on.Tick(context.Background(), false); err != nil {
			t.Fatalf("保留期 30 的一轮不应报错：%v", err)
		}
	}
	if len(calls) != 1 || calls[0] != [2]int{30, RetentionPruneBatch} {
		t.Errorf("三轮连续的 Tick 应只清理一次（每小时至多一轮），参数为保留期 30 与上限 %d；实际调用 %v", RetentionPruneBatch, calls)
	}
}

// 任务级凭据的总开关关闭：即使配了保留期，周期循环也不碰任务级凭据的记录；产物的清理不受这个开关影响。
func TestCredentialPrune_MasterSwitchOffNeverPrunes(t *testing.T) {
	credentialCalls, artifactCalls := 0, 0
	l := pruneOnlyLoops(30)
	l.TaskCredentialEnforce = false
	l.ArtifactRetentionDays = 30
	l.deps.pruneTaskCredentials = func(context.Context, *pgxpool.Pool, int, int) (int64, error) {
		credentialCalls++
		return 0, nil
	}
	l.deps.expiredArtifacts = func(context.Context, *pgxpool.Pool, int, int) ([]expiredArtifact, error) {
		artifactCalls++
		return nil, nil
	}
	for i := 0; i < 2; i++ {
		l.lastRetentionPrune = nil
		if _, err := l.Tick(context.Background(), false); err != nil {
			t.Fatalf("总开关关闭的一轮不应报错：%v", err)
		}
	}
	if credentialCalls != 0 {
		t.Errorf("总开关关闭时不应清理任务级凭据的记录，实际调用了 %d 次", credentialCalls)
	}
	if artifactCalls != 2 {
		t.Errorf("总开关关闭不影响产物的清理：两轮应各查一次到期产物，实际 %d 次", artifactCalls)
	}
	// 只看判断本身：保留期与总开关两个条件缺一不可
	on := pruneOnlyLoops(30)
	if !on.credentialRetentionEnabled() {
		t.Error("保留期 30、总开关打开：应当清理")
	}
	on.TaskCredentialEnforce = false
	if on.credentialRetentionEnabled() {
		t.Error("总开关关闭：不应当清理")
	}
	on.TaskCredentialEnforce = true
	on.CredentialRetentionDays = 0
	if on.credentialRetentionEnabled() {
		t.Error("保留期 0：不应当清理")
	}
}
