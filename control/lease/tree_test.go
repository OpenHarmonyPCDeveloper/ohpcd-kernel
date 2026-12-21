package lease

// 认领语句（不连库能核对的部分）：由 pickTask 的原文派生，只换说好的几处；功能包登记的可认领状态和附加条件
// 按登记拼进去；交还工位与内核写任务的几条语句把续做内容放在载荷里功能包自己的那一块。
// 真正选到哪一个任务、语句对不对得上数据库，在连库测试里。

import (
	"slices"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// defaultClaim：没有功能包登记时的认领语句——只有「在排队的任务里选」这一条。
func defaultClaim(t *testing.T) *claimStmts {
	t.Helper()
	stmts, err := buildClaim(nil)
	if err != nil {
		t.Fatalf("生成默认的认领语句失败：%v", err)
	}
	return stmts
}

// 没有功能包登记时，认领语句与 pickTask 的差别只在三处：协议版本的闸门、降级任务派给谁的闸门、RETURNING 多带
// 任务要求的最低协议次版本；状态条件、行锁子句与其余条件逐字相同。把这几处改回去应得到 pickTask 的原文。
func TestClaimStatementWithoutFeaturesDiffersFromPickTaskInThreePlaces(t *testing.T) {
	src := defaultClaim(t).queued.Src
	repl := [][2]string{
		{pickGroupTail + pickDelegation, pickGroupTail},
		{pickGate + "\n        " + pickOrderBy, pickOrderBy},
		{pickReturning + pickExtra, pickReturning},
	}
	back := src
	for _, r := range repl {
		if strings.Count(back, r[0]) != 1 {
			t.Fatalf("认领语句里 %q 出现了 %d 次，应为 1 次", r[0], strings.Count(back, r[0]))
		}
		back = strings.Replace(back, r[0], r[1], 1)
	}
	if back != pickTask.Src {
		t.Error("把三处改回去之后与 pickTask 的原文不一样")
	}
	for _, want := range []string{"WHERE t.status = 'queued'", "AND t.status = 'queued'", pickLockClause} {
		if !strings.Contains(src, want) {
			t.Errorf("认领语句里应有 %q", want)
		}
	}
	if strings.Contains(src, "task_trees") || strings.Contains(src, "task_ext") || strings.Contains(src, " t.tree_id") {
		t.Error("内核的认领语句不该引用功能包的表和列")
	}
	if strings.Count(src, pickDelegation) != 1 || strings.Count(src, pickGate) != 1 {
		t.Error("两道闸门应各出现一次")
	}
}

// 没有可认领的状态登记时只有「在排队的任务里选」这一条语句。
func TestClaimStatementsWithoutClaimableStatuses(t *testing.T) {
	stmts, err := deriveClaims(nil, nil)
	if err != nil {
		t.Fatalf("生成认领语句失败：%v", err)
	}
	if stmts.claimable != nil {
		t.Error("没有可认领的状态时不应有第二条认领语句")
	}
}

// 功能包登记了可认领的状态和附加条件之后：第二条认领语句在登记为可认领的状态里选；登记的条件接在协议版本的
// 闸门之后，两条语句里都有；登记的条件原样出现，可以引用认领的参数。这里登记的是内核的样例功能包（pgtest）。
func TestClaimStatementIncludesRegisteredStatusesAndConditions(t *testing.T) {
	if err := domain.RegisterStatuses(pgtest.SampleOwner, pgtest.SampleStatuses()); err != nil {
		t.Fatalf("登记状态失败：%v", err)
	}
	defer resetClaimRules(t)
	condition := pgtest.SampleClaimCondition
	if err := RegisterClaimRule(ClaimRule{Owner: pgtest.SampleOwner, Condition: condition}); err != nil {
		t.Fatalf("登记认领规则失败：%v", err)
	}
	stmts := claimStmt.Load()
	if stmts.claimable == nil {
		t.Fatal("登记了可认领的状态后应有第二条认领语句")
	}
	src := stmts.queued.Src
	for _, want := range []string{
		"WHERE t.status = 'queued'",
		"AND t.status = 'queued'",
		pickGate + " AND (" + condition + ")\n        " + pickOrderBy,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("第一条认领语句里应有 %q", want)
		}
	}
	if strings.Count(src, condition) != 1 {
		t.Error("登记的条件应恰好出现一次")
	}
	// 第二条：在登记为可认领的状态里选，条件相同，行锁子句仍是原文的（不联表）
	second := stmts.claimable.Src
	statuses := claimableStatuses()
	if !slices.Contains(statuses, pgtest.SampleClaimable) {
		t.Fatalf("登记的可认领的状态里应有 %s，实际 %v", pgtest.SampleClaimable, statuses)
	}
	quoted := make([]string, len(statuses))
	for i, s := range statuses {
		quoted[i] = "'" + s + "'"
	}
	in := strings.Join(quoted, ", ")
	for _, want := range []string{
		"WHERE t.status IN (" + in + ")",
		"AND t.status IN (" + in + ")",
		pickGate + " AND (" + condition + ")\n        " + pickOrderBy,
		pickLockClause,
	} {
		if !strings.Contains(second, want) {
			t.Errorf("第二条认领语句里应有 %q", want)
		}
	}
	// 登记的条件里有功能包自己的联表，那写在它的子查询里；条件之外语句不联表
	if strings.Count(second, condition) != 1 || strings.Contains(strings.Replace(second, condition, "", 1), " JOIN ") {
		t.Error("登记的条件在第二条里应恰好出现一次，条件之外不该联表")
	}
	// 多个功能包的条件按登记的先后依次拼接
	if err := RegisterClaimRule(ClaimRule{Owner: "other", Condition: "t.payload->>'job' IS NOT NULL OR CAST(:public_machine AS boolean)"}); err != nil {
		t.Fatalf("登记认领规则失败：%v", err)
	}
	src = claimStmt.Load().queued.Src
	other := "t.payload->>'job' IS NOT NULL"
	if strings.Count(src, other) != 1 || strings.Count(src, "xtest_task_ext") != 1 ||
		strings.Index(src, "xtest_task_ext") > strings.Index(src, other) {
		t.Error("两个功能包的条件应各出现一次，按登记的先后拼接")
	}
}

// 登记不合规时报错，并且不换上新的语句：条件是空的；条件引用了认领参数之外的名字（执行计划核对时报）。
// 同一个功能包再次登记时换掉它之前的那一条。
func TestRegisterClaimRuleRejectsAndReplaces(t *testing.T) {
	defer resetClaimRules(t)
	before := claimStmt.Load()
	if err := RegisterClaimRule(ClaimRule{Owner: pgtest.SampleOwner, Condition: "   "}); err == nil {
		t.Error("空的条件应当报错")
	}
	if claimStmt.Load() != before {
		t.Error("登记出错时不应换上新的语句")
	}
	if err := RegisterClaimRule(ClaimRule{Owner: pgtest.SampleOwner, Condition: "t.priority >= CAST(:min_priority AS int)"}); err != nil {
		t.Fatalf("条件本身写得对，登记应当成功（对数据库的核对在后面）：%v", err)
	}
	if _, err := claimValues(claimStmt.Load().queued); err == nil || !strings.Contains(err.Error(), ":min_priority") {
		t.Errorf("条件引用了认领参数之外的名字，核对实参时应报错，实际 %v", err)
	}
	if err := RegisterClaimRule(ClaimRule{Owner: pgtest.SampleOwner, Condition: "t.priority >= 0"}); err != nil {
		t.Fatalf("再次登记应当成功：%v", err)
	}
	if src := claimStmt.Load().queued.Src; strings.Count(src, "t.priority >= 0") != 1 || strings.Contains(src, "min_priority") {
		t.Errorf("再次登记应当换掉之前的那一条：%s", src)
	}
}

// 恢复成没有功能包登记时的认领语句。
func resetClaimRules(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		claimRulesMu.Lock()
		claimRules = nil
		claimRulesMu.Unlock()
		stmts, err := deriveClaims(nil, nil)
		if err != nil {
			t.Fatalf("生成默认的认领语句失败：%v", err)
		}
		claimStmt.Store(stmts)
	})
}

// 放权的闸门：属于某个仓库、隔离要求不是 strong 的任务，只派给仓库负责人自己登记的工位，或者平台运营的
// 公共机器（控制面算好后传进来的 public_machine）。strong 任务与不属于任何仓库的任务不受限制；登记人与公共机器
// 两个实参语句里都有。闸门接在工位组条件之后、排序之前。
func TestPickDelegationGate(t *testing.T) {
	for _, want := range []string{
		"t.isolation_requirement = 'strong'",
		"OR t.repo_id IS NULL",
		"OR CAST(:public_machine AS boolean)",
		"CAST(:registered_by AS text) IS NOT NULL",
		"lower(ro.requested_by) = lower(CAST(:registered_by AS text))",
		"m.repo_id = ro.repo_id AND m.role = 'owner'",
		"m.username_lower = lower(CAST(:registered_by AS text))",
	} {
		if !strings.Contains(pickDelegation, want) {
			t.Errorf("闸门里应有 %q，实际是：%s", want, pickDelegation)
		}
	}
	pick := defaultClaim(t).queued
	src := pick.Src
	if at, gate, order := strings.Index(src, pickGroupTail), strings.Index(src, pickDelegation), strings.Index(src, pickOrderBy); !(at >= 0 && gate > at && order > gate) {
		t.Errorf("闸门应接在工位组条件之后、排序之前：%s", src)
	}
	names := pick.ArgsOf()
	for _, name := range []string{"registered_by", "public_machine"} {
		if strings.Count(src, ":"+name) < 1 || !slices.Contains(names, name) {
			t.Errorf("认领语句里应有实参 %s", name)
		}
	}
	if strings.Contains(pickTask.Src, ":registered_by") || strings.Contains(pickTask.Src, ":public_machine") {
		t.Error("pickTask 的原文被金样钉着，不应改动")
	}
}

// 闸门：工位讲的协议次版本不低于任务要求的（内核自己的两列）。RETURNING 多带任务要求的最低协议次版本。
func TestPickGateChecksProtocolVersion(t *testing.T) {
	want := "t.min_protocol_minor <= (SELECT w.protocol_minor FROM workers w WHERE w.worker_id = :worker_id)"
	if pickGate != " AND "+want {
		t.Errorf("闸门应只核对协议版本：%s", pickGate)
	}
	if pickExtra != ", t.min_protocol_minor" {
		t.Errorf("RETURNING 应只多带最低协议次版本：%s", pickExtra)
	}
}

// 行锁的范围：认领语句不联任何别的表（功能包的条件写在子查询里），行锁子句与 pickTask 的原文相同。
func TestClaimStatementKeepsTheOriginalRowLock(t *testing.T) {
	src := defaultClaim(t).queued.Src
	if strings.Count(src, pickLockClause) != 1 || strings.Contains(src, "FOR UPDATE OF") {
		t.Errorf("认领语句应保持 pickTask 原文的行锁：%s", src)
	}
	if strings.Contains(src, " JOIN ") {
		t.Error("认领语句不该联表")
	}
}

// 交还工位：续做内容写进载荷里登记了这个状态的功能包那一块（resume 键），没有内容就去掉这个键。
func TestParkPutsResumeIntoTheOwnersPayloadBlock(t *testing.T) {
	for _, want := range []string{
		"ARRAY[CAST(:owner AS text)]", "jsonb_build_object('resume', CAST(:resume AS jsonb))", "- 'resume'",
		"CAST(:resume AS jsonb) IS NULL THEN '{}'::jsonb", "AND status = 'running'",
		"lease_owner = :worker_id AND fencing_token = :fencing_token",
	} {
		if !strings.Contains(parkTask.Src, want) {
			t.Errorf("交还工位的语句里应有 %q：%s", want, parkTask.Src)
		}
	}
	for _, name := range []string{"task_id", "worker_id", "fencing_token", "status", "resume", "owner"} {
		if !slices.Contains(parkTask.ArgsOf(), name) {
			t.Errorf("交还工位的语句应有实参 %s", name)
		}
	}
	if strings.Contains(parkTask.Src, " resume = ") {
		t.Error("续做内容不再是一列")
	}
	// 没有登记为「停下等待」的状态不能用来交还
	err := Park(t.Context(), nil, Fenced{TaskID: id1, WorkerID: id2, FencingToken: 1}, domain.StatusQueued, nil)
	if err == nil || !strings.Contains(err.Error(), "没有登记为停下等待") {
		t.Errorf("用 queued 交还工位应当报错，实际 %v", err)
	}
}

// 内核写任务的函数先核对登记：只能把本功能包登记为「停下等待」的状态置为可续做或死信；可续做的状态应当恰好有一个。
func TestKernelWritesCheckTheRegistration(t *testing.T) {
	if err := domain.RegisterStatuses(pgtest.SampleOwner, pgtest.SampleStatuses()); err != nil {
		t.Fatalf("登记状态失败：%v", err)
	}
	ctx := t.Context()
	cases := []struct {
		name string
		call func() (bool, error)
		want string
	}{
		{"别人的状态", func() (bool, error) {
			return Resume(ctx, nil, id1, "other", []string{pgtest.SampleParked}, nil)
		}, "other 没有把状态 " + pgtest.SampleParked + " 登记为停下等待"},
		{"不是停下等待的状态", func() (bool, error) {
			return Resume(ctx, nil, id1, pgtest.SampleOwner, []string{domain.StatusQueued}, nil)
		}, "没有把状态 queued 登记为停下等待"},
		{"没有给出状态", func() (bool, error) {
			return KillParked(ctx, nil, id1, pgtest.SampleOwner, nil, "x")
		}, "没有给出任务现在的状态"},
	}
	for _, c := range cases {
		_, err := c.call()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：错误应包含 %q，实际 %v", c.name, c.want, err)
		}
	}
	// 两个可认领的状态时不知道该置成哪一个
	if err := domain.RegisterStatuses("two", []domain.StatusDecl{
		{Value: "two_a", Class: domain.ClassClaimable}, {Value: "two_b", Class: domain.ClassClaimable},
		{Value: "two_parked", Class: domain.ClassParked},
	}); err != nil {
		t.Fatalf("登记状态失败：%v", err)
	}
	_, err := Resume(ctx, nil, id1, "two", []string{"two_parked"}, nil)
	if err == nil || !strings.Contains(err.Error(), "可认领的状态有 2 个") {
		t.Errorf("可认领的状态不唯一时应当报错，实际 %v", err)
	}
}

// 改写载荷的语句：只动 owner 那一块；删一个原本没有的键时不写（见 WHERE）；补记取消原因只对已经结束的任务。
func TestPayloadAndCancelReasonStatements(t *testing.T) {
	for _, want := range []string{"jsonb_set(payload, ARRAY[CAST(:owner AS text)], CAST(:block AS jsonb), true)", "payload - CAST(:owner AS text)"} {
		if !strings.Contains(setPayloadBlockTask.Src, want) {
			t.Errorf("改写一整块的语句里应有 %q：%s", want, setPayloadBlockTask.Src)
		}
	}
	for _, want := range []string{
		"jsonb_build_object(CAST(:key AS text), CAST(:value AS jsonb))", "- CAST(:key AS text)",
		"payload #> ARRAY[CAST(:owner AS text), CAST(:key AS text)] IS NOT NULL",
	} {
		if !strings.Contains(setPayloadKeyTask.Src, want) {
			t.Errorf("改写一个键的语句里应有 %q：%s", want, setPayloadKeyTask.Src)
		}
	}
	if !strings.Contains(markCancelReasonTask.Src, "status = ANY(CAST(CAST(:terminal AS text[]) AS task_status[]))") ||
		!strings.Contains(markCancelReasonTask.Src, "COALESCE(cancel_reason, :reason)") {
		t.Errorf("补记取消原因的语句不对：%s", markCancelReasonTask.Src)
	}
	if !strings.Contains(killParkedTask.Src, "status = ANY(CAST(CAST(:from AS text[]) AS task_status[]))") {
		t.Errorf("置为死信的语句应只作用于给出的几个状态：%s", killParkedTask.Src)
	}
	if !strings.Contains(cancelReturned.Src, "status = CAST(CAST(:status AS text) AS task_status)") {
		t.Errorf("取消交还了工位的任务的语句应只作用于读到的那个状态：%s", cancelReturned.Src)
	}
}

const (
	id1 = "11111111-1111-4111-8111-111111111111"
	id2 = "22222222-2222-4222-8222-222222222222"
)
