package pgtest

// 内核的测试模拟「一个功能包」时用的样例（只给内核的连库测试用）。
//
// 内核的测试库只装内核的迁移：没有功能包的表，task_status 枚举里也没有功能包登记的状态。内核的有些测试要看「一个
// 功能包登记的状态、认领的附加条件」在内核的函数里怎么流转（停放、续做、取消……），以前是借 AI 功能包在库里的取值和
// 表，现在改成这里的样例：名字都带 xtest_ 前缀，不是任何功能包的。样例不属于公开的接口，功能包的测试用自己的迁移。

import (
	"embed"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

//go:embed sample/*.sql sample/manifest.sha256
var sampleFS embed.FS

// SampleOwner：样例功能包的名字（迁移的归属、任务状态的归属都用它）。
const SampleOwner = "xtest"

// 样例的状态取值：一个停下等待的、一个可认领的（可续做的）。
const (
	SampleParked    = "xtest_waiting"
	SampleClaimable = "xtest_claimable"
)

// SampleStatuses：样例功能包登记的任务状态，照功能包登记的样子（domain.RegisterStatuses）。
func SampleStatuses() []domain.StatusDecl {
	return []domain.StatusDecl{
		{Value: SampleParked, Class: domain.ClassParked},
		{Value: SampleClaimable, Class: domain.ClassClaimable},
	}
}

// SampleClaimCondition：样例功能包登记的认领附加条件——任务所在的任务树还没结束时不能认领（联两张样例表）。内核的
// 测试看一个功能包的附加条件在认领语句里怎么流转时，拿它登记：ClaimRule{Owner: SampleOwner, Condition: SampleClaimCondition}。
const SampleClaimCondition = "NOT EXISTS (SELECT 1 FROM xtest_task_ext x LEFT JOIN xtest_task_trees tr ON tr.tree_id = x.tree_id" +
	" WHERE x.task_id = t.task_id AND x.tree_id IS NOT NULL AND tr.status IS DISTINCT FROM 'open')"

// SampleMigrations：样例功能包的迁移——两张样例表（xtest_task_trees、xtest_task_ext），并且带着样例的状态取值
// （迁移程序执行它的文件之前先把取值加进 task_status 枚举，见 control.MigrationSet.Statuses）。
func SampleMigrations() control.MigrationSet {
	return control.MigrationSet{
		Owner: SampleOwner, Dir: "sample", Files: sampleFS, Min: 9001, Max: 9999,
		Statuses: []string{SampleParked, SampleClaimable},
	}
}

// OpenSample：同 Open，另外把样例功能包装进测试库，并把它的任务状态登记上（进程内，重复登记相同的内容不算错）。
// 内核的测试要借用「一个功能包」时用它；用例里停放、续做用 SampleParked、SampleClaimable，联的表是两张样例表。
func OpenSample(t *testing.T) *DB {
	t.Helper()
	if err := domain.RegisterStatuses(SampleOwner, SampleStatuses()); err != nil {
		t.Fatalf("登记样例功能包的任务状态失败：%v", err)
	}
	return Open(t, SampleMigrations())
}
