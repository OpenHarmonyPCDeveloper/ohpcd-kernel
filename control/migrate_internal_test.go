package control

import (
	"testing"
)

// 内核的迁移文件里没有「给枚举类型加取值」的语句：枚举类型由基线文件整个建出来，功能包登记的状态由迁移程序在执行
// 功能包的文件之前加。所以内核的文件全部在事务里执行。
func TestKernelMigrationsRunInTransaction(t *testing.T) {
	migs, err := KernelMigrations().List()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migs {
		if alterTypeAddValue.MatchString(stripSQLLiterals(m.SQL)) {
			t.Errorf("%s 里有 ALTER TYPE … ADD VALUE：内核的迁移不该靠它加枚举取值", m.Filename)
		}
	}
}

func TestStripSQLLiterals(t *testing.T) {
	cases := []struct{ in, want string }{
		{"SELECT 'a: b' , x", "SELECT   , x"},
		{"-- ALTER TYPE x ADD VALUE 'a'\nSELECT 1", "\nSELECT 1"},
		{"/* c */ SELECT /* a */ 1", " SELECT  1"},
		{"SELECT 'it''s'", "SELECT  "}, // '' 是一个字面量里的转义引号：整段只换成一个空格
	}
	for _, c := range cases {
		if got := stripSQLLiterals(c.in); got != c.want {
			t.Errorf("strip(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if alterTypeAddValue.MatchString(stripSQLLiterals("-- ALTER TYPE isolation_level ADD VALUE IF NOT EXISTS 'workspace'\nSELECT 1")) {
		t.Error("comment must not count")
	}
	if !alterTypeAddValue.MatchString(stripSQLLiterals("alter type isolation_level\n  add value if not exists 'workspace'")) {
		t.Error("real statement must count (case-insensitive, across lines)")
	}
}
