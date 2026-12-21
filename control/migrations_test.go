package control_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

const migrationManifest = "migrations/manifest.sha256"

func TestMigrationsMatchManifest(t *testing.T) {
	pgtest.CheckMigrationManifest(t, control.KernelMigrations(), migrationManifest)
}

// 内核这一份迁移的样子：第一份是基线文件 0033，它建立登记表；每个文件都以换行结尾、都是 LF 行尾。
func TestKernelMigrationsShape(t *testing.T) {
	migs, err := control.KernelMigrations().List()
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) == 0 || migs[0].Filename != "0033_baseline.sql" {
		t.Fatalf("内核的迁移应当以 0033_baseline.sql 开头，实际是 %v", names(migs))
	}
	hasTable := 0
	for _, m := range migs {
		if m.SQL == "" || !strings.HasSuffix(m.SQL, "\n") {
			t.Errorf("%s: 空文件或没有以换行结尾", m.Filename)
		}
		if strings.ContainsRune(m.SQL, '\r') {
			t.Errorf("%s: 必须是 LF 行尾", m.Filename)
		}
		if strings.Contains(m.SQL, "CREATE TABLE IF NOT EXISTS schema_migrations") {
			hasTable++
		}
	}
	if hasTable != 1 {
		t.Errorf("建 schema_migrations 的文件数 = %d, want 1", hasTable)
	}
}

func names(migs []control.Migration) []string {
	out := make([]string, 0, len(migs))
	for _, m := range migs {
		out = append(out, m.Filename)
	}
	return out
}

// setFrom：用几份内联的文件拼一份迁移（摘要清单按文件内容现算），给核对规矩的用例用。
func setFrom(t *testing.T, owner string, min, max int, files map[string]string, manifest string) control.MigrationSet {
	t.Helper()
	m := fstest.MapFS{}
	for name, body := range files {
		m["migrations/"+name] = &fstest.MapFile{Data: []byte(body)}
	}
	if manifest == "" {
		manifest = manifestFor(t, files)
	}
	m["migrations/manifest.sha256"] = &fstest.MapFile{Data: []byte(manifest)}
	return control.MigrationSet{Owner: owner, Dir: "migrations", Files: m, Min: min, Max: max}
}

func manifestFor(t *testing.T, files map[string]string) string {
	t.Helper()
	return pgtest.ManifestLines(files)
}

// 文件名、编号范围、摘要清单、状态取值这四样不对的，在读目录这一步就报错，轮不到连库。
func TestMigrationSetRejects(t *testing.T) {
	ok := map[string]string{"1001_a.sql": "SELECT 1;\n"}
	cases := []struct {
		what string
		set  control.MigrationSet
		want string
	}{
		{"三位编号", setFrom(t, "ci", 1001, 1999, map[string]string{"033_a.sql": "SELECT 1;\n"}, ""), "文件名不合规矩"},
		{"编号出界", setFrom(t, "ci", 1001, 1999, map[string]string{"2000_a.sql": "SELECT 1;\n"}, ""), "不在它声明的范围"},
		{"空文件", setFrom(t, "ci", 1001, 1999, map[string]string{"1001_a.sql": ""}, ""), "空文件"},
		{"清单缺一个文件", setFrom(t, "ci", 1001, 1999, map[string]string{"1001_a.sql": "SELECT 1;\n", "1002_b.sql": "SELECT 2;\n"},
			manifestFor(t, map[string]string{"1001_a.sql": "SELECT 1;\n"})), "不在摘要清单里"},
		{"清单多一个文件", setFrom(t, "ci", 1001, 1999, ok,
			manifestFor(t, map[string]string{"1001_a.sql": "SELECT 1;\n", "1002_b.sql": "SELECT 2;\n"})), "迁移目录里却没有这个文件"},
		{"摘要不对", setFrom(t, "ci", 1001, 1999, ok,
			manifestFor(t, map[string]string{"1001_a.sql": "SELECT 2;\n"})), "摘要不一致"},
		{"没有清单", control.MigrationSet{Owner: "ci", Dir: "migrations", Files: fstest.MapFS{
			"migrations/1001_a.sql": &fstest.MapFile{Data: []byte("SELECT 1;\n")}}, Min: 1001, Max: 1999}, "读不到摘要清单"},
	}
	for _, c := range cases {
		if _, err := c.set.List(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：应报「%s」，实际 %v", c.what, c.want, err)
		}
	}
	okAI := map[string]string{"2001_a.sql": "SELECT 1;\n"}
	bad := setFrom(t, "ai", 2001, 2999, okAI, "")
	bad.Statuses = []string{"Waiting"}
	if _, err := bad.List(); err == nil || !strings.Contains(err.Error(), "不是小写标识符") {
		t.Errorf("状态取值不是小写标识符：应报错，实际 %v", err)
	}
	good := setFrom(t, "ai", 2001, 2999, okAI, "")
	good.Statuses = []string{"waiting_answer"}
	if _, err := good.List(); err != nil {
		t.Errorf("合规的一份迁移不应报错：%v", err)
	}
}

// 两个功能包用同一个归属名、或功能包冒用内核的归属名：装配时就要拦住。
func TestMigrationSetsRejectDuplicateOwners(t *testing.T) {
	ci := setFrom(t, "ci", 1001, 1999, map[string]string{"1001_a.sql": "SELECT 1;\n"}, "")
	ai := setFrom(t, "ai", 2001, 2999, map[string]string{"2001_a.sql": "SELECT 1;\n"}, "")
	if _, err := control.ValidateMigrationSets(ci, ai); err != nil {
		t.Fatalf("两个不同归属的功能包不应报错：%v", err)
	}
	if _, err := control.ValidateMigrationSets(ci, ci); err == nil || !strings.Contains(err.Error(), "归属重复") {
		t.Errorf("归属重复应报错，实际 %v", err)
	}
	fake := setFrom(t, control.KernelOwner, 1001, 1999, map[string]string{"1001_a.sql": "SELECT 1;\n"}, "")
	if _, err := control.ValidateMigrationSets(fake); err == nil || !strings.Contains(err.Error(), "内核") {
		t.Errorf("功能包冒用内核的归属名应报错，实际 %v", err)
	}
}

// 版本号范围重叠（登记表按版本号记，重叠会让一个功能包的文件被当成另一个功能包已经应用过的）：与内核的重叠、与别的功能包
// 在同一个编号上重叠都报错，错误里写明两边的归属与范围；首尾相接（一个的最后一个是 1999、另一个的第一个是 2000）不算重叠。
func TestMigrationSetsRejectOverlappingRanges(t *testing.T) {
	for _, c := range []struct {
		what string
		sets []control.MigrationSet
		want []string
	}{
		{"与内核的重叠", []control.MigrationSet{setFrom(t, "xtest", 998, 1999, map[string]string{"1998_a.sql": "SELECT 1;\n"}, "")},
			[]string{"重叠", "xtest 的 998–1999", control.KernelOwner}},
		{"与别的功能包在同一个编号上重叠", []control.MigrationSet{
			setFrom(t, "ci", 1001, 1999, map[string]string{"1001_a.sql": "SELECT 1;\n"}, ""),
			setFrom(t, "xtest", 1999, 2999, map[string]string{"1999_a.sql": "SELECT 1;\n"}, "")},
			[]string{"重叠", "xtest 的 1999–2999", "ci 的 1001–1999"}},
	} {
		if _, err := control.ValidateMigrationSets(c.sets...); err == nil {
			t.Errorf("%s应报错", c.what)
		} else {
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s的错误 %q 里没有 %q", c.what, err, want)
				}
			}
		}
	}
	adjacent := []control.MigrationSet{
		setFrom(t, "ci", 1001, 1999, map[string]string{"1001_a.sql": "SELECT 1;\n"}, ""),
		setFrom(t, "xtest", 2000, 2999, map[string]string{"2000_a.sql": "SELECT 1;\n"}, ""),
	}
	if _, err := control.ValidateMigrationSets(adjacent...); err != nil {
		t.Errorf("首尾相接的范围不算重叠，实际 %v", err)
	}
}
