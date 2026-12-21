package app

// `control --migrate` 的组成（需要真 PG）：登记的迁移（MigrationSets）交给迁移程序（control.Migrate），再交给启动时的核对
// （control.CheckMigrationsApplied）。空库从零应用全部迁移，登记表里只有新文件；按拆分前的文件建到 032 的库补上新文件，
// 拆分前登记的行留着不动。之后两个库上再迁移一次都没有待应用的，启动时的核对都通过。

import (
	"context"
	"strconv"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestPGMigrateCommandComposition(t *testing.T) {
	base := pgtest.Open(t)
	ctx := context.Background()
	sets, err := MigrationSets()
	if err != nil {
		t.Fatalf("取登记的迁移失败：%v", err)
	}
	total := 0
	for _, s := range append([]control.MigrationSet{control.KernelMigrations()}, sets...) {
		migs, err := s.List()
		if err != nil {
			t.Fatalf("列出 %s 的迁移失败：%v", s.Owner, err)
		}
		total += len(migs)
	}

	const rows = `SELECT count(*)::text FROM schema_migrations`
	for _, c := range []struct {
		name   string
		prefix string
		legacy bool
	}{
		{"空库", "cmd_migrate_fresh_", false},
		{"按拆分前的文件建到 032 的库", "cmd_migrate_legacy_", true},
	} {
		s := pgtest.NewSchema(t, base, c.prefix)
		want := total
		if c.legacy {
			if _, err := pgtest.ApplyLegacy(ctx, s.Pool, pgtest.LastLegacyVersion); err != nil {
				t.Fatalf("%s：按拆分前的文件建到 %d 失败：%v", c.name, pgtest.LastLegacyVersion, err)
			}
			legacy, err := pgtest.LegacyMigrations()
			if err != nil {
				t.Fatalf("取拆分前的迁移文件失败：%v", err)
			}
			want += len(legacy)
		}
		applied, err := control.Migrate(ctx, s.Pool, sets...)
		if err != nil {
			t.Fatalf("%s：迁移失败：%v", c.name, err)
		}
		if len(applied) != total {
			t.Fatalf("%s：应当应用 %d 个迁移，实际 %v", c.name, total, applied)
		}
		if got := s.One(rows); got != strconv.Itoa(want) {
			t.Fatalf("%s：登记表里应当有 %d 行，实际 %s 行", c.name, want, got)
		}
		if err := control.CheckMigrationsApplied(ctx, s.Pool, sets...); err != nil {
			t.Fatalf("%s：迁移之后启动时的核对应通过，实际 %v", c.name, err)
		}
		if again, err := control.Migrate(ctx, s.Pool, sets...); err != nil || len(again) != 0 {
			t.Fatalf("%s：再迁移一次应当没有待应用的，实际 %v（错误 %v）", c.name, again, err)
		}
	}
}
