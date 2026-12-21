package pgtest

import "testing"

// 拆分前的迁移文件与它的摘要清单一致：清单是拆分前内嵌的那一份，原样搬过来；这些文件是拆分前的原件，不应再改。
func TestLegacyMigrationsMatchManifest(t *testing.T) {
	migs, err := LegacyMigrations()
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, m := range migs {
		files[m.Filename] = m.SQL
	}
	raw, err := legacyFS.ReadFile("legacy/manifest.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ManifestLines(files), string(raw); got != want {
		t.Errorf("legacy/ 里的迁移文件与拆分前的清单不一致")
	}
	if len(migs) != 30 || migs[len(migs)-1].Version != LastLegacyVersion {
		t.Errorf("拆分前的迁移应当是 30 个文件、最后一个版本是 %d，实际 %d 个、最后是 %d",
			LastLegacyVersion, len(migs), migs[len(migs)-1].Version)
	}
}
