package pgtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// updateManifest：按内嵌的迁移文件重写磁盘上的迁移清单。
//
//	go test <迁移所在的包> -run TestMigrationsMatchManifest -update
var updateManifest = flag.Bool("update", false, "重新生成迁移目录里的 manifest.sha256")

// CheckMigrationManifest：核对一份迁移与它目录里的摘要清单（manifest.sha256）一致——文件一一对应、摘要相同、清单按文件名
// 排序（要求见 control.MigrationSet.List 的说明）；-update 时改为按内嵌的迁移文件重写磁盘上的清单。
//
// 清单和迁移文件一起内嵌在程序里，核对的是内嵌的那一份；这里再比一遍磁盘上的清单与内嵌的是同一份内容。
// 传 update 时重写的是磁盘上的那一份，改完要重新编译才进得了内嵌——所以带 -update 的那一次运行仍会报「磁盘上的清单与
// 内嵌的不同」，重新编译之后再运行一次不带 -update 的才通过。
func CheckMigrationManifest(t *testing.T, s control.MigrationSet, diskPath string) {
	t.Helper()
	if *updateManifest {
		// 新增、删除、改动了迁移文件之后清单就过期了，List 自己过不了：这里按内嵌的迁移文件直接读，不经清单。
		if s.Files == nil || s.Dir == "" {
			t.Fatalf("%s 的迁移没有指定目录", s.Owner)
		}
		names, err := fs.Glob(s.Files, s.Dir+"/*.sql")
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		for _, name := range names {
			data, err := fs.ReadFile(s.Files, name)
			if err != nil {
				t.Fatal(err)
			}
			files[path.Base(name)] = string(data)
		}
		if err := os.WriteFile(diskPath, []byte(ManifestLines(files)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.List(); err != nil {
		t.Fatalf("%s 的迁移不对：%v", s.Owner, err)
	}
	raw, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("读不到迁移清单：%v（重新生成：go test -run TestMigrationsMatchManifest -update）", err)
	}
	if bytes.ContainsRune(raw, '\r') {
		t.Errorf("%s 必须是 LF 行尾", diskPath)
	}
	embedded, err := fs.ReadFile(s.Files, s.Dir+"/manifest.sha256")
	if err != nil {
		t.Fatalf("内嵌的迁移目录里没有清单：%v", err)
	}
	if !bytes.Equal(raw, embedded) {
		t.Errorf("磁盘上的迁移清单与内嵌的那一份不同（改了清单之后要重新编译）")
	}
}

// ManifestLines：按迁移目录的清单排版（每行「<sha256>  <文件名>」，与 sha256sum 的输出同一种写法，按文件名排序），
// 给一组迁移文件写出清单。
func ManifestLines(files map[string]string) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		sum := sha256.Sum256([]byte(files[name]))
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+name)
	}
	return strings.Join(lines, "\n") + "\n"
}
