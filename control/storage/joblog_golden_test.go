package storage

// ── 金样：作业日志（job.log）────────────────────
//
// testdata/python_golden.json 的 job_log_* 五段是固定的回归基线（Python 版实现的输出）：
// 同一批输入 → 返回值 / 抛出的异常 / 目录里事后剩下的文件。这里拿同一批输入喂 Go 版逐行对。行为是有意改动时，
// 按新的预期更新金样里对应的条目（不改 meta）。
// 行里的输入与预期同 artifacts_golden_test.go（带类型标签；预期是录制时自断言过的）。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

type gaLogPutRow struct {
	Name       string          `json:"name"`
	TaskID     gaTyped         `json:"task_id"`
	MaxBytes   int64           `json:"max_bytes"`
	ChunksHex  []string        `json:"chunks_hex"`
	BadChunk   *gaTyped        `json:"bad_chunk"`
	Declared   json.RawMessage `json:"declared"`
	BeforeHex  string          `json:"before_hex"`
	Expect     string          `json:"expect"`
	OK         bool            `json:"ok"`
	Value      StoredJobLog    `json:"value"`
	Err        *gaErr          `json:"error"`
	FilesAfter []string        `json:"files_after"`
}

// gaLogStep：JobLogWriter 的一步——write（一块字节）/ finish（可选的声明摘要）/ abort / snapshot（那一刻目录里的文件）。
type gaLogStep struct {
	Op       string          `json:"op"`
	DataHex  string          `json:"data_hex"`
	Declared json.RawMessage `json:"declared"`
}

type gaLogStepResult struct {
	OK    bool            `json:"ok"`
	Value json.RawMessage `json:"value"`
	Size  *int64          `json:"size"`
	Err   *gaErr          `json:"error"`
}

type gaLogWriterRow struct {
	Name        string            `json:"name"`
	TaskID      gaTyped           `json:"task_id"`
	MaxBytes    int64             `json:"max_bytes"`
	Steps       []gaLogStep       `json:"steps"`
	Results     []gaLogStepResult `json:"results"`
	CreateError *gaErr            `json:"create_error"`
	FilesAfter  []string          `json:"files_after"`
}

type gaOpenValue struct {
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated"`
	SHA256    string `json:"sha256"`
}

type gaLogOpenRow struct {
	Name      string       `json:"name"`
	TaskID    gaTyped      `json:"task_id"`
	Puts      [][2]string  `json:"puts"`
	Layout    string       `json:"layout"`
	RawHex    string       `json:"raw_hex"`
	Expect    string       `json:"expect"`
	Truncated *bool        `json:"truncated"`
	OK        bool         `json:"ok"`
	Value     *gaOpenValue `json:"value"`
	Err       *gaErr       `json:"error"`
}

type gaPruneStats struct {
	Deleted int `json:"deleted"`
	Failed  int `json:"failed"`
}

type gaLogPruneRow struct {
	Name         string              `json:"name"`
	Before       float64             `json:"before"`
	Entries      [][]json.RawMessage `json:"entries"` // [相对路径, 修改时间或 null, 类型]
	RootIsFile   bool                `json:"root_is_file"`
	Expect       gaPruneStats        `json:"expect"`
	OK           bool                `json:"ok"`
	Value        gaPruneStats        `json:"value"`
	Err          *gaErr              `json:"error"`
	FilesAfter   []string            `json:"files_after"`
	OutsideAfter []string            `json:"outside_after"`
}

// gaFilesNoFollow：目录里的普通文件（相对路径，POSIX 写法）。不跟符号链接：指向目录的符号链接不进，符号链接自身不算文件
// （与金样里 files_under 的记法同一种口径——清理那一段的目录树里有符号链接）。
func gaFilesNoFollow(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	// 根不是目录（清理那一段有一行「产物根目录的位置上是个文件」）：os.walk 走到文件就什么也不给
	if st, err := os.Stat(root); err == nil && !st.IsDir() {
		return nil
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("遍历 %s：%v", root, err)
	}
	slices.Sort(out)
	return out
}

// gaTempNormalized：流式写入期间的临时文件名字带随机数，换成 <tmp>（金样里也是这样记的）。
func gaTempNormalized(files []string) []string {
	out := slices.Clone(files)
	for i, rel := range out {
		base := filepath.Base(rel)
		if strings.HasPrefix(base, ".job.log.") && strings.HasSuffix(base, ".tmp") {
			out[i] = strings.TrimSuffix(rel, base) + "<tmp>"
		}
	}
	return out
}

// gaDeclared：金样里的声明摘要 → 给 Go 的 *string。第二个返回值为真表示它不是字符串（Python 那边是先 str() 再查）。
func gaDeclared(t *testing.T, raw json.RawMessage) (*string, bool) {
	t.Helper()
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, false
	}
	if raw[0] == '"' {
		var text string
		gaUnmarshal(t, raw, &text)
		return &text, false
	}
	return nil, true
}

func TestGoldenJobLogConstants(t *testing.T) {
	g := loadArtifactsGolden(t)
	c := g.Constants
	if JobLogName != c.JobLogName {
		t.Errorf("JOB_LOG_NAME：Go %q，Python %q", JobLogName, c.JobLogName)
	}
	if DefaultJobLogMaxBytes != c.DefaultJobLogMaxBytes {
		t.Errorf("DEFAULT_JOB_LOG_MAX_BYTES：Go %d，Python %d", DefaultJobLogMaxBytes, c.DefaultJobLogMaxBytes)
	}
	if int64(JobLogReadChunk) != c.JobLogReadChunk {
		t.Errorf("JOB_LOG_READ_CHUNK：Go %d，Python %d", JobLogReadChunk, c.JobLogReadChunk)
	}
	if int64(JobLogTailBytes) != c.JobLogTailBytes {
		t.Errorf("JOB_LOG_TAIL_BYTES：Go %d，Python %d", JobLogTailBytes, c.JobLogTailBytes)
	}
}

// 金样里作业日志的各行：录到的结果与录制时的预期一致。
func TestGoldenJobLogIsSelfConsistent(t *testing.T) {
	g := loadArtifactsGolden(t)
	check := func(holds bool, where, want string) {
		t.Helper()
		if !holds {
			t.Errorf("%s：录到的结果与预期 %q 不一致（改金样里的结果时，expect 要一起改）", where, want)
		}
	}
	for i, row := range g.JobLogPath {
		check(gaExpectHolds(row.Expect, row.OK, row.Value, row.Err), fmt.Sprintf("job_log_path 第 %d 行", i), row.Expect)
	}
	for _, row := range g.JobLogPut {
		where := "put_job_log " + row.Name
		check(gaExpectHolds(row.Expect, row.OK, "", row.Err), where, row.Expect)
		check(row.Expect == "ok" || len(row.FilesAfter) == 0 || row.BeforeHex != "", where+" 事后", "ok")
	}
	for _, row := range g.JobLogOpen {
		// 预期 ok:none / ok / ok:truncated：没有日志文件时录到的 value 是 null
		value := ""
		switch {
		case row.Value == nil:
			value = "none"
		case row.Truncated != nil && *row.Truncated:
			value = "truncated"
		}
		check(gaExpectHolds(row.Expect, row.OK, value, row.Err), "open_job_log "+row.Name, row.Expect)
	}
	for _, row := range g.JobLogPrune {
		check(row.OK && row.Value == row.Expect, "prune_job_logs "+row.Name,
			fmt.Sprintf("%+v", row.Expect))
	}
}

// task_id → 日志的位置 <前 2 位>/<task_id>/job.log。写法同产物引用；不是 UUID 的拒掉，文案带入参的 repr。
func TestGoldenJobLogPath(t *testing.T) {
	g := loadArtifactsGolden(t)
	store := newStore(t)
	for i, row := range g.JobLogPath {
		where := fmt.Sprintf("job_log_path 第 %d 行（%s %s）", i, row.Input.Kind, gaBrief(row.Input.Value))
		got, err := store.JobLogPath(gaValue(t, row.Input))
		if !row.OK {
			gaCheckError(t, where, err, row.Err, "")
			continue
		}
		if err != nil {
			t.Fatalf("%s：Python 接受，Go 报错：%v", where, err)
		}
		rel, err := filepath.Rel(store.Root, got)
		if err != nil {
			t.Fatalf("%s：%v", where, err)
		}
		if filepath.ToSlash(rel) != row.Value {
			t.Errorf("%s：路径不一致\n  Go     ：%s\n  Python ：%s", where, filepath.ToSlash(rel), row.Value)
		}
	}
}

// put_job_log：返回值 / 抛出的异常 / 目录里事后剩下的文件。校验顺序在这里露出来：task_id → 大小（写的时候）→
// 声明的摘要（收尾的时候）；被拒的上传不留临时文件，目录里原有的 job.log 不动。
func TestGoldenJobLogPut(t *testing.T) {
	g := loadArtifactsGolden(t)
	for i, row := range g.JobLogPut {
		where := fmt.Sprintf("put_job_log 第 %d 行（%s）", i, row.Name)
		root := filepath.Join(t.TempDir(), "store")
		store, err := NewArtifactStoreWithLimits(root, DefaultMaxBytes, row.MaxBytes)
		if err != nil {
			t.Fatalf("%s：NewArtifactStoreWithLimits：%v", where, err)
		}
		if row.BeforeHex != "" {
			if _, err := store.PutJobLog(pyTaskUUID, [][]byte{gaHex(t, where, row.BeforeHex)}, nil); err != nil {
				t.Fatalf("%s：摆旧日志：%v", where, err)
			}
		}
		if row.BadChunk != nil {
			gaTypeGuaranteed(t, where+"：日志块不是 bytes", row.OK, row.Err, CodeLogInvalidData)
			gaSameFiles(t, where, root, row.FilesAfter)
			continue
		}
		declared, notString := gaDeclared(t, row.Declared)
		if notString {
			gaTypeGuaranteed(t, where+"：declared 不是字符串", row.OK, row.Err, CodeLogInvalidSHA256)
			gaSameFiles(t, where, root, row.FilesAfter)
			continue
		}
		chunks := make([][]byte, len(row.ChunksHex))
		for j, hexText := range row.ChunksHex {
			chunks[j] = gaHex(t, where, hexText)
		}
		got, err := store.PutJobLog(gaValue(t, row.TaskID), chunks, declared)
		if !row.OK {
			gaCheckError(t, where, err, row.Err, "")
		} else if err != nil {
			t.Fatalf("%s：Python 接受，Go 报错：%v", where, err)
		} else if got != row.Value {
			t.Errorf("%s：返回值不一致\n  Go     ：%+v\n  Python ：%+v", where, got, row.Value)
		}
		gaSameFiles(t, where, root, row.FilesAfter)
	}
}

// JobLogWriter 的流式写法：每一步的结果（写入后的字节数 / 收尾的返回值或错误）与那一刻目录里的文件。
func TestGoldenJobLogWriter(t *testing.T) {
	g := loadArtifactsGolden(t)
	for i, row := range g.JobLogWriter {
		where := fmt.Sprintf("JobLogWriter 第 %d 行（%s）", i, row.Name)
		root := filepath.Join(t.TempDir(), "store")
		store, err := NewArtifactStoreWithLimits(root, DefaultMaxBytes, row.MaxBytes)
		if err != nil {
			t.Fatalf("%s：NewArtifactStoreWithLimits：%v", where, err)
		}
		writer, err := store.JobLogWriter(gaValue(t, row.TaskID))
		if row.CreateError != nil {
			gaCheckError(t, where, err, row.CreateError, "")
			if got := gaTempNormalized(gaFilesNoFollow(t, root)); !slices.Equal(got, row.FilesAfter) {
				t.Errorf("%s：目录里事后剩下的文件不一致\n  Go     ：%v\n  Python ：%v", where, got, row.FilesAfter)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s：Python 建得出写入器，Go 报错：%v", where, err)
		}
		if len(row.Steps) != len(row.Results) {
			t.Fatalf("%s：金样里 %d 步、%d 个结果", where, len(row.Steps), len(row.Results))
		}
		for j, step := range row.Steps {
			want := row.Results[j]
			at := fmt.Sprintf("%s 第 %d 步（%s）", where, j, step.Op)
			switch step.Op {
			case "write":
				err := writer.Write(gaHex(t, at, step.DataHex))
				if want.Err != nil {
					gaCheckError(t, at, err, want.Err, "")
				} else if err != nil {
					t.Fatalf("%s：Python 写进去了，Go 报错：%v", at, err)
				} else if want.Size == nil || writer.Size() != *want.Size {
					t.Errorf("%s：写入后的字节数 Go %d，Python %v", at, writer.Size(), want.Size)
				}
			case "finish":
				declared, notString := gaDeclared(t, step.Declared)
				if notString {
					t.Fatalf("%s：金样里的声明摘要不是字符串", at)
				}
				got, err := writer.Finish(declared)
				if want.Err != nil {
					gaCheckError(t, at, err, want.Err, "")
				} else if err != nil {
					t.Fatalf("%s：Python 收尾成功，Go 报错：%v", at, err)
				} else {
					var py StoredJobLog
					gaUnmarshal(t, want.Value, &py)
					if got != py {
						t.Errorf("%s：返回值不一致\n  Go     ：%+v\n  Python ：%+v", at, got, py)
					}
				}
			case "abort":
				writer.Abort()
				if !want.OK {
					t.Errorf("%s：Python 的 abort 没报错", at)
				}
			case "snapshot":
				var py []string
				gaUnmarshal(t, want.Value, &py)
				if got := gaTempNormalized(gaFilesNoFollow(t, root)); !slices.Equal(got, py) {
					t.Errorf("%s：那一刻目录里的文件不一致\n  Go     ：%v\n  Python ：%v", at, got, py)
				}
			default:
				t.Fatalf("%s：金样里有不认识的步骤 %q", at, step.Op)
			}
		}
		if got := gaTempNormalized(gaFilesNoFollow(t, root)); !slices.Equal(got, row.FilesAfter) {
			t.Errorf("%s：目录里事后剩下的文件不一致\n  Go     ：%v\n  Python ：%v", where, got, row.FilesAfter)
		}
		// 比完再收拾一次（失败的那些行两边都已经自己收拾过，这里是保险；不影响上面比过的事后状态）
		writer.Abort()
	}
}

// open_job_log：缺失（None → 接口层回 404 log_not_found）、字节数、截断标记（只看最后一行；只读文件尾部一小段）、
// 目录占着位置 / 路径中间是文件（操作系统的异常）、task_id 非法。
func TestGoldenJobLogOpen(t *testing.T) {
	g := loadArtifactsGolden(t)
	for i, row := range g.JobLogOpen {
		where := fmt.Sprintf("open_job_log 第 %d 行（%s）", i, row.Name)
		if runtime.GOOS == "windows" && (row.Layout == "dir_in_place" || row.Layout == "file_in_the_way") {
			// Windows 上这两处的报错形态与 Linux 不同；运行平台是 Linux，交叉测试里真跑
			t.Logf("%s：Windows 跳过", where)
			continue
		}
		root := filepath.Join(t.TempDir(), "store")
		setup, err := NewArtifactStore(root)
		if err != nil {
			t.Fatalf("%s：NewArtifactStore：%v", where, err)
		}
		for _, p := range row.Puts {
			if _, err := setup.PutJobLog(p[0], [][]byte{gaHex(t, where, p[1])}, nil); err != nil {
				t.Fatalf("%s：摆目录：%v", where, err)
			}
		}
		target := filepath.Join(root, filepath.FromSlash(pyTaskRef[:2]), pyTaskUUID, JobLogName)
		switch row.Layout {
		case "":
		case "raw":
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
			if err := os.WriteFile(target, gaHex(t, where, row.RawHex), 0o666); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
		case "dir_in_place":
			if err := os.MkdirAll(target, 0o777); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
		case "file_in_the_way":
			if err := os.MkdirAll(root, 0o777); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
			if err := os.WriteFile(filepath.Join(root, pyTaskRef[:2]), []byte("not a directory"), 0o666); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
		default:
			t.Fatalf("%s：金样里有不认识的摆法 %q", where, row.Layout)
		}
		opened, err := setup.OpenJobLog(gaValue(t, row.TaskID))
		if !row.OK {
			gaCheckError(t, where, err, row.Err, "")
			continue
		}
		if err != nil {
			t.Fatalf("%s：Python 没报，Go 报错：%v", where, err)
		}
		if row.Value == nil {
			if opened != nil {
				opened.File.Close()
				t.Errorf("%s：Python 没有日志文件，Go 却打开了", where)
			}
			continue
		}
		if opened == nil {
			t.Fatalf("%s：Python 打开了，Go 说没有", where)
		}
		data, readErr := io.ReadAll(opened.File)
		opened.File.Close()
		if readErr != nil {
			t.Fatalf("%s：%v", where, readErr)
		}
		sum := sha256.Sum256(data)
		got := gaOpenValue{Size: opened.Size, Truncated: opened.Truncated, SHA256: hex.EncodeToString(sum[:])}
		if got != *row.Value {
			t.Errorf("%s：不一致\n  Go     ：%+v（读了 %d 字节）\n  Python ：%+v", where, got, len(data), *row.Value)
		}
	}
}

// prune_job_logs：只删 <root>/<前 2 位>/<task_id>/job.log 这一个位置上、修改时间早于截止时刻的普通文件；
// 别的文件、目录、符号链接一概不碰；root 不是目录时记一次 failed。
func TestGoldenJobLogPrune(t *testing.T) {
	g := loadArtifactsGolden(t)
	for i, row := range g.JobLogPrune {
		where := fmt.Sprintf("prune_job_logs 第 %d 行（%s）", i, row.Name)
		base := t.TempDir()
		root, outside := filepath.Join(base, "store"), filepath.Join(base, "store-outside")
		old := row.Before - 86400
		touch := func(path string, mtime float64) {
			if err := os.Chtimes(path, timeAt(mtime), timeAt(mtime)); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
		}
		symlinked := false
		for _, entry := range row.Entries {
			var rel string
			var mtime *float64
			var kind string
			gaUnmarshal(t, entry[0], &rel)
			if runtime.GOOS == "windows" && strings.HasSuffix(strings.ToLower(rel), "/job.log") && !strings.HasSuffix(rel, "/job.log") {
				// Windows 的文件名不分大小写：Job.log 就是 job.log，Go 会把它当过期日志删掉；Linux 上是两个名字
				t.Logf("%s：Windows 跳过（文件名不分大小写）", where)
				return
			}
			if len(bytes.TrimSpace(entry[1])) > 0 && !bytes.Equal(bytes.TrimSpace(entry[1]), []byte("null")) {
				var v float64
				gaUnmarshal(t, entry[1], &v)
				mtime = &v
			}
			gaUnmarshal(t, entry[2], &kind)
			path := filepath.Join(root, filepath.FromSlash(rel))
			switch kind {
			case "file":
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatalf("%s：%v", where, err)
				}
				if err := os.WriteFile(path, []byte("x"), 0o666); err != nil {
					t.Fatalf("%s：%v", where, err)
				}
				touch(path, *mtime)
			case "dir":
				if err := os.MkdirAll(path, 0o777); err != nil {
					t.Fatalf("%s：%v", where, err)
				}
			case "symlink_bucket", "symlink_log":
				symlinked = true
				victim := filepath.Join(outside, "old.log")
				if kind == "symlink_bucket" {
					victim = filepath.Join(outside, "victim", "job.log")
				}
				if err := os.MkdirAll(filepath.Dir(victim), 0o755); err != nil {
					t.Fatalf("%s：%v", where, err)
				}
				if err := os.WriteFile(victim, []byte("x"), 0o666); err != nil {
					t.Fatalf("%s：%v", where, err)
				}
				touch(victim, old)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatalf("%s：%v", where, err)
				}
				target, err := filepath.Rel(filepath.Dir(path), victim)
				if kind == "symlink_bucket" {
					target, err = filepath.Rel(filepath.Dir(path), filepath.Dir(victim))
				}
				if err != nil {
					t.Fatalf("%s：%v", where, err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatalf("%s：%v", where, err)
				}
			default:
				t.Fatalf("%s：金样里有不认识的目录项类型 %q", where, kind)
			}
		}
		if symlinked && runtime.GOOS == "windows" {
			// Windows 上建符号链接要特权；交叉测试里真跑
			t.Logf("%s：Windows 跳过", where)
			continue
		}
		if row.RootIsFile && runtime.GOOS == "windows" {
			// Windows 上「拿文件当目录读」的报错归不到 Linux 那一类（ENOTDIR → 记一次 failed）；交叉测试里真跑
			t.Logf("%s：Windows 跳过", where)
			continue
		}
		if row.RootIsFile {
			if err := os.MkdirAll(base, 0o777); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
			if err := os.WriteFile(root, []byte("not a directory"), 0o666); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
		}
		got := PruneJobLogsAt(root, row.Before)
		if !row.OK || row.Value != row.Expect {
			t.Fatalf("%s：金样这一行不是「正常返回且与预期一致」：%+v %v", where, row.Value, row.Err)
		}
		if (gaPruneStats{Deleted: got.Deleted, Failed: got.Failed}) != row.Expect {
			t.Errorf("%s：Go 清理出 %+v，Python %+v", where, got, row.Expect)
		}
		if files := gaFilesNoFollow(t, root); !slices.Equal(files, row.FilesAfter) {
			t.Errorf("%s：目录里事后剩下的文件不一致\n  Go     ：%v\n  Python ：%v", where, files, row.FilesAfter)
		}
		if outsideFiles := gaFilesNoFollow(t, outside); !slices.Equal(outsideFiles, row.OutsideAfter) {
			t.Errorf("%s：产物目录外面的事后不一致\n  Go     ：%v\n  Python ：%v", where, outsideFiles, row.OutsideAfter)
		}
	}
}

// timeAt：epoch 秒 → 时间（时区无所谓，只用于设修改时间）。
func timeAt(epoch float64) time.Time {
	sec, frac := math.Modf(epoch)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}
