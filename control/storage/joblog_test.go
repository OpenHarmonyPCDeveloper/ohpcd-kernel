package storage

// 作业日志（joblog.go）的单测（真实临时目录，不连库）。移植自原实现的单元测试。
//
// 不变量：
//
//	L1 边写边计数与摘要，超过上限立刻停，磁盘上不留任何东西
//	L2 原子落位；同一任务重复上传覆盖，被拒的上传不动已有的 job.log
//	L3 读取只按 task_id 定位；文件不在返回 nil
//	L4 保留期清理只删 <root>/<前 2 位>/<task_id>/job.log 这一个位置上的普通文件
//
// Python 靠类型挡掉的入参（不是 bytes 的块、bytearray / memoryview）Go 这边由签名保证，没有对应的用例。
// 换掉包级函数变量的用例不能并行。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

const (
	jlOld    = 1_000_000_000.0 // 2001 年：对任何保留期都算过期
	jlMib    = 1024 * 1024
	jlNested = "11111111-2222-4333-8444-555555555555"
)

// jobDir：某个任务在存储里的目录。
func jobDir(store *ArtifactStore, taskID string) string {
	return filepath.Join(store.Root, taskID[:2], taskID)
}

// readJobLog：某个任务的 job.log 的内容（没有就报测试失败）。
func readJobLog(t *testing.T, store *ArtifactStore, taskID string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(jobDir(store, taskID), JobLogName))
	if err != nil {
		t.Fatalf("读 job.log：%v", err)
	}
	return data
}

// place：直接在任务目录里放一个文件（绕过 Put：构造清理与读取的现场）；mtime 为零值表示不改。
func place(t *testing.T, store *ArtifactStore, taskID, name string, data []byte, mtime time.Time) string {
	t.Helper()
	path := filepath.Join(jobDir(store, taskID), name)
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o666); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// ndjson：几行拼成 ndjson，行间以换行分隔；trailingNewline 为假时最后一行后面不带换行。
func ndjson(trailingNewline bool, lines ...[]byte) []byte {
	body := append([]byte(nil), lines[0]...)
	for _, line := range lines[1:] {
		body = append(body, '\n')
		body = append(body, line...)
	}
	if trailingNewline {
		body = append(body, '\n')
	}
	return body
}

func newStoreWithJobLogLimit(t *testing.T, maxBytes int64) *ArtifactStore {
	t.Helper()
	s, err := NewArtifactStoreWithLimits(filepath.Join(t.TempDir(), "artifacts"), DefaultMaxBytes, maxBytes)
	if err != nil {
		t.Fatalf("NewArtifactStoreWithLimits：%v", err)
	}
	return s
}

// wantDomainErr：断言 err 是指定状态码与 code 的业务错误。
func wantDomainErr(t *testing.T, err error, status int, code string) *domain.Error {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("想要业务错误 %d %s，得到 %v", status, code, err)
	}
	if e.Status != status || e.Code != code {
		t.Fatalf("想要 %d %s，得到 %d %s（%s）", status, code, e.Status, e.Code, e.Message)
	}
	return e
}

// ── 写入 ───────────────────────────────────────────────────────────────────────

// Python：TestPutJobLog::test_lands_next_to_the_artifact_and_returns_digest_and_size
func TestPutJobLogLandsNextToTheArtifact(t *testing.T) {
	store := newStore(t)
	if _, err := store.Put(pyTaskUUID, []byte("result-file"), nil); err != nil {
		t.Fatal(err)
	}
	blob := []byte("{\"step\": 1}\n{\"step\": 2}\n")
	stored, err := store.PutJobLog(pyTaskUUID, [][]byte{blob[:5], blob[5:]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stored.SHA256 != sha256Hex(blob) || stored.Size != int64(len(blob)) {
		t.Errorf("返回 (%s, %d)，期望 (%s, %d)", stored.SHA256, stored.Size, sha256Hex(blob), len(blob))
	}
	want := []string{"3f/" + pyTaskUUID + "/artifact.bin", "3f/" + pyTaskUUID + "/job.log"}
	if got := filesUnder(t, store.Root); !slices.Equal(got, want) {
		t.Errorf("目录里的文件是 %v，期望 %v", got, want)
	}
	if got := readJobLog(t, store, pyTaskUUID); string(got) != string(blob) {
		t.Errorf("job.log 的内容是 %q", got)
	}
}

// Python：TestPutJobLog::test_streaming_writes_a_temp_file_then_renames
func TestJobLogWriterStreamsIntoATempFileThenRenames(t *testing.T) {
	store := newStore(t)
	w, err := store.JobLogWriter(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	if w.Size() != 0 {
		t.Errorf("还没写就有 %d 字节", w.Size())
	}
	if _, err := os.Stat(store.Root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("第一个字节到之前不该建任何东西")
	}
	if err := w.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	files := filesUnder(t, store.Root)
	if len(files) != 1 || !strings.HasPrefix(files[0], "3f/"+pyTaskUUID+"/.") || !strings.HasSuffix(files[0], ".tmp") {
		t.Fatalf("写入期间目录里应当只有同目录的临时文件，实际 %v", files)
	}
	if w.Size() != 7 {
		t.Errorf("已收到 %d 字节，期望 7", w.Size())
	}
	stored, err := w.Finish(nil)
	if err != nil {
		t.Fatal(err)
	}
	if stored != (StoredJobLog{SHA256: sha256Hex([]byte("partial")), Size: 7}) {
		t.Errorf("返回 %+v", stored)
	}
	if got := filesUnder(t, store.Root); !slices.Equal(got, []string{"3f/" + pyTaskUUID + "/job.log"}) {
		t.Errorf("收尾后目录里是 %v", got)
	}
}

// Python：TestPutJobLog::test_task_id_must_be_a_uuid
func TestJobLogTaskIDMustBeAUUID(t *testing.T) {
	store := newStore(t)
	for _, bad := range []any{"", "abc", "task-1", "../../etc", nil, control.UUID{}} {
		_, err := store.JobLogWriter(bad)
		wantDomainErr(t, err, 422, CodeLogInvalidTaskID)
	}
	if _, err := os.Stat(store.Root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("被拒的调用不该建目录")
	}
	// 文案与产物那一条相同，只是错误码不同
	_, err := store.JobLogWriter("abc")
	if e := wantDomainErr(t, err, 422, CodeLogInvalidTaskID); e.Message != "task_id 必须是 UUID，得到 'abc'" {
		t.Errorf("文案 %q", e.Message)
	}
	_, err = store.Put("abc", []byte("x"), nil)
	if e := wantDomainErr(t, err, 422, CodeInvalidTaskID); e.Message != "task_id 必须是 UUID，得到 'abc'" {
		t.Errorf("产物的文案 %q", e.Message)
	}
	_, err = store.JobLogWriter(control.UUID{})
	if e := wantDomainErr(t, err, 422, CodeLogInvalidTaskID); e.Message != "task_id 必须是 UUID，得到 None" {
		t.Errorf("SQL NULL 的文案 %q", e.Message)
	}
}

// Python：TestPutJobLog::test_empty_chunks_are_ignored
func TestPutJobLogEmptyChunksAreIgnored(t *testing.T) {
	store := newStore(t)
	stored, err := store.PutJobLog(pyTaskUUID, [][]byte{{}, []byte("a"), {}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Size != 1 || stored.SHA256 != sha256Hex([]byte("a")) {
		t.Errorf("返回 %+v", stored)
	}
}

// ── 大小上限 ───────────────────────────────────────────────────────────────────

// Python：TestSizeLimit::test_limit_reached_while_streaming
func TestJobLogLimitReachedWhileStreaming(t *testing.T) {
	store := newStoreWithJobLogLimit(t, 10)
	w, err := store.JobLogWriter(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	for _, chunk := range []string{"12345", "67890"} {
		if err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	if w.Size() != 10 {
		t.Fatalf("已收到 %d 字节，期望 10", w.Size())
	}
	err = w.Write([]byte("!"))
	e := wantDomainErr(t, err, 413, CodeLogTooLarge)
	if e.Message != "作业日志超过上限 10 字节" || fmt.Sprint(e.Details["limit"]) != "10" {
		t.Errorf("超限的错是 %d %s %q %v", e.Status, e.Code, e.Message, e.Details)
	}
	if w.Size() != 10 {
		t.Errorf("超限的那一块不该计入，得到 %d", w.Size())
	}
	if got := filesUnder(t, store.Root); len(got) != 0 {
		t.Errorf("临时文件要删掉，目录里不留半截日志：%v", got)
	}
}

// Python：TestSizeLimit::test_single_oversized_chunk / test_exactly_the_limit_is_accepted / test_default_limit_is_16_mib
func TestJobLogLimitBoundaries(t *testing.T) {
	store := newStoreWithJobLogLimit(t, 1024)
	_, err := store.PutJobLog(pyTaskUUID, [][]byte{bytesOf(1025, 'x')}, nil)
	wantDomainErr(t, err, 413, CodeLogTooLarge)
	if _, err := os.Stat(store.Root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("被拒的上传不该建目录")
	}
	store = newStoreWithJobLogLimit(t, 1024)
	stored, err := store.PutJobLog(pyTaskUUID, [][]byte{bytesOf(600, 'x'), bytesOf(424, 'x')}, nil)
	if err != nil || stored.Size != 1024 {
		t.Errorf("恰好等于上限应当收下：(%+v, %v)", stored, err)
	}
	if newStore(t).JobLogMaxBytes != 16*jlMib {
		t.Errorf("缺省上限是 %d，期望 %d", newStore(t).JobLogMaxBytes, 16*jlMib)
	}
}

// Python：TestSizeLimit::test_rejected_upload_keeps_the_previous_log
func TestJobLogRejectedUploadKeepsThePreviousLog(t *testing.T) {
	store := newStoreWithJobLogLimit(t, 10)
	if _, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("good-log--")}, nil); err != nil {
		t.Fatal(err)
	}
	_, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("too much text")}, nil)
	wantDomainErr(t, err, 413, CodeLogTooLarge)
	if got := readJobLog(t, store, pyTaskUUID); string(got) != "good-log--" {
		t.Errorf("已有的 job.log 被动了：%q", got)
	}
	if got := filesUnder(t, store.Root); !slices.Equal(got, []string{"3f/" + pyTaskUUID + "/job.log"}) {
		t.Errorf("目录里是 %v", got)
	}
}

func bytesOf(n int, c byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c
	}
	return out
}

// ── 空日志 ─────────────────────────────────────────────────────────────────────

// Python：TestEmptyLog
func TestJobLogEmptyIsRejected(t *testing.T) {
	store := newStore(t)
	_, err := store.PutJobLog(pyTaskUUID, nil, nil)
	wantDomainErr(t, err, 422, CodeLogEmpty)
	if _, err := os.Stat(store.Root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("空日志不该建任何东西")
	}
	// 空日志不替换已有的
	if _, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("keep me")}, nil); err != nil {
		t.Fatal(err)
	}
	_, err = store.PutJobLog(pyTaskUUID, [][]byte{{}}, nil)
	wantDomainErr(t, err, 422, CodeLogEmpty)
	if got := readJobLog(t, store, pyTaskUUID); string(got) != "keep me" {
		t.Errorf("已有的 job.log 被动了：%q", got)
	}
}

// ── 声明的摘要 ─────────────────────────────────────────────────────────────────

// Python：TestDeclaredDigest
func TestJobLogDeclaredDigest(t *testing.T) {
	store := newStore(t)
	v1 := sha256Hex([]byte("v1"))
	for _, declared := range []string{v1, strings.ToUpper(v1), "  " + v1 + " "} {
		stored, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("v1")}, &declared)
		if err != nil || stored.SHA256 != v1 {
			t.Errorf("声明 %q：(%+v, %v)", declared, stored, err)
		}
	}
	// 不符：422，details 带声明值与实际值；目录里只有上一步留下的 job.log，没有临时文件
	zeros := strings.Repeat("0", 64)
	_, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("v1")}, &zeros)
	e := wantDomainErr(t, err, 422, CodeLogSHA256Mismatch)
	if e.Message != "日志摘要与上报的 X-Ohpcd-Sha256 不符" || fmt.Sprint(e.Details["declared"]) != zeros ||
		fmt.Sprint(e.Details["actual"]) != v1 || e.DetailsOD == nil {
		t.Errorf("摘要不符的错是 %q %v", e.Message, e.Details)
	}
	if got := filesUnder(t, store.Root); !slices.Equal(got, []string{"3f/" + pyTaskUUID + "/job.log"}) {
		t.Errorf("目录里只该有原来的 job.log：%v", got)
	}
	// 不符的一次上传不动已有的 job.log，也不留临时文件
	if _, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("good-v1")}, nil); err != nil {
		t.Fatal(err)
	}
	neither := sha256Hex([]byte("neither"))
	_, err = store.PutJobLog(pyTaskUUID, [][]byte{[]byte("half-written-v2")}, &neither)
	wantDomainErr(t, err, 422, CodeLogSHA256Mismatch)
	if got := readJobLog(t, store, pyTaskUUID); string(got) != "good-v1" {
		t.Errorf("已有的 job.log 被动了：%q", got)
	}
	if got := filesUnder(t, store.Root); !slices.Equal(got, []string{"3f/" + pyTaskUUID + "/job.log"}) {
		t.Errorf("目录里是 %v", got)
	}
	// 格式不对：422 log_invalid_sha256
	for _, declared := range []string{"", "abc", strings.Repeat("g", 64), strings.Repeat("0", 63)} {
		_, err := store.PutJobLog(pyOther, [][]byte{[]byte("v1")}, &declared)
		wantDomainErr(t, err, 422, CodeLogInvalidSHA256)
	}
	if got := filesUnder(t, store.Root); !slices.Equal(got, []string{"3f/" + pyTaskUUID + "/job.log"}) {
		t.Errorf("目录里是 %v", got)
	}
	// declared_digest 本身
	if got, err := DeclaredDigest(nil); got != "" || err != nil {
		t.Errorf("None：(%q, %v)", got, err)
	}
	upper := " " + strings.ToUpper(sha256Hex([]byte("x"))) + " "
	if got, err := DeclaredDigest(&upper); err != nil || got != sha256Hex([]byte("x")) {
		t.Errorf("去空白、转小写：(%q, %v)", got, err)
	}
	bad := strings.Repeat("z", 64)
	_, err = DeclaredDigest(&bad)
	wantDomainErr(t, err, 422, CodeLogInvalidSHA256)
}

// Python：TestAtomicWrite::test_finish_with_malformed_digest_removes_tmp
func TestJobLogWriterFinishWithMalformedDigestRemovesTmp(t *testing.T) {
	// 已经写了字节之后，声明的摘要格式不对：同样不留临时文件（接口层会先校验，这里是写入器自身的保证）
	store := newStore(t)
	w, err := store.JobLogWriter(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	bad := strings.Repeat("z", 64)
	_, err = w.Finish(&bad)
	wantDomainErr(t, err, 422, CodeLogInvalidSHA256)
	if got := filesUnder(t, store.Root); len(got) != 0 {
		t.Errorf("收尾失败之后目录里不该留下文件：%v", got)
	}
	if _, err := os.Stat(filepath.Join(store.Root, pyTaskUUID[:2], pyTaskUUID)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("收拾完临时文件，任务目录也该一并收走：%v", err)
	}
	// PutJobLog 在收尾报错之后还会再收拾一次：重复调用无事
	w.Abort()
	if got := filesUnder(t, store.Root); len(got) != 0 {
		t.Errorf("重复收拾之后目录里不该有文件：%v", got)
	}
}

// ── 原子写与覆盖 ───────────────────────────────────────────────────────────────

func boom(string, string) error { return errSimulated }

// Python：TestAtomicWrite::test_overwrite_replaces_the_same_file
func TestJobLogOverwriteReplacesTheSameFile(t *testing.T) {
	store := newStore(t)
	first, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("v1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("v2-longer")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256 != sha256Hex([]byte("v1")) || second.SHA256 != sha256Hex([]byte("v2-longer")) {
		t.Errorf("摘要 (%s, %s)", first.SHA256, second.SHA256)
	}
	if got := readJobLog(t, store, pyTaskUUID); string(got) != "v2-longer" {
		t.Errorf("内容 %q", got)
	}
	if got := filesUnder(t, store.Root); !slices.Equal(got, []string{"3f/" + pyTaskUUID + "/job.log"}) {
		t.Errorf("目录里始终只有一个 job.log：%v", got)
	}
}

// Python：TestAtomicWrite::test_failed_rename_leaves_no_file_and_no_tmp / test_failed_fsync_removes_tmp /
// test_failed_overwrite_keeps_previous_log / test_store_is_usable_after_a_failure
func TestJobLogFailedFinishCleansUp(t *testing.T) {
	// 改名失败：目录里什么都没有，本轮新建的空目录也撤掉
	store := newStore(t)
	stubRename(t, boom)
	_, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("x")}, nil)
	if !errors.Is(err, errSimulated) {
		t.Fatalf("改名失败应当把操作系统的错原样带回，得到 %v", err)
	}
	if got := filesUnder(t, store.Root); len(got) != 0 {
		t.Errorf("目录里是 %v", got)
	}
	if _, err := os.Stat(jobDir(store, pyTaskUUID)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("本轮新建的空目录也该撤掉")
	}
	// 恢复之后照样能用
	stubRename(t, os.Rename)
	if stored, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("y")}, nil); err != nil || stored.Size != 1 {
		t.Errorf("失败之后再用：(%+v, %v)", stored, err)
	}

	// fsync 失败：临时文件删掉（子测试：桩在它结束时恢复，不带到下一段）
	t.Run("fsync 失败", func(t *testing.T) {
		store := newStore(t)
		stubFsync(t, func(*os.File) error { return errSimulated })
		_, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("x")}, nil)
		if !errors.Is(err, errSimulated) {
			t.Fatalf("得到 %v", err)
		}
		if got := filesUnder(t, store.Root); len(got) != 0 {
			t.Errorf("目录里是 %v", got)
		}
	})

	// 覆盖时改名失败：旧的 job.log 还在
	store = newStore(t)
	if _, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("good-v1")}, nil); err != nil {
		t.Fatal(err)
	}
	stubRename(t, boom)
	_, err = store.PutJobLog(pyTaskUUID, [][]byte{[]byte("half-written-v2")}, nil)
	if !errors.Is(err, errSimulated) {
		t.Fatalf("得到 %v", err)
	}
	if got := readJobLog(t, store, pyTaskUUID); string(got) != "good-v1" {
		t.Errorf("已有的 job.log 被动了：%q", got)
	}
	if got := filesUnder(t, store.Root); !slices.Equal(got, []string{"3f/" + pyTaskUUID + "/job.log"}) {
		t.Errorf("目录里是 %v", got)
	}
}

// Python：TestAtomicWrite::test_artifact_and_log_do_not_interfere / test_constructor_creates_nothing
func TestJobLogAndArtifactDoNotInterfere(t *testing.T) {
	store := newStore(t)
	stored, err := store.Put(pyTaskUUID, []byte("result"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ref := stored.Ref
	if _, err := store.PutJobLog(pyTaskUUID, [][]byte{[]byte("log")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(pyTaskUUID, []byte("result-2"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get(ref); err != nil || string(got) != "result-2" {
		t.Errorf("产物 (%q, %v)", got, err)
	}
	opened, err := store.OpenJobLog(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 3)
	if _, err := opened.File.ReadAt(data, 0); err != nil || string(data) != "log" {
		t.Errorf("日志 (%q, %v)", data, err)
	}
	opened.File.Close()
	// 构造不建任何目录
	root := filepath.Join(t.TempDir(), "not-yet")
	if _, err := NewArtifactStore(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("构造时不该建目录")
	}
}

// ── 读取 ───────────────────────────────────────────────────────────────────────

// Python：TestOpenJobLog::test_missing_log_is_none / test_returns_size_and_content_from_the_start
func TestOpenJobLogMissingAndPresent(t *testing.T) {
	store := newStore(t)
	if _, err := store.Put(pyTaskUUID, []byte("only an artifact"), nil); err != nil {
		t.Fatal(err)
	}
	for _, taskID := range []string{pyTaskUUID, pyOther} {
		opened, err := store.OpenJobLog(taskID)
		if err != nil || opened != nil {
			t.Errorf("%s：没有日志应当是 nil，得到 (%v, %v)", taskID, opened, err)
		}
	}
	blob := ndjson(true, []byte(`{"step": 1}`), []byte(`{"step": 2}`), []byte(`{"truncated": true}`))
	if _, err := store.PutJobLog(pyTaskUUID, [][]byte{blob[:5], blob[5:]}, nil); err != nil {
		t.Fatal(err)
	}
	opened, err := store.OpenJobLog(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.File.Close()
	if opened.Size != int64(len(blob)) || !opened.Truncated {
		t.Errorf("得到 (%d, %v)，期望 (%d, true)", opened.Size, opened.Truncated, len(blob))
	}
	// 句柄已回到文件开头：调用方从头读
	data := make([]byte, len(blob))
	if _, err := opened.File.Read(data); err != nil || string(data) != string(blob) {
		t.Errorf("从头读 (%q, %v)", data, err)
	}
}

// Python：TestOpenJobLog::test_empty_file_is_readable_and_not_truncated
func TestOpenJobLogEmptyFile(t *testing.T) {
	store := newStore(t)
	place(t, store, pyTaskUUID, JobLogName, nil, time.Time{})
	opened, err := store.OpenJobLog(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.File.Close()
	if opened.Size != 0 || opened.Truncated {
		t.Errorf("空文件：(%d, %v)", opened.Size, opened.Truncated)
	}
	if n, err := opened.File.Read(make([]byte, 8)); n != 0 {
		t.Errorf("空文件读到 %d 个字节（%v）", n, err)
	}
}

// Python：TestOpenJobLog::test_truncated_flag_comes_from_the_last_line
func TestOpenJobLogTruncatedFlagComesFromTheLastLine(t *testing.T) {
	cases := []struct {
		lastLine string
		want     bool
	}{
		{`{"type": "trailer", "truncated": true}`, true},
		{`{"type": "trailer", "truncated": false}`, false},
		{`{"type": "trailer"}`, false},
		{`{"truncated": "true"}`, false}, // 字符串 "true" 不算
		{`{"truncated": 1}`, false},
		{`[1, 2]`, false}, // 不是对象
		{`not json at all`, false},
		{``, false},
		// 重复的键取最后一个；嵌套在别处的 truncated 不算；前后空白不影响
		{`{"truncated": false, "truncated": true}`, true},
		{`{"inner": {"truncated": true}}`, false},
		{`  {"truncated": true}  `, true},
	}
	for _, c := range cases {
		store := newStore(t)
		place(t, store, pyTaskUUID, JobLogName, ndjson(true, []byte(`{"step": 1, "truncated": true}`), []byte(c.lastLine)), time.Time{})
		opened, err := store.OpenJobLog(pyTaskUUID)
		if err != nil {
			t.Fatalf("%q：%v", c.lastLine, err)
		}
		opened.File.Close()
		if opened.Truncated != c.want {
			t.Errorf("最后一行 %q：truncated = %v，期望 %v", c.lastLine, opened.Truncated, c.want)
		}
	}
}

// Python：TestOpenJobLog::test_earlier_lines_do_not_count / test_last_line_with_or_without_trailing_newline /
// test_blank_last_line_is_not_a_marker
func TestOpenJobLogWhichLineCounts(t *testing.T) {
	store := newStore(t)
	place(t, store, pyTaskUUID, JobLogName, ndjson(true, []byte(`{"truncated": true}`), []byte(`{"step": 9}`)), time.Time{})
	if truncated, err := openFlag(t, store, pyTaskUUID); err != nil || truncated {
		t.Errorf("靠前的行不算：(%v, %v)", truncated, err)
	}
	for _, trailing := range []bool{true, false} {
		store := newStore(t)
		place(t, store, pyTaskUUID, JobLogName, ndjson(trailing, []byte(`{"step": 1}`), []byte(`{"truncated": true}`)), time.Time{})
		if truncated, err := openFlag(t, store, pyTaskUUID); err != nil || !truncated {
			t.Errorf("末行后面%s换行：(%v, %v)", map[bool]string{true: "带", false: "不带"}[trailing], truncated, err)
		}
	}
	store = newStore(t)
	place(t, store, pyTaskUUID, JobLogName, []byte("{\"truncated\": true}\n\n"), time.Time{})
	if truncated, err := openFlag(t, store, pyTaskUUID); err != nil || truncated {
		t.Errorf("最后一行是空白行：(%v, %v)", truncated, err)
	}
}

// openFlag：打开、取截断标记与大小、关掉——只关心标记的用例用它（句柄不关，Windows 上临时目录清不掉）。
func openFlag(t *testing.T, store *ArtifactStore, taskID string) (bool, error) {
	t.Helper()
	opened, err := store.OpenJobLog(taskID)
	if err != nil {
		return false, err
	}
	defer opened.File.Close()
	return opened.Truncated, nil
}

// Python：TestOpenJobLog::test_only_the_tail_is_read / test_marker_at_the_edge_of_the_tail_window
func TestOpenJobLogOnlyTheTailIsRead(t *testing.T) {
	// 最后一行比窗口还长：无从判断，按没有截断回答
	store := newStore(t)
	head := bytesOf(0, ' ')
	for range 10 {
		head = append(head, `{"truncated": true}`+"\n"...)
	}
	giant := append([]byte(`{"line": "`), bytesOf(JobLogTailBytes+10, 'x')...)
	giant = append(giant, []byte("\"}\n")...)
	place(t, store, pyTaskUUID, JobLogName, append(head, giant...), time.Time{})
	opened, err := store.OpenJobLog(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	size, truncated := opened.Size, opened.Truncated
	opened.File.Close()
	if truncated || size <= JobLogTailBytes {
		t.Errorf("(%d, %v)", size, truncated)
	}
	// 文件比窗口长，但最后一行（含它前面的换行）落在窗口里：要能读到
	marker := []byte("{\"truncated\": true}\n")
	line := []byte("{\"filler\": \"x\"}\n")
	body := bytesOf(0, ' ')
	for range JobLogTailBytes/len(line) + 1 {
		body = append(body, line...)
	}
	body = append(body, marker...)
	if !(JobLogTailBytes < len(body) && len(body) <= JobLogTailBytes+len(line)+len(marker)) {
		t.Fatalf("夹具的长度不对：%d", len(body))
	}
	place(t, store, pyOther, JobLogName, body, time.Time{})
	if truncated, err := openFlag(t, store, pyOther); err != nil || !truncated {
		t.Errorf("边界上的标记：(%v, %v)", truncated, err)
	}
}

// Python：TestOpenJobLog::test_large_log_is_opened_and_read_in_chunks / test_task_id_must_be_a_uuid
func TestOpenJobLogLargeFileAndBadTaskID(t *testing.T) {
	store := newStore(t)
	blob := bytesOf(3*jlMib, 'x')
	place(t, store, pyTaskUUID, JobLogName, blob, time.Time{})
	opened, err := store.OpenJobLog(pyTaskUUID)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Size != int64(len(blob)) {
		t.Errorf("大小 %d，期望 %d", opened.Size, len(blob))
	}
	// 调用方可以按块读
	for want := len(blob); want > 0; {
		chunk := make([]byte, min(64*1024, want))
		n, err := opened.File.Read(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("按块读：(%d, %v)", n, err)
		}
		want -= n
	}
	opened.File.Close()
	_, err = store.OpenJobLog("../etc")
	wantDomainErr(t, err, 422, CodeLogInvalidTaskID)
}

// Python：test_truncated_flag_on_a_realistic_log
func TestOpenJobLogRealisticLog(t *testing.T) {
	store := newStore(t)
	lines := []string{
		`{"type": "step", "number": 1, "name": "Run echo", "state": "running"}`,
		`{"type": "output", "stream": "stdout", "text": "hello\n"}`,
		`{"type": "step", "number": 1, "name": "Run echo", "state": "success", "duration_ms": 12}`,
	}
	body := []byte(strings.Join(lines, "\n") + "\n")
	place(t, store, pyTaskUUID, JobLogName, body, time.Time{})
	opened, err := store.OpenJobLog(pyTaskUUID)
	if err != nil || opened.Truncated {
		t.Fatalf("没有尾标记：(%v, %v)", opened.Truncated, err)
	}
	opened.File.Close()
	body = append(body, `{"type": "trailer", "bytes": 4096, "truncated": true}`+"\n"...)
	place(t, store, pyTaskUUID, JobLogName, body, time.Time{})
	opened, err = store.OpenJobLog(pyTaskUUID)
	if err != nil || !opened.Truncated {
		t.Fatalf("有尾标记：(%v, %v)", opened.Truncated, err)
	}
	last := body[bytes.LastIndexByte(body[:len(body)-1], '\n')+1 : len(body)-1]
	var doc map[string]any
	if err := json.Unmarshal(last, &doc); err != nil || doc["truncated"] != true {
		t.Errorf("最后一行 %q：%v", last, err)
	}
	opened.File.Close()
}

// ── 保留期清理 ─────────────────────────────────────────────────────────────────

// Python：TestPruneJobLogs::test_deletes_only_expired_job_logs
func TestPruneJobLogsDeletesOnlyExpiredJobLogs(t *testing.T) {
	store := newStore(t)
	old := time.Unix(int64(jlOld), 0)
	expired := place(t, store, pyTaskUUID, JobLogName, []byte("old"), old)
	place(t, store, pyTaskUUID, "artifact.bin", []byte("old result"), old)
	place(t, store, pyTaskUUID, "notes.txt", []byte("old note"), old)
	place(t, store, pyOther, JobLogName, []byte("new"), time.Time{})
	place(t, store, pyOther, "artifact.bin", []byte("new result"), time.Time{})

	if got := store.PruneJobLogs(jlOld + 1); got != (PruneJobLogStats{Deleted: 1}) {
		t.Errorf("统计 %+v", got)
	}
	want := []string{"0b/" + pyOther + "/artifact.bin", "0b/" + pyOther + "/job.log", "3f/" + pyTaskUUID + "/artifact.bin",
		"3f/" + pyTaskUUID + "/notes.txt"}
	if got := filesUnder(t, store.Root); !slices.Equal(got, want) {
		t.Errorf("目录里是 %v，期望 %v", got, want)
	}
	if _, err := os.Stat(expired); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("过期的 job.log 还在")
	}
}

// Python：TestPruneJobLogs::test_boundary_is_kept
func TestPruneJobLogsBoundaryIsKept(t *testing.T) {
	store := newStore(t)
	// 整秒：文件系统上的修改时间不会因为精度而丢掉它
	now := time.Unix(1_700_000_000, 0)
	log := place(t, store, pyTaskUUID, JobLogName, []byte("edge"), now)
	if got := store.PruneJobLogs(1_700_000_000); got != (PruneJobLogStats{}) {
		t.Errorf("恰好等于边界不该删：%+v", got)
	}
	if _, err := os.Stat(log); err != nil {
		t.Errorf("边界上的文件被删了：%v", err)
	}
	if got := store.PruneJobLogs(1_700_000_001); got != (PruneJobLogStats{Deleted: 1}) {
		t.Errorf("过了边界该删：%+v", got)
	}
	if _, err := os.Stat(log); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("过期的文件还在：%v", err)
	}
}

// Python：TestPruneJobLogs::test_missing_root_is_not_an_error
func TestPruneJobLogsMissingRootIsNotAnError(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nothing-here")
	if got := PruneJobLogsAt(root, jlOld); got != (PruneJobLogStats{}) {
		t.Errorf("%+v", got)
	}
	if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("清理不该建目录")
	}
}

// Python：TestPruneJobLogs::test_other_locations_are_untouched
func TestPruneJobLogsOtherLocationsAreUntouched(t *testing.T) {
	store := newStore(t)
	deep := filepath.Join(store.Root, "3f", pyTaskUUID, "sub", JobLogName)
	shallow := filepath.Join(store.Root, "3f", JobLogName)
	top := filepath.Join(store.Root, JobLogName)
	old := time.Unix(int64(jlOld), 0)
	for _, f := range []struct {
		path string
		data string
	}{{deep, "deep"}, {shallow, "shallow"}, {top, "top"}} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, []byte(f.data), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f.path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if got := store.PruneJobLogs(jlOld + 1); got != (PruneJobLogStats{}) {
		t.Errorf("%+v", got)
	}
	for path, want := range map[string]string{deep: "deep", shallow: "shallow", top: "top"} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Errorf("%s：(%q, %v)", path, data, err)
		}
	}
}

// Python：TestPruneJobLogs::test_symlinks_are_never_followed
func TestPruneJobLogsNeverFollowSymlinks(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, JobLogName)
	if err := os.WriteFile(victim, []byte("do not delete"), 0o666); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(int64(jlOld), 0)
	if err := os.Chtimes(victim, old, old); err != nil {
		t.Fatal(err)
	}
	store := newStore(t)
	dir := jobDir(store, pyTaskUUID)
	if err := os.MkdirAll(filepath.Dir(dir), 0o777); err != nil {
		t.Fatal(err)
	}
	// 指向产物目录外面的符号链接：一个顶替任务目录，一个顶替任务目录里的 job.log
	if err := os.Symlink(outside, filepath.Join(filepath.Dir(dir), pyOther)); err != nil {
		t.Skipf("这台机器上建不了符号链接：%v", err)
	}
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, JobLogName)); err != nil {
		t.Skipf("这台机器上建不了符号链接：%v", err)
	}
	if got := store.PruneJobLogs(jlOld + 1); got != (PruneJobLogStats{}) {
		t.Errorf("%+v", got)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "do not delete" {
		t.Errorf("外面的文件被动了：(%q, %v)", data, err)
	}
	if info, err := os.Lstat(filepath.Join(dir, JobLogName)); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("符号链接本身被动了：%v", err)
	}
}

// Python：TestPruneJobLogs::test_failed_delete_is_counted_not_raised
func TestPruneJobLogsFailedDeleteIsCountedNotRaised(t *testing.T) {
	store := newStore(t)
	old := time.Unix(int64(jlOld), 0)
	place(t, store, pyTaskUUID, JobLogName, []byte("old"), old)
	place(t, store, pyOther, JobLogName, []byte("old too"), old)
	real := removeFile
	stubbed := func(path string) error {
		if filepath.Base(filepath.Dir(path)) == pyTaskUUID {
			return fs.ErrPermission // 模拟只读文件系统
		}
		return real(path)
	}
	removeFile = stubbed
	t.Cleanup(func() { removeFile = real })
	warnings := captureJobLogWarnings(t)
	if got := store.PruneJobLogs(jlOld + 1); got != (PruneJobLogStats{Deleted: 1, Failed: 1}) {
		t.Errorf("统计 %+v", got)
	}
	if _, err := os.Stat(filepath.Join(jobDir(store, pyTaskUUID), JobLogName)); err != nil {
		t.Errorf("删不掉的文件不该消失：%v", err)
	}
	if _, err := os.Stat(filepath.Join(jobDir(store, pyOther), JobLogName)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("另一个任务目录里的该删掉：%v", err)
	}
	if !slices.ContainsFunc(warnings(), func(msg string) bool { return strings.Contains(msg, "删不掉") }) {
		t.Errorf("删不掉时要记警告：%v", warnings())
	}
}

// Python：TestPruneJobLogs::test_unreadable_directory_is_counted_not_raised / test_unreadable_root_is_counted_not_raised
func TestPruneJobLogsUnreadableDirectoriesAreCounted(t *testing.T) {
	store := newStore(t)
	place(t, store, pyTaskUUID, JobLogName, []byte("old"), time.Unix(int64(jlOld), 0))
	// 根目录下面那一层读不了：只计数，目录里的文件不动；只试了这一层，不再往下
	real := readDirEntries
	var refused []string
	stubbed := func(dir string) ([]fs.DirEntry, error) {
		if filepath.Clean(dir) != filepath.Clean(store.Root) {
			refused = append(refused, filepath.Clean(dir))
			return nil, fs.ErrPermission
		}
		return real(dir)
	}
	readDirEntries = stubbed
	t.Cleanup(func() { readDirEntries = real })
	if got := store.PruneJobLogs(jlOld + 1); got != (PruneJobLogStats{Failed: 1}) {
		t.Errorf("统计 %+v", got)
	}
	if want := filepath.Join(store.Root, pyTaskUUID[:2]); !slices.Equal(refused, []string{want}) {
		t.Errorf("只该试根目录下面那一层：%v", refused)
	}
	if _, err := os.Stat(filepath.Join(jobDir(store, pyTaskUUID), JobLogName)); err != nil {
		t.Errorf("读不了的目录里的文件不动：%v", err)
	}
	// 根目录本身打不开
	readDirEntries = func(string) ([]fs.DirEntry, error) { return nil, fs.ErrPermission }
	if got := store.PruneJobLogs(jlOld + 1); got != (PruneJobLogStats{Failed: 1}) {
		t.Errorf("根目录读不了：%+v", got)
	}
}

// Python：TestPruneJobLogs::test_module_level_helper
func TestPruneJobLogsModuleLevelHelper(t *testing.T) {
	store := newStore(t)
	place(t, store, pyTaskUUID, JobLogName, []byte("old"), time.Unix(int64(jlOld), 0))
	if got := PruneJobLogsAt(store.Root, jlOld+1); got != (PruneJobLogStats{Deleted: 1}) {
		t.Errorf("%+v", got)
	}
	if got := filesUnder(t, store.Root); len(got) != 0 {
		t.Errorf("目录里是 %v", got)
	}
}

// captureJobLogWarnings：把 jobLogWarn 换成记到切片里的桩，返回读取的函数。
func captureJobLogWarnings(t *testing.T) func() []string {
	t.Helper()
	var got []string
	real := jobLogWarn
	jobLogWarn = func(msg string, args ...any) { got = append(got, msg+" "+fmt.Sprint(args...)) }
	t.Cleanup(func() { jobLogWarn = real })
	return func() []string { return got }
}
