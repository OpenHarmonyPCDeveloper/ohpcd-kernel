package storage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 产物存储的单测（真实临时目录，不连库）。
//
// 不变量：
//
//	S1 落盘字节与返回摘要一致；摘要不符时磁盘上不留任何东西
//	S2 原子写：中途失败不留半文件，旧产物原样保留
//	S3 Get / Exists 只认符合约定的 ref（穿越一律拒绝）
//	S4 同一任务多次 Put 覆盖同一个文件
//
// 换掉包级函数变量（renameFile / fsyncFile）模拟中途失败的用例不能并行。

var (
	pyTaskRef  = "3f/3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b/artifact.bin"
	pyTaskUUID = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"
	pyOther    = "0b1c2d3e-4f50-4a6b-8c7d-8e9f0a1b2c3d"

	errSimulated   = errors.New("simulated I/O failure")
	errInterrupted = errors.New("simulated interrupt")
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newStore(t *testing.T) *ArtifactStore {
	t.Helper()
	s, err := NewArtifactStore(filepath.Join(t.TempDir(), "artifacts"))
	if err != nil {
		t.Fatalf("NewArtifactStore：%v", err)
	}
	return s
}

// filesUnder：root 下的全部文件（相对路径，一律 POSIX 分隔符——与 ref 同一形态）。
func filesUnder(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("遍历 %s：%v", root, err)
	}
	slices.Sort(out)
	return out
}

// pyCode：业务错误的错误码。
func pyCode(t *testing.T, err error, code string) {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok || e.Code != code {
		t.Fatalf("错误码应为 %s，得到 %v", code, err)
	}
}

// stubRename / stubFsync：让改名 / fsync 的替身在下一次 Put 里按给定的行为来。
func stubRename(t *testing.T, fn func(src, dst string) error) {
	t.Helper()
	real := renameFile
	renameFile = fn
	t.Cleanup(func() { renameFile = real })
}

func stubFsync(t *testing.T, fn func(f *os.File) error) {
	t.Helper()
	real := fsyncFile
	fsyncFile = fn
	t.Cleanup(func() { fsyncFile = real })
}

// ── TestPutAndGet ──────────────────────────────────────────────────────────────

func TestPutAndGetReturnsRefDigestSize(t *testing.T) {
	store := newStore(t)
	stored, err := store.Put(pyTaskUUID, []byte("hello"), nil)
	if err != nil {
		t.Fatalf("put：%v", err)
	}
	if stored.Ref != pyTaskRef {
		t.Fatalf("ref 是 %q", stored.Ref)
	}
	if stored.SHA256 != sha256Hex([]byte("hello")) || stored.Size != 5 {
		t.Fatalf("sha256 / size 是 %s / %d", stored.SHA256, stored.Size)
	}
}

func TestPutAndGetRoundTrip(t *testing.T) {
	store := newStore(t)
	alphabet := make([]byte, 256)
	for i := range alphabet {
		alphabet[i] = byte(i)
	}
	blob := bytes.Repeat(alphabet, 100)
	stored, err := store.Put(pyTaskUUID, blob, nil)
	if err != nil {
		t.Fatalf("put：%v", err)
	}
	got, err := store.Get(stored.Ref)
	if err != nil {
		t.Fatalf("get：%v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatalf("取回的字节与落盘的不一致：长度 %d，应为 %d", len(got), len(blob))
	}
	ok, err := store.Exists(stored.Ref)
	if err != nil || !ok {
		t.Fatalf("exists 应为 true，得到 %v（err=%v）", ok, err)
	}
}

// 路径 = <root>/<task_id 前 2 位>/<task_id>/artifact.bin，目录里只有这一个文件。
func TestPutAndGetDirectoryLayoutIsTwoLevelSharded(t *testing.T) {
	store := newStore(t)
	stored, err := store.Put(pyTaskUUID, []byte("x"), nil)
	if err != nil {
		t.Fatalf("put：%v", err)
	}
	expected := filepath.Join(store.Root, "3f", pyTaskUUID, "artifact.bin")
	if stored.SHA256 != sha256Hex([]byte("x")) {
		t.Fatalf("sha256 是 %s", stored.SHA256)
	}
	content, err := os.ReadFile(expected)
	if err != nil {
		t.Fatalf("读 %s：%v", expected, err)
	}
	if string(content) != "x" {
		t.Fatalf("文件内容是 %q", content)
	}
	if files := filesUnder(t, store.Root); !slices.Equal(files, []string{pyTaskRef}) {
		t.Fatalf("目录里应当只有这一个文件，得到 %v", files)
	}
}

func TestPutAndGetRefForIsTheRelativePath(t *testing.T) {
	ref, err := RefFor(pyTaskUUID)
	if err != nil || ref != pyTaskRef {
		t.Fatalf("RefFor = %q, %v", ref, err)
	}
	ref, err = RefFor(strings.ToUpper(pyTaskUUID))
	if err != nil || ref != pyTaskRef {
		t.Fatalf("大写的 task_id 应得到同一个引用，得到 %q, %v", ref, err)
	}
}

// 存不存由存储决定，空不空由验收规则（format）决定。
func TestPutAndGetEmptyArtifactIsStored(t *testing.T) {
	store := newStore(t)
	stored, err := store.Put(pyTaskUUID, []byte{}, nil)
	if err != nil {
		t.Fatalf("put：%v", err)
	}
	got, err := store.Get(stored.Ref)
	if err != nil || stored.Size != 0 || len(got) != 0 {
		t.Fatalf("空产物应原样存下：size=%d len=%d err=%v", stored.Size, len(got), err)
	}
}

// bytearray / memoryview 这一类入参在 Go 里由 []byte 的签名类型保证，没有单独的用例。

// S4：重试会重新上传——同一任务只有一个产物位，后写的覆盖先写的。
func TestPutAndGetOverwriteReplacesContentInPlace(t *testing.T) {
	store := newStore(t)
	first, err := store.Put(pyTaskUUID, []byte("v1"), nil)
	if err != nil {
		t.Fatalf("put：%v", err)
	}
	second, err := store.Put(pyTaskUUID, []byte("v2"), nil)
	if err != nil {
		t.Fatalf("put：%v", err)
	}
	if first.Ref != second.Ref {
		t.Fatalf("两次的引用应相同：%q vs %q", first.Ref, second.Ref)
	}
	got, err := store.Get(first.Ref)
	if err != nil || string(got) != "v2" {
		t.Fatalf("覆盖后应是 v2，得到 %q（err=%v）", got, err)
	}
	if second.SHA256 != sha256Hex([]byte("v2")) {
		t.Fatalf("sha256 是 %s", second.SHA256)
	}
	if files := filesUnder(t, store.Root); !slices.Equal(files, []string{pyTaskRef}) {
		t.Fatalf("目录里应当只有这一个文件，得到 %v", files)
	}
}

func TestPutAndGetConstructorCreatesNothing(t *testing.T) {
	root := filepath.Join(t.TempDir(), "not-yet")
	if _, err := NewArtifactStore(root); err != nil {
		t.Fatalf("NewArtifactStore：%v", err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("构造时不应创建目录：%v", err)
	}
}

func TestPutAndGetRelativeRootIsResolvedAgainstCwd(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)
	store, err := NewArtifactStore(filepath.Join("rel", "artifacts"))
	if err != nil {
		t.Fatalf("NewArtifactStore：%v", err)
	}
	want := filepath.Join(tmp, "rel", "artifacts")
	if runtime.GOOS != "windows" && store.Root != want {
		t.Fatalf("相对路径应按当前目录补全：%q，应为 %q", store.Root, want)
	}
	// Windows 上写法可能差在短文件名 / 大小写：按「指向同一个目录」比
	if err := os.MkdirAll(want, 0o755); err != nil {
		t.Fatalf("mkdir：%v", err)
	}
	if !sameDir(t, store.Root, want) {
		t.Fatalf("Root %q 与 %q 不是同一个目录", store.Root, want)
	}
}

// sameDir：两个路径指向同一个目录（按 inode 比，不比写法）。
func sameDir(t *testing.T, a, b string) bool {
	t.Helper()
	ia, err := os.Stat(a)
	if err != nil {
		t.Fatalf("stat %s：%v", a, err)
	}
	ib, err := os.Stat(b)
	if err != nil {
		t.Fatalf("stat %s：%v", b, err)
	}
	return ia.IsDir() && ib.IsDir() && os.SameFile(ia, ib)
}

// 非 []byte 的 data（"text" / 123 / None / [b"x"] 这 4 条）在 Go 里由签名的类型保证，没有单独的用例。

// task_id 会变成目录名：不是 UUID 一律拒绝，../ 之类进不来。
func TestPutAndGetTaskIDMustBeAUUID(t *testing.T) {
	for _, bad := range []any{"", "abc", "123", nil, "../../etc", "-", "task-1"} {
		store := newStore(t)
		_, err := store.Put(bad, []byte("x"), nil)
		pyCode(t, err, CodeInvalidTaskID)
		if _, statErr := os.Lstat(store.Root); !errors.Is(statErr, fs.ErrNotExist) {
			t.Fatalf("%v：被拒的上传不应创建目录：%v", bad, statErr)
		}
	}
}

func TestPutAndGetSizeLimit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "artifacts")
	store, err := NewArtifactStoreWithLimit(root, 10)
	if err != nil {
		t.Fatalf("NewArtifactStoreWithLimit：%v", err)
	}
	_, err = store.Put(pyTaskUUID, bytes.Repeat([]byte("x"), 11), nil)
	pyCode(t, err, CodeTooLarge)
	if _, statErr := os.Lstat(root); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("超限的上传不应创建目录：%v", statErr)
	}
	stored, err := store.Put(pyTaskUUID, bytes.Repeat([]byte("x"), 10), nil)
	if err != nil || stored.Size != 10 {
		t.Fatalf("恰好到上限的应存下：size=%d err=%v", stored.Size, err)
	}
}

// ── TestDeclaredDigest ─────────────────────────────────────────────────────────

func TestDeclaredDigestMatchingAccepted(t *testing.T) {
	for _, declared := range []string{
		sha256Hex([]byte("v1")),
		strings.ToUpper(sha256Hex([]byte("v1"))),
		"  " + sha256Hex([]byte("v1")) + " ",
	} {
		store := newStore(t)
		stored, err := store.Put(pyTaskUUID, []byte("v1"), &declared)
		if err != nil || stored.SHA256 != sha256Hex([]byte("v1")) {
			t.Fatalf("声明摘要相符应存下：err=%v sha256=%s", err, stored.SHA256)
		}
	}
}

// S1：摘要在碰磁盘之前核对——被拒的上传连目录都不会建。
func TestDeclaredDigestMismatchRejectedBeforeTouchingDisk(t *testing.T) {
	store := newStore(t)
	declared := strings.Repeat("0", 64)
	_, err := store.Put(pyTaskUUID, []byte("v1"), &declared)
	pyCode(t, err, CodeSHA256Mismatch)
	e, _ := domain.AsError(err)
	want := map[string]any{"declared": declared, "actual": sha256Hex([]byte("v1"))}
	if len(e.Details) != len(want) || e.Details["declared"] != want["declared"] || e.Details["actual"] != want["actual"] {
		t.Fatalf("details 是 %v，应为 %v", e.Details, want)
	}
	if _, statErr := os.Lstat(store.Root); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("被拒的上传不应创建目录：%v", statErr)
	}
}

// 非法的摘要写法："" / "abc" / "g"*64 / "0"*63 这 4 条逐条对应；整数 123 那一条在 Go 里由签名的类型保证（*string）。
func TestDeclaredDigestMalformedRejected(t *testing.T) {
	for _, declared := range []string{"", "abc", strings.Repeat("g", 64), strings.Repeat("0", 63)} {
		store := newStore(t)
		_, err := store.Put(pyTaskUUID, []byte("v1"), &declared)
		pyCode(t, err, CodeInvalidSHA256)
		if _, statErr := os.Lstat(store.Root); !errors.Is(statErr, fs.ErrNotExist) {
			t.Fatalf("%q：被拒的上传不应创建目录：%v", declared, statErr)
		}
	}
}

func TestDeclaredDigestMismatchLeavesExistingArtifactUntouched(t *testing.T) {
	store := newStore(t)
	if _, err := store.Put(pyTaskUUID, []byte("v1"), nil); err != nil {
		t.Fatalf("put：%v", err)
	}
	declared := sha256Hex([]byte("neither"))
	_, err := store.Put(pyTaskUUID, []byte("v2"), &declared)
	if _, ok := domain.AsError(err); !ok {
		t.Fatalf("应为业务错误（Validation），得到 %v", err)
	}
	got, err := store.Get(pyTaskRef)
	if err != nil || string(got) != "v1" {
		t.Fatalf("旧产物应原样保留，得到 %q（err=%v）", got, err)
	}
	if files := filesUnder(t, store.Root); !slices.Equal(files, []string{pyTaskRef}) {
		t.Fatalf("目录里应当只有这一个文件，得到 %v", files)
	}
}

// ── TestGetGuards ──────────────────────────────────────────────────────────────

func TestGetGuardsMissingFileRaisesNotFound(t *testing.T) {
	store := newStore(t)
	ref, err := RefFor(pyOther)
	if err != nil {
		t.Fatalf("RefFor：%v", err)
	}
	ok, err := store.Exists(ref)
	if err != nil || ok {
		t.Fatalf("exists 应为 false，得到 %v（err=%v）", ok, err)
	}
	_, err = store.Get(ref)
	pyCode(t, err, CodeNotFound)
}

// S3：Get 与 Exists 对同一个非法 ref 的回答必须一致——都拒绝。
// None / 123 不是字符串，Go 的 Get / Exists 签名传不进来，经 PathFor 验证。
func TestGetGuardsRefsOutsideTheLayoutAreRejected(t *testing.T) {
	store := newStore(t)
	upper := strings.ToUpper(pyTaskUUID)
	refs := []any{
		"../../etc/passwd",
		"../etc/passwd",
		"/etc/passwd",
		"3f/../../etc/passwd",
		"zz/" + pyTaskUUID + "/artifact.bin", // 前两位与 uuid 不符
		"3f/" + pyTaskUUID + "/other.bin",
		"3f/" + pyTaskUUID,
		"3f/" + pyTaskUUID + "/",
		"3F/" + pyTaskUUID + "/artifact.bin", // 大写不是规范形态
		"3f/" + upper + "/artifact.bin",
		"3f/" + pyTaskUUID + "/artifact.bin/../../x",
		"3f/" + pyTaskUUID + "/artifact.bin\x00",
		"artifact.bin",
		"",
		nil,
		123,
	}
	for _, ref := range refs {
		_, err := store.PathFor(ref)
		pyCode(t, err, CodeInvalidRef)
		text, isStr := ref.(string)
		if !isStr {
			continue
		}
		_, getErr := store.Get(text)
		pyCode(t, getErr, CodeInvalidRef)
		ok, existsErr := store.Exists(text)
		pyCode(t, existsErr, CodeInvalidRef)
		if ok {
			t.Fatalf("exists(%q) 应为 false", text)
		}
	}
}

func TestGetGuardsTraversalRefCannotReadOutsideFile(t *testing.T) {
	tmp := t.TempDir()
	secret := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secret, []byte("do not leak"), 0o644); err != nil {
		t.Fatalf("写临时文件：%v", err)
	}
	store, err := NewArtifactStore(filepath.Join(tmp, "artifacts"))
	if err != nil {
		t.Fatalf("NewArtifactStore：%v", err)
	}
	_, err = store.Get("../secret.txt")
	pyCode(t, err, CodeInvalidRef)
	content, err := os.ReadFile(secret)
	if err != nil || string(content) != "do not leak" {
		t.Fatalf("外面的文件应原样未动，得到 %q（err=%v）", content, err)
	}
}

// 产物目录被外部塞进超大文件时，验收器不能把它整个读进内存。
func TestGetGuardsFileOverLimitIsRefusedOnRead(t *testing.T) {
	store := newStore(t)
	big, err := NewArtifactStoreWithLimit(store.Root, 10_000)
	if err != nil {
		t.Fatalf("NewArtifactStoreWithLimit：%v", err)
	}
	stored, err := big.Put(pyTaskUUID, bytes.Repeat([]byte("x"), 1000), nil)
	if err != nil {
		t.Fatalf("put：%v", err)
	}
	small, err := NewArtifactStoreWithLimit(store.Root, 100)
	if err != nil {
		t.Fatalf("NewArtifactStoreWithLimit：%v", err)
	}
	_, err = small.Get(stored.Ref)
	pyCode(t, err, CodeTooLarge)
}

// Linux 上，路径中间有一段是普通文件时，stat 报的是 ENOTDIR 而不是 ENOENT：只有 ENOENT（文件不存在）翻成 NotFound，
// 这种情况照旧向上抛；Exists 则回答 False。
func TestGetGuardsStatErrorsOtherThanMissingPropagate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上路径中间是文件时报的错误码不同")
	}
	store := newStore(t)
	// 构造时不建目录：先把根目录建出来，再让分桶那一段（3f）是一个普通文件
	if err := os.MkdirAll(store.Root, 0o755); err != nil {
		t.Fatalf("mkdir：%v", err)
	}
	if err := os.WriteFile(filepath.Join(store.Root, "3f"), []byte("not a dir"), 0o644); err != nil {
		t.Fatalf("写挡路的文件：%v", err)
	}
	_, err := store.Get(pyTaskRef)
	if _, ok := domain.AsError(err); ok || !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("stat 的 ENOTDIR 应原样向上抛，得到 %v", err)
	}
	ok, err := store.Exists(pyTaskRef)
	if err != nil || ok {
		t.Fatalf("exists 应为 false，得到 %v（err=%v）", ok, err)
	}
}

// ── TestAtomicWrite ────────────────────────────────────────────────────────────

// S2 的前提：改名（os.Rename）只在同一条挂载上才是原子的，所以临时文件必须在同一目录。
func TestAtomicWriteTempFileLivesNextToTheTarget(t *testing.T) {
	store := newStore(t)
	var seenSrc, seenDst string
	stubRename(t, func(src, dst string) error {
		seenSrc, seenDst = src, dst
		return os.Rename(src, dst)
	})
	if _, err := store.Put(pyTaskUUID, []byte("x"), nil); err != nil {
		t.Fatalf("put：%v", err)
	}
	if filepath.Dir(seenSrc) != filepath.Dir(seenDst) {
		t.Fatalf("临时文件应与目标同目录：%s vs %s", seenSrc, seenDst)
	}
	if !strings.HasSuffix(seenDst, "artifact.bin") {
		t.Fatalf("目标应以 artifact.bin 结尾：%s", seenDst)
	}
	if strings.HasSuffix(seenSrc, "artifact.bin") || !strings.Contains(seenSrc, ".tmp") {
		t.Fatalf("临时文件名应带 .tmp：%s", seenSrc)
	}
	if files := filesUnder(t, store.Root); !slices.Equal(files, []string{pyTaskRef}) {
		t.Fatalf("目录里应当只有这一个文件，得到 %v", files)
	}
}

func TestAtomicWriteFailedRenameLeavesNoFileAndNoTmp(t *testing.T) {
	store := newStore(t)
	stubRename(t, func(_, _ string) error { return errSimulated })
	_, err := store.Put(pyTaskUUID, []byte("x"), nil)
	if !errors.Is(err, errSimulated) {
		t.Fatalf("应抛出模拟的 IO 错误，得到 %v", err)
	}
	if files := filesUnder(t, store.Root); len(files) != 0 {
		t.Fatalf("失败后不应留下任何文件，得到 %v", files)
	}
	if _, statErr := os.Lstat(filepath.Join(store.Root, "3f", pyTaskUUID)); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("本轮新建的空目录也应撤掉：%v", statErr)
	}
	if ok, err := store.Exists(pyTaskRef); err != nil || ok {
		t.Fatalf("exists 应为 false，得到 %v（err=%v）", ok, err)
	}
}

func TestAtomicWriteFailedFsyncRemovesTmp(t *testing.T) {
	store := newStore(t)
	stubFsync(t, func(*os.File) error { return errSimulated })
	_, err := store.Put(pyTaskUUID, []byte("x"), nil)
	if !errors.Is(err, errSimulated) {
		t.Fatalf("应抛出模拟的 IO 错误，得到 %v", err)
	}
	if files := filesUnder(t, store.Root); len(files) != 0 {
		t.Fatalf("失败后不应留下任何文件，得到 %v", files)
	}
}

// 用一个非 IO 的哨兵错误代替 KeyboardInterrupt：同样在清理之后原样向上抛。
func TestAtomicWriteInterruptedWriteCleansUp(t *testing.T) {
	store := newStore(t)
	stubRename(t, func(_, _ string) error { return errInterrupted })
	_, err := store.Put(pyTaskUUID, []byte("x"), nil)
	if !errors.Is(err, errInterrupted) {
		t.Fatalf("应原样向上抛，得到 %v", err)
	}
	if files := filesUnder(t, store.Root); len(files) != 0 {
		t.Fatalf("失败后不应留下任何文件，得到 %v", files)
	}
}

// S2：覆盖失败时，目录里仍是旧的完整文件，没有半写的新文件。
func TestAtomicWriteFailedOverwriteKeepsPreviousArtifact(t *testing.T) {
	store := newStore(t)
	if _, err := store.Put(pyTaskUUID, []byte("good-v1"), nil); err != nil {
		t.Fatalf("put：%v", err)
	}
	stubRename(t, func(_, _ string) error { return errSimulated })
	if _, err := store.Put(pyTaskUUID, []byte("half-written-v2"), nil); !errors.Is(err, errSimulated) {
		t.Fatalf("应抛出模拟的 IO 错误，得到 %v", err)
	}
	got, err := store.Get(pyTaskRef)
	if err != nil || string(got) != "good-v1" {
		t.Fatalf("旧产物应原样保留，得到 %q（err=%v）", got, err)
	}
	if files := filesUnder(t, store.Root); !slices.Equal(files, []string{pyTaskRef}) {
		t.Fatalf("目录里应当只有这一个文件，得到 %v", files)
	}
}

func TestAtomicWriteStoreIsUsableAfterAFailure(t *testing.T) {
	store := newStore(t)
	stubRename(t, func(_, _ string) error { return errSimulated })
	if _, err := store.Put(pyTaskUUID, []byte("x"), nil); !errors.Is(err, errSimulated) {
		t.Fatalf("应抛出模拟的 IO 错误，得到 %v", err)
	}
	renameFile = os.Rename // monkeypatch.undo()
	stored, err := store.Put(pyTaskUUID, []byte("y"), nil)
	if err != nil || stored.Size != 1 {
		t.Fatalf("失败之后应照常可用：size=%d err=%v", stored.Size, err)
	}
	got, err := store.Get(pyTaskRef)
	if err != nil || string(got) != "y" {
		t.Fatalf("取回应为 y，得到 %q（err=%v）", got, err)
	}
}

// 多个上传同时写同一个任务——改名是原子的，目录里自始至终只有一份完整的产物，事后不留临时文件。
// Windows 上同时替换同一个目标文件会报 Access is denied，所以这一条只在 Linux 上跑。
func TestAtomicWriteConcurrentPutsLeaveOneCompleteFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上并发替换同一文件会失败")
	}
	store := newStore(t)
	const writers = 16
	payload := func(i int) []byte { return bytes.Repeat([]byte{byte(i + 1)}, 4096) }
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = store.Put(pyTaskUUID, payload(i), nil)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("第 %d 个上传失败：%v", i, err)
		}
	}
	got, err := store.Get(pyTaskRef)
	if err != nil {
		t.Fatalf("get：%v", err)
	}
	complete := false
	for i := range writers {
		if bytes.Equal(got, payload(i)) {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatalf("取回的应是某一个上传的完整内容，长度 %d", len(got))
	}
	if files := filesUnder(t, store.Root); !slices.Equal(files, []string{pyTaskRef}) {
		t.Fatalf("目录里应当只有这一个文件，得到 %v", files)
	}
}

// Linux 上：Root 里的符号链接按实际指向解开；还不存在的尾巴原样接在后面；.. 作用在
// 解开之后的路径上（先跟完符号链接再算 ..）。
//
// 期望值取自 Python 3.12.3 的 Path.resolve()；整条路径都存在的
// 几条另拿 filepath.EvalSymlinks（同一套 POSIX 语义的独立实现）再对一遍。
func TestRootSymlinksAreResolved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上建符号链接要特权")
	}
	tmp := t.TempDir()
	mkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(tmp, filepath.FromSlash(rel)), 0o755); err != nil {
			t.Fatalf("mkdir %s：%v", rel, err)
		}
	}
	symlink := func(target, link string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(tmp, link)); err != nil {
			t.Fatalf("symlink %s：%v", link, err)
		}
	}
	mkdir("x/y/c")
	mkdir("real/newdir")
	symlink("x/y", "link")

	// 入参写成绝对路径（tmp + 相对段）：此时当前目录还是包目录，相对的 link 无从解析。相对路径的用例
	// 在后面 t.Chdir(tmp) 之后；同一批入参另有一份对着金样的比对（TestGoldenArtifactsRoot）。
	cases := []struct{ in, want string }{
		{"link", "x/y"},
		{"link/", "x/y"},
		{"link/.", "x/y"},
		{"link/../c", "x/c"},
		{"x/../link/../c", "x/c"},
		{"link/newdir/../other", "x/y/other"},
		{"link/../../c", "c"},
		{"nope/../c", "c"},
		{"link/nope/../c", "x/y/c"},
	}
	for _, c := range cases {
		store, err := NewArtifactStore(tmp + "/" + c.in)
		if err != nil {
			t.Fatalf("NewArtifactStore(%q)：%v", c.in, err)
		}
		want := filepath.Join(tmp, filepath.FromSlash(c.want))
		if store.Root != want {
			t.Fatalf("%q → %q，应为 %q", c.in, store.Root, want)
		}
		// 入参整条路径确实在盘上的，再拿 filepath.EvalSymlinks（同一套 POSIX 语义的独立实现）对一遍；
		// 中间有不存在段的（nope、x/c）它直接报错，没法比。不能用 filepath.Join 拼输入：它会先把 .. 词法消掉
		if _, err := os.Lstat(tmp + "/" + c.in); err == nil {
			if ref, err := filepath.EvalSymlinks(tmp + "/" + c.in); err != nil || ref != want {
				t.Fatalf("%q：filepath.EvalSymlinks = %q（%v），应为 %q", c.in, ref, err, want)
			}
		}
	}

	// 相对路径：空串与 . 是当前目录，.. 是上一级，中间的 . / .. 照常消掉
	t.Chdir(tmp)
	relCases := []struct{ in, want string }{
		{"", tmp},
		{".", tmp},
		{"..", filepath.Dir(tmp)},
		{"./x/./y/../c/..", filepath.Join(tmp, "x")},
	}
	for _, c := range relCases {
		store, err := NewArtifactStore(c.in)
		if err != nil || store.Root != c.want {
			t.Fatalf("%q → %q（%v），应为 %q", c.in, store.Root, err, c.want)
		}
	}

	// 成环：Path.resolve() 在非严格模式下会对结果 stat 一次，专门把环翻成异常；.. 把成环的那一段
	// 抵消掉的则不报
	symlink("loop", "loop")
	if _, err := NewArtifactStore("loop"); err == nil {
		t.Fatal("符号链接环应报错")
	}
	if _, err := NewArtifactStore("loop/x"); err == nil {
		t.Fatal("穿过符号链接环的路径应报错")
	}
	if store, err := NewArtifactStore("loop/.."); err != nil || store.Root != tmp {
		t.Fatalf("loop/.. → %q（%v），应为 %q", store.Root, err, tmp)
	}
	if store, err := NewArtifactStore("x/loop/../c"); err != nil || store.Root != filepath.Join(tmp, "x", "c") {
		t.Fatalf("x/loop/../c → %q（%v）", store.Root, err)
	}
	// 互相指向的两个链接同样成环
	symlink("b", "a")
	symlink("a", "b")
	if _, err := NewArtifactStore("a/x"); err == nil {
		t.Fatal("互相指向的符号链接应报错")
	}

	// ~user 要查用户表，查不到就报错
	if _, err := NewArtifactStore("~nosuchuser/artifacts"); err == nil {
		t.Fatal("~user 的写法应报错")
	}
}

// control.UUID 形式的 task_id 与它的文本形式得到同一个引用。
func TestRefForAcceptsUUIDValue(t *testing.T) {
	id, err := control.ParseUUID(strings.ToUpper(pyTaskUUID))
	if err != nil {
		t.Fatalf("ParseUUID：%v", err)
	}
	ref, err := RefFor(id)
	if err != nil || ref != pyTaskRef {
		t.Fatalf("RefFor(uuid.UUID) = %q, %v", ref, err)
	}
	_, err = RefFor(control.NullUUID())
	pyCode(t, err, CodeInvalidTaskID)
}
