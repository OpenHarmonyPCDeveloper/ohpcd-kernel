// Package storage 是控制面的本地产物存储：工位上报的结果字节落盘，
// 验收器按引用取回；作业日志（job.log）的写入、读取与保留期清理在 joblog.go。
//
// 路径约定：<root>/<task_id 前 2 位>/<task_id>/artifact.bin。前两位分桶只为避免单目录文件过多。
// 引用（ref）就是这条相对路径（POSIX 分隔符），原样存进 tasks.result_ref。作业日志落在同一个任务目录里的 job.log。
//
// 不变量（artifacts_test.go 逐条覆盖）：
//
//	S1 落盘的字节与 Put 返回的 sha256 一致；declaredSHA256 不符时磁盘上不留任何东西
//	S2 目录里要么没有 artifact.bin，要么是一份完整的文件——写入走同目录临时文件 + 原子改名；
//	   中途失败会清掉临时文件，旧产物（若有）原样保留
//	S3 Get / Exists 只认符合路径约定的 ref（../ 之类的穿越一律 Validation），且目标路径
//	   由解析出的片段重新拼出，不直接拼接传入的字符串
//	S4 ref 与 task_id 一一对应：同一任务多次 Put 覆盖同一个文件（重试会重新上传）
//
// 本包不做权限判断——谁能上传、谁能读由 API 层的鉴权负责。磁盘 IO 错误原样向上抛，API 层把它翻成
// 结构化的 503。
//
// 运行平台是 Linux；Windows 只用来跑本机单测——那边 Root 的解析不展开 8.3 短文件名，
// 可能差在写法上，不影响找得到目录。
package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	ArtifactName = "artifact.bin"
	// DefaultMaxBytes：单个产物上限；产物来自不可信的执行侧，不能让它吃光内存。
	DefaultMaxBytes = 64 * 1024 * 1024
)

// 错误码（artifact_*）。
const (
	CodeInvalidTaskID  = "artifact_invalid_task_id"
	CodeInvalidRef     = "artifact_invalid_ref"
	CodeInvalidData    = "artifact_invalid_data"
	CodeTooLarge       = "artifact_too_large"
	CodeInvalidSHA256  = "artifact_invalid_sha256"
	CodeSHA256Mismatch = "artifact_sha256_mismatch"
	CodeNotFound       = "artifact_not_found"
	// CodeExpired：产物因为超过保留期被周期循环删除了，下载回 410。
	CodeExpired = "artifact_expired"
)

// ArtifactExpired：产物超过保留期被删除（410 artifact_expired）。应答用固定的文案，带上是哪个任务的产物。
func ArtifactExpired(taskID string) *domain.Error {
	return domain.NewError(410, CodeExpired, "产物已超过保留期，已被删除").WithDetailsOD("task_id", taskID)
}

// CodeInvalidData：数据不是字节时的错误码。Put 的签名把 data 定成 []byte，调用方犯不了这个错，
// 码只是留在错误码清单里。

var (
	// hex64Re：64 位十六进制，整串匹配。
	hex64Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	// refRe：ref 的唯一合法形态——<uuid 前 2 位>/<uuid>/artifact.bin。
	refRe = regexp.MustCompile(`^([0-9a-f]{2})/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/artifact\.bin$`)
)

// 文件系统动作：单测换掉它们来模拟中途失败。
var (
	renameFile = os.Rename
	fsyncFile  = (*os.File).Sync
)

// StoredArtifact：落盘结果——引用 / 摘要 / 大小。
type StoredArtifact struct {
	Ref    string
	SHA256 string
	Size   int
}

// ArtifactStore：本地产物存储。Root 取自配置的 artifact_dir；构造时不创建任何目录。
// MaxBytes 是单个产物的上限，JobLogMaxBytes 是单个作业日志的上限（joblog.go）。
type ArtifactStore struct {
	Root           string
	MaxBytes       int64
	JobLogMaxBytes int64
}

// NewArtifactStore：两个上限都取缺省。
func NewArtifactStore(root string) (*ArtifactStore, error) {
	return NewArtifactStoreWithLimits(root, DefaultMaxBytes, DefaultJobLogMaxBytes)
}

// NewArtifactStoreWithLimit：自定义单个产物上限；作业日志上限取缺省。
func NewArtifactStoreWithLimit(root string, maxBytes int64) (*ArtifactStore, error) {
	return NewArtifactStoreWithLimits(root, maxBytes, DefaultJobLogMaxBytes)
}

// NewArtifactStoreWithLimits：自定义两个上限（单个产物 / 单个作业日志）。
func NewArtifactStoreWithLimits(root string, maxBytes, jobLogMaxBytes int64) (*ArtifactStore, error) {
	resolved, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}
	return &ArtifactStore{Root: resolved, MaxBytes: maxBytes, JobLogMaxBytes: jobLogMaxBytes}, nil
}

// canonicalTaskID：task_id → 规范的小写 UUID 文本。不是 UUID 就拒：它会变成目录名。
func canonicalTaskID(taskID any) (string, error) {
	return canonicalTaskIDCode(taskID, CodeInvalidTaskID)
}

// RefFor：某个任务的产物引用（相对路径）。Put 返回的就是它。
func RefFor(taskID any) (string, error) {
	tid, err := canonicalTaskID(taskID)
	if err != nil {
		return "", err
	}
	return tid[:2] + "/" + tid + "/" + ArtifactName, nil
}

// pyStrOf：拼文案用的文本形式——list / dict 给的是 repr 形状（"['x', 'x']"）；共享的 py.Str 对这两类给的是
// JSON 形状（那边服务表达式求值），不能直接拿来拼文案。dict 的键按排序输出。
func pyStrOf(v any) string {
	switch v.(type) {
	case []any, map[string]any:
		return py.Repr(v)
	}
	return py.Str(v)
}

// invalidRef：PathFor 的拒绝理由——文案带 ref 的文本形式前 200 个字符的 repr。
func invalidRef(ref any) *domain.Error {
	return domain.Validation(fmt.Sprintf("非法的产物引用: %s", py.ReprStr(py.Trunc(pyStrOf(ref), 200)))).WithCode(CodeInvalidRef)
}

// PathFor：ref → 绝对路径。只接受约定形态；各片段取自正则分组，不是从 ref 里切出来的。
func (s *ArtifactStore) PathFor(ref any) (string, error) {
	text, isStr := ref.(string)
	m := refRe.FindStringSubmatch(text)
	if !isStr || m == nil || !strings.HasPrefix(m[2], m[1]) {
		return "", invalidRef(ref)
	}
	return filepath.Join(s.Root, m[1], m[2], ArtifactName), nil
}

func tooLarge(size, maxBytes int64) *domain.Error {
	return domain.Validation(fmt.Sprintf("产物 %d 字节超过上限 %d", size, maxBytes)).WithCode(CodeTooLarge)
}

// Put：落盘一个任务的产物，返回引用 / 摘要 / 大小。
//
// declaredSHA256 是工位上报时声称的摘要（X-Ohpcd-Sha256）。给了就必须和实际字节一致——
// 否则 Validation，且在碰磁盘之前就拒绝。
func (s *ArtifactStore) Put(taskID any, data []byte, declaredSHA256 *string) (StoredArtifact, error) {
	if int64(len(data)) > s.MaxBytes {
		return StoredArtifact{}, tooLarge(int64(len(data)), s.MaxBytes)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if declaredSHA256 != nil {
		declared := strings.ToLower(py.Strip(*declaredSHA256))
		if !hex64Re.MatchString(declared) {
			return StoredArtifact{}, domain.Validation("declared_sha256 必须是 64 位十六进制").WithCode(CodeInvalidSHA256)
		}
		if declared != digest {
			return StoredArtifact{}, domain.Validation("产物摘要与上报的 X-Ohpcd-Sha256 不符").WithCode(CodeSHA256Mismatch).
				WithDetails(map[string]any{"declared": declared, "actual": digest})
		}
	}

	ref, err := RefFor(taskID)
	if err != nil {
		return StoredArtifact{}, err
	}
	target, err := s.PathFor(ref)
	if err != nil {
		return StoredArtifact{}, err
	}
	dir := filepath.Dir(target)
	// 建目录（含父目录，已存在不算错）：mode 0o777，受进程 umask 约束
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return StoredArtifact{}, err
	}
	// 临时文件必须与目标同目录：rename 只在同一条挂载上才是原子的
	suffix, err := tmpSuffix()
	if err != nil {
		return StoredArtifact{}, err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.%d.%s.tmp", ArtifactName, os.Getpid(), suffix))
	if err := writeTemp(tmp, data); err != nil {
		s.cleanupFailed(tmp, dir)
		return StoredArtifact{}, err
	}
	if err := renameFile(tmp, target); err != nil {
		s.cleanupFailed(tmp, dir)
		return StoredArtifact{}, err
	}
	if err := fsyncDir(dir); err != nil {
		return StoredArtifact{}, err
	}
	return StoredArtifact{Ref: ref, SHA256: digest, Size: len(data)}, nil
}

// cleanupFailed：中途失败——清掉临时文件，本轮新建的空目录顺手撤掉。
func (s *ArtifactStore) cleanupFailed(tmp, dir string) {
	_ = os.Remove(tmp)
	pruneEmptyDir(dir)
}

// tmpSuffix：随机 uuid4 的前 8 位十六进制。
func tmpSuffix() (string, error) {
	id, err := control.NewUUID4()
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(id.String(), "-", "")[:8], nil
}

// writeTemp：写临时文件并 fsync，写完关闭。打开时带 O_EXCL——名字带着 pid 与随机后缀，撞名只可能是异常情况，
// 宁可直接失败也不覆盖别人的临时文件。
func writeTemp(tmp string, data []byte) error {
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := fsyncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// pruneEmptyDir：本轮新建的空目录顺手撤掉；非空（里面还有旧产物或别人的临时文件）就不管。
func pruneEmptyDir(dir string) {
	_ = os.Remove(dir)
}

// fsyncDir：POSIX 上把目录项刷盘，改名在崩溃后仍然可见；Windows 打不开目录，跳过。
// fsync 本身失败无从补救（文件系统不支持），也不该因此让上传失败；目录打不开则原样向上抛。
func fsyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Sync()
	return nil
}

// Get：按引用取回全部字节。文件不存在报 NotFound；ref 非法报 Validation。
func (s *ArtifactStore) Get(ref string) ([]byte, error) {
	path, err := s.PathFor(ref)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if !isENOENT(err) {
			return nil, err
		}
		return nil, domain.NotFound(fmt.Sprintf("artifact not found: %s", ref)).WithCode(CodeNotFound)
	}
	if info.Size() > s.MaxBytes {
		return nil, tooLarge(info.Size(), s.MaxBytes)
	}
	return os.ReadFile(path)
}

// ArtifactDigest：流式读过一份产物得到的大小与摘要。
type ArtifactDigest struct {
	Size   int64
	SHA256 string
}

// Digest：按引用把产物流式读一遍，边读边算大小与 SHA-256，内容不留在内存里（验收规则只看大小与摘要）。
// 错误与 Get 相同：文件不存在 NotFound；ref 非法 Validation；超过上限 TooLarge。
// 上限在读取的过程中计数——stat 之后文件被换大，也只多读一个字节就停。
func (s *ArtifactStore) Digest(ref string) (ArtifactDigest, error) {
	path, err := s.PathFor(ref)
	if err != nil {
		return ArtifactDigest{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		if !isENOENT(err) {
			return ArtifactDigest{}, err
		}
		return ArtifactDigest{}, domain.NotFound(fmt.Sprintf("artifact not found: %s", ref)).WithCode(CodeNotFound)
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, s.MaxBytes+1))
	if err != nil {
		return ArtifactDigest{}, err
	}
	if n > s.MaxBytes {
		return ArtifactDigest{}, tooLarge(n, s.MaxBytes)
	}
	return ArtifactDigest{Size: n, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

// RemoveArtifact：删掉一份产物，返回它原来占的字节数（产物保留期到了由周期循环调用）。
// 只删 ref 指向的那一个文件——同一个任务目录里的作业日志由作业日志自己的保留期管。文件已经不在了
// 返回 (0, nil)：对清理来说结果一样。ref 非法报 Validation。
func (s *ArtifactStore) RemoveArtifact(ref string) (int64, error) {
	path, err := s.PathFor(ref)
	if err != nil {
		return 0, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if isENOENT(err) {
			return 0, nil
		}
		return 0, err
	}
	if err = os.Remove(path); err != nil {
		if isENOENT(err) {
			return 0, nil
		}
		return 0, err
	}
	return info.Size(), nil
}

// Exists：引用指向的是不是一个存在的普通文件。ref 非法报 Validation。
func (s *ArtifactStore) Exists(ref string) (bool, error) {
	path, err := s.PathFor(ref)
	if err != nil {
		return false, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if statIgnored(err) {
			return false, nil
		}
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

// isENOENT：只有「找不到文件」才按文件已不在处理。Linux 上是 ENOENT——路径中间有一段是文件
// （ENOTDIR）、符号链接成环（ELOOP）都不算，照旧向上抛；Windows 上 Go 把「找不到文件 / 路径」归成 ErrNotExist。
func isENOENT(err error) bool {
	if runtime.GOOS == "windows" {
		return errors.Is(err, fs.ErrNotExist)
	}
	return errors.Is(err, syscall.ENOENT)
}

// statIgnored：Exists 当作「不是普通文件」的那几种 stat 失败（ENOENT / ENOTDIR / EBADF / ELOOP），其余照旧向上抛。
func statIgnored(err error) bool {
	if runtime.GOOS == "windows" {
		return errors.Is(err, fs.ErrNotExist)
	}
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.EBADF) || errors.Is(err, syscall.ELOOP)
}

// resolveRoot：解析产物目录——~ 换成家目录，相对路径按当前目录补全，
// 已经存在的各段按符号链接的实际指向解开，还不存在的尾巴原样保留。
func resolveRoot(root string) (string, error) {
	expanded, err := expandUser(root)
	if err != nil {
		return "", err
	}
	return pyRealpath(expanded)
}

// expandUser：认 ~ 与 ~/… 两种写法，换成家目录。~user 要查用户表，这里不支持，报错。
func expandUser(p string) (string, error) {
	if !strings.HasPrefix(p, "~") {
		return p, nil
	}
	if p != "~" && !strings.HasPrefix(p[1:], "/") && !(os.PathSeparator == '\\' && strings.HasPrefix(p[1:], `\`)) {
		return "", fmt.Errorf("产物目录 %s：不支持 ~user 的写法", py.ReprStr(p))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("产物目录 %s：确定不了家目录：%w", py.ReprStr(p), err)
	}
	return filepath.Join(home, p[1:]), nil
}

// pyRealpath：解析路径上的符号链接；不存在的尾巴原样保留，符号链接成环报错。
//
// 不用 filepath.Abs + filepath.EvalSymlinks 的原因有两条：EvalSymlinks 对不存在的路径直接报错
// （这里要尾巴原样保留）；Abs 会先做词法清理，.. 就作用在符号链接之前了——这里要先跟完
// 符号链接再算 ..（link/../c 得到 link 实际所指目录的 c，不是当前目录的 c）。最后还对结果 stat 一次，
// 专门把符号链接成环翻成异常。
func pyRealpath(p string) (string, error) {
	sep := string(os.PathSeparator)
	resolved, ok, err := joinRealPath("", filepath.FromSlash(p), newSymlinkCache())
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(resolved) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		resolved = wd + sep + resolved
	}
	resolved = filepath.Clean(resolved)
	if !ok {
		if _, err := os.Stat(resolved); errors.Is(err, syscall.ELOOP) {
			return "", fmt.Errorf("产物目录解析时遇到符号链接环：%s", resolved)
		}
	}
	return resolved, nil
}

// symlinkCache：解析符号链接时的缓存——每条链接路径记它解析的结果（done）；还在解析中的记在
// pending 里，同一条链接路径在解析途中再次出现就是成环。
type symlinkCache struct {
	done    map[string]string
	pending map[string]bool
}

func newSymlinkCache() *symlinkCache {
	return &symlinkCache{done: map[string]string{}, pending: map[string]bool{}}
}

// joinRealPath：逐段解析符号链接。path 是已经解析好的前缀，rest 是还没看的段；
// 第二个返回值是「有没有遇到成环」。
func joinRealPath(path, rest string, seen *symlinkCache) (string, bool, error) {
	sep := string(os.PathSeparator)
	if filepath.IsAbs(rest) {
		vol := filepath.VolumeName(rest)
		path = vol + sep
		rest = rest[len(vol)+1:]
	}
	parts := strings.Split(rest, sep)
	for i, name := range parts {
		switch name {
		case "", ".":
			continue
		case "..":
			switch {
			case path != "":
				parent, last := pySplit(path, sep)
				path = parent
				if last == ".." {
					path = pyJoin(sep, path, "..", "..")
				}
			default:
				path = ".."
			}
			continue
		}
		restAfter := strings.Join(parts[i+1:], sep)
		newPath := pyJoin(sep, path, name)
		info, err := os.Lstat(newPath)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			// 非严格模式：lstat 失败（不存在 / 中间一段是普通文件 / 没权限）一律当普通段接上
			path = newPath
			continue
		}
		if target, known := seen.done[newPath]; known {
			path = target
			continue
		}
		if seen.pending[newPath] {
			// 成环：已经解析的部分 + 余下的段原样返回，由调用方决定报不报
			return pyJoin(sep, newPath, restAfter), false, nil
		}
		seen.pending[newPath] = true
		target, err := os.Readlink(newPath)
		if err != nil {
			return "", false, err
		}
		var ok bool
		path, ok, err = joinRealPath(path, target, seen)
		if err != nil {
			return "", false, err
		}
		if !ok {
			return pyJoin(sep, path, restAfter), false, nil
		}
		delete(seen.pending, newPath)
		seen.done[newPath] = path
	}
	return path, true, nil
}

// pySplit：posixpath.split——在最后一个分隔符处切开；head 全是分隔符时原样保留（根目录）。
func pySplit(path, sep string) (head, tail string) {
	i := strings.LastIndex(path, sep) + 1
	head, tail = path[:i], path[i:]
	if strings.Trim(head, sep) != "" {
		head = strings.TrimRight(head, sep)
	}
	return head, tail
}

// pyJoin：posixpath.join——不做任何清理，原样用分隔符接起来（后面的元素是绝对路径时取代前面）。
func pyJoin(sep string, elems ...string) string {
	res := ""
	for _, p := range elems {
		switch {
		case strings.HasPrefix(p, sep):
			res = p
		case res == "" || strings.HasSuffix(res, sep):
			res += p
		default:
			res += sep + p
		}
	}
	return res
}
