package storage

// 作业日志（job.log）的存储：每个作业一条 ci.actions 任务，工位把完整日志经 PUT /v1/runners/tasks/{task_id}/logs
// 流式上传，网页经 GET /v1/runs/{run_id}/jobs/{job_id}/log 读。放在同一个任务目录里，与 artifact.bin 各占一个
// 文件位、互不影响（产物槽位放的是结果文件，验收器要核对它的 sha256）。
//
// 不变量（joblog_test.go 逐条覆盖）：
//
//	L1 边写边计数与摘要：超过上限（JobLogMaxBytes）立刻停，磁盘上不留任何东西
//	L2 落位是原子的（同目录临时文件 + 改名）；同一任务重复上传覆盖同一个 job.log，
//	   被拒的上传（超限 / 摘要不符 / 写失败）不动已有的 job.log
//	L3 读取只按 task_id 定位，不接受外部给的路径；文件不在返回 nil
//	L4 保留期清理只删 <root>/<前 2 位>/<task_id>/job.log 这一个位置上的普通文件，
//	   artifact.bin、别的文件名、更深层级、指向别处的符号链接一概不碰
//	L5 任何失败都不留半截文件：写入与收尾的每一步出错都先收拾临时文件再报错——收尾时声明摘要的格式不对
//	   （接口层会先校验，只有直接用写入器才碰得到）也是先收拾再抛

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	// JobLogName：作业日志的文件名。
	JobLogName = "job.log"
	// DefaultJobLogMaxBytes：单个作业日志上限的缺省值（可配 OHPCD_CONTROL_JOB_LOG_MAX_BYTES）。
	DefaultJobLogMaxBytes = 16 * 1024 * 1024
	// JobLogReadChunk：读取时每次读多少字节（接口层流式回给网页）。
	JobLogReadChunk = 64 * 1024
	// JobLogTailBytes：判断「最后一行的 truncated 字段」时最多从文件尾部读多少字节；最后一行比它还长就当没有标记。
	JobLogTailBytes = 256 * 1024
)

// 作业日志的错误码（log_*）。
const (
	CodeLogInvalidTaskID  = "log_invalid_task_id"
	CodeLogTooLarge       = "log_too_large"
	CodeLogInvalidData    = "log_invalid_data"
	CodeLogEmpty          = "log_empty"
	CodeLogInvalidSHA256  = "log_invalid_sha256"
	CodeLogSHA256Mismatch = "log_sha256_mismatch"
)

// CodeLogInvalidData：Python 的 write 对不是 bytes 的块报这个码；Go 的签名把块定成 []byte，调用方犯不了这个错——
// 码留在这里，错误码清单才与 Python 版对得上。

// 文件系统动作与日志口子：单测换掉它们来模拟中途失败 / 核对日志。
// readDirEntries / removeFile 只在保留期清理里用。
var (
	jobLogWarn     = func(msg string, args ...any) { slog.Warn(msg, args...) }
	readDirEntries = os.ReadDir
	removeFile     = os.Remove
)

// StoredJobLog：一份落盘的作业日志——摘要与字节数。
type StoredJobLog struct {
	SHA256 string
	Size   int64
}

// OpenJobLog：已打开的作业日志。File 已定位到文件开头，调用方读完负责关闭。
type OpenJobLog struct {
	File      *os.File
	Size      int64
	Truncated bool
}

// canonicalTaskIDCode：canonicalTaskID 的另一条错误码（作业日志用 log_invalid_task_id）。
func canonicalTaskIDCode(taskID any, code string) (string, error) {
	switch x := taskID.(type) {
	case control.UUID:
		if x.Valid {
			return x.String(), nil
		}
		taskID = nil // SQL NULL 与 Python 的 None 同样处理
	case string:
		if id, err := control.ParseUUID(x); err == nil {
			return id.String(), nil
		}
	}
	return "", domain.Validation(fmt.Sprintf("task_id 必须是 UUID，得到 %s", py.Repr(taskID))).WithCode(code)
}

// DeclaredDigest：declared_digest——X-Ohpcd-Sha256 的规范形态（去首尾空白、小写）；格式不是 64 位十六进制 →
// 422 log_invalid_sha256。nil → 空串。
func DeclaredDigest(declaredSHA256 *string) (string, error) {
	if declaredSHA256 == nil {
		return "", nil
	}
	declared := py.Lower(py.Strip(*declaredSHA256))
	if !hex64Re.MatchString(declared) {
		return "", domain.Validation("declared_sha256 必须是 64 位十六进制").WithCode(CodeLogInvalidSHA256)
	}
	return declared, nil
}

// jobLogTooLarge：JobLogTooLarge——413 log_too_large，details 带上限。
func jobLogTooLarge(message string, limit int64) *domain.Error {
	return domain.NewError(413, CodeLogTooLarge, message).WithDetailsOD("limit", limit)
}

// JobLogPath：job_log_path——某个任务的作业日志的绝对路径：<root>/<前 2 位>/<task_id>/job.log。
// task_id 不是 UUID → 拒（它会变成目录名）。
func (s *ArtifactStore) JobLogPath(taskID any) (string, error) {
	tid, err := canonicalTaskIDCode(taskID, CodeLogInvalidTaskID)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.Root, tid[:2], tid, JobLogName), nil
}

// JobLogWriter：job_log_writer——一份作业日志的流式写入。Write 边写边计数、算摘要，Finish 才原子改名落位。
// 出错（超限、摘要不符、写盘失败）时自己收拾干净：临时文件删掉、目录里原有的 job.log 不动。
// task_id 不是 UUID 在这里就拒（422 log_invalid_task_id）。
func (s *ArtifactStore) JobLogWriter(taskID any) (*JobLogWriter, error) {
	target, err := s.JobLogPath(taskID)
	if err != nil {
		return nil, err
	}
	return &JobLogWriter{target: target, maxBytes: s.JobLogMaxBytes, hash: sha256.New()}, nil
}

// PutJobLog：put_job_log——把若干块字节写成某个任务的作业日志（同步版，一次给齐；上传接口用的是 JobLogWriter
// 的流式写法）。返回摘要与字节数。空块忽略；一块都没有 → 422 log_empty，不落空文件。
func (s *ArtifactStore) PutJobLog(taskID any, chunks [][]byte, declaredSHA256 *string) (StoredJobLog, error) {
	w, err := s.JobLogWriter(taskID)
	if err != nil {
		return StoredJobLog{}, err
	}
	for _, chunk := range chunks {
		if err := w.Write(chunk); err != nil {
			w.Abort()
			return StoredJobLog{}, err
		}
	}
	stored, err := w.Finish(declaredSHA256)
	if err != nil {
		w.Abort()
		return StoredJobLog{}, err
	}
	return stored, nil
}

// OpenJobLog：open_job_log——打开某个任务的作业日志；文件不在 → nil, nil。
//
// 字节数取自已打开的句柄，截断标记读的是同一个句柄——读的过程中文件被重复上传覆盖也不受影响
// （改名替换的是目录项，旧句柄仍指向原来的那份）。task_id 不是 UUID → 422 log_invalid_task_id。
func (s *ArtifactStore) OpenJobLog(taskID any) (*OpenJobLog, error) {
	path, err := s.JobLogPath(taskID)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		if isENOENT(err) {
			return nil, nil
		}
		return nil, err
	}
	st, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if st.IsDir() {
		// 目录占着 job.log 的位置：打开这一步就按错误拒掉。Linux 上 Go 也能打开目录、
		// 到读尾部才报 EISDIR；Windows 上目录的大小是 0，会一路当成空日志走到底——这里提前按 EISDIR 拒掉
		_ = file.Close()
		return nil, &fs.PathError{Op: "read", Path: path, Err: syscall.EISDIR}
	}
	truncated, err := tailTruncated(file, st.Size())
	if err == nil {
		_, err = file.Seek(0, 0)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return &OpenJobLog{File: file, Size: st.Size(), Truncated: truncated}, nil
}

// PruneJobLogStats：一轮清理的统计。
type PruneJobLogStats struct {
	Deleted int
	Failed  int
}

// Dict：按 Python 字典的键序转成有序对象。
func (p PruneJobLogStats) Dict() *py.OD {
	return py.NewOD("deleted", p.Deleted, "failed", p.Failed)
}

// PruneJobLogs：prune_job_logs——删掉修改时间早于 before（epoch 秒）的 job.log。
//
// 只动 <root>/<前 2 位>/<task_id>/job.log 这一个位置上的普通文件（L4）。根目录不在就是没有东西可删；
// 单个文件 / 单个目录出问题只计数并记日志，不中断，也不抛。
func (s *ArtifactStore) PruneJobLogs(before float64) PruneJobLogStats {
	return PruneJobLogsAt(s.Root, before)
}

// PruneJobLogsAt：模块级的 prune_job_logs——在产物目录 root 下清理（周期循环按保留期调用）。
func PruneJobLogsAt(root string, before float64) PruneJobLogStats {
	out := PruneJobLogStats{}
	buckets, err := readDirEntries(root)
	if err != nil {
		if isENOENT(err) {
			return out
		}
		jobLogWarn("作业日志清理：打不开产物目录", "root", root, "err", err)
		out.Failed = 1
		return out
	}
	for _, bucket := range buckets {
		if !isRealDir(bucket) {
			continue
		}
		dir := filepath.Join(root, bucket.Name())
		taskDirs, err := readDirEntries(dir)
		if err != nil {
			jobLogWarn("作业日志清理：打不开目录", "dir", dir, "err", err)
			out.Failed++
			continue
		}
		for _, taskDir := range taskDirs {
			if !isRealDir(taskDir) {
				continue
			}
			switch unlinkIfOld(filepath.Join(dir, taskDir.Name(), JobLogName), before) {
			case "deleted":
				out.Deleted++
			case "failed":
				out.Failed++
			}
		}
	}
	return out
}

// isRealDir：_is_real_dir——只认真实的子目录：符号链接指向的目录不进（否则清理会跟到产物目录外面去）。
func isRealDir(entry fs.DirEntry) bool {
	return entry.Type()&fs.ModeSymlink == 0 && entry.IsDir()
}

// unlinkIfOld：_unlink_if_old——path 是修改时间早于 before 的普通文件就删掉。返回 deleted / kept / failed / missing。
func unlinkIfOld(path string, before float64) string {
	info, err := os.Lstat(path)
	if err != nil {
		if isENOENT(err) {
			return "missing"
		}
		jobLogWarn("作业日志清理：读不到", "path", path, "err", err)
		return "failed"
	}
	// 不是普通文件（符号链接、目录等）一概不碰；修改时间恰好等于边界不算过期（早于才算）
	if !info.Mode().IsRegular() || mtimeOf(info) >= before {
		return "kept"
	}
	if err := removeFile(path); err != nil {
		if isENOENT(err) {
			return "missing" // 读取之后已经被别的进程清掉
		}
		jobLogWarn("作业日志清理：删不掉", "path", path, "err", err)
		return "failed"
	}
	return "deleted"
}

// mtimeOf：文件的修改时间——秒 + 纳秒 / 1e9。
func mtimeOf(info fs.FileInfo) float64 {
	t := info.ModTime()
	return float64(t.Unix()) + float64(t.Nanosecond())/1e9
}

// JobLogWriter：一份作业日志的流式写入（见 ArtifactStore.JobLogWriter）。
type JobLogWriter struct {
	target   string
	maxBytes int64
	hash     hash.Hash
	size     int64
	file     *os.File
	tmp      string
}

// Size：已收到的字节数。
func (w *JobLogWriter) Size() int64 { return w.size }

// Path：落位后的绝对路径（<root>/<前 2 位>/<task_id>/job.log）。
func (w *JobLogWriter) Path() string { return w.target }

// Write：追加一块字节。任何失败（超限、写盘出错）都先收拾干净再返回错误；空块忽略。
// 超限 → 413 log_too_large，超限的那一块不计入，临时文件也删掉。
func (w *JobLogWriter) Write(chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	if err := w.writeChunk(chunk); err != nil {
		w.Abort()
		return err
	}
	return nil
}

// writeChunk：write() 的正文（块非空）：先判上限，再建目录与临时文件，写入，最后才计数与摘要。
func (w *JobLogWriter) writeChunk(chunk []byte) error {
	if w.size+int64(len(chunk)) > w.maxBytes {
		return jobLogTooLarge(fmt.Sprintf("作业日志超过上限 %d 字节", w.maxBytes), w.maxBytes)
	}
	if w.file == nil {
		// 第一个字节到了才建目录：被拒的上传（超限 / 空）连目录都不留
		dir := filepath.Dir(w.target)
		// pathlib 的 mkdir(parents=True, exist_ok=True)：缺省 mode 0o777，受进程 umask 约束
		if err := os.MkdirAll(dir, 0o777); err != nil {
			return err
		}
		suffix, err := tmpSuffix()
		if err != nil {
			return err
		}
		// 临时文件必须与目标同目录：改名只在同一条挂载上才是原子的
		w.tmp = filepath.Join(dir, fmt.Sprintf(".%s.%d.%s.tmp", JobLogName, os.Getpid(), suffix))
		// 打开临时文件时带 O_EXCL（同 writeTemp 的理由）
		if w.file, err = os.OpenFile(w.tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666); err != nil {
			return err
		}
	}
	if _, err := w.file.Write(chunk); err != nil {
		return err
	}
	w.hash.Write(chunk)
	w.size += int64(len(chunk))
	return nil
}

// Finish：收尾——核对声明的摘要、刷盘、原子改名到 job.log。返回摘要与字节数。
//
// 声明的摘要与实际不符 → 422 log_sha256_mismatch（已有的 job.log 不动）；一个字节都没写 → 422 log_empty，
// 不落空文件（空日志对读取方等于「没有日志」）。声明摘要的格式不对 → 422 log_invalid_sha256。
// 任何失败都不留半截文件（L5）：先收拾临时文件再报错。
func (w *JobLogWriter) Finish(declaredSHA256 *string) (StoredJobLog, error) {
	declared, err := DeclaredDigest(declaredSHA256)
	if err != nil {
		// 声明的摘要格式不对也要先收拾临时文件再抛（任何失败都不留半截文件）
		w.Abort()
		return StoredJobLog{}, err
	}
	digest := hex.EncodeToString(w.hash.Sum(nil))
	if declared != "" && declared != digest {
		w.Abort()
		return StoredJobLog{}, domain.Validation("日志摘要与上报的 X-Ohpcd-Sha256 不符").WithCode(CodeLogSHA256Mismatch).
			WithDetailsOD("declared", declared, "actual", digest)
	}
	if w.file == nil {
		w.Abort()
		return StoredJobLog{}, domain.Validation("日志为空").WithCode(CodeLogEmpty)
	}
	// open(tmp, "wb") 写完 flush + os.fsync + 关闭，再 os.replace
	if err := fsyncFile(w.file); err != nil {
		w.Abort()
		return StoredJobLog{}, err
	}
	if err := w.file.Close(); err != nil {
		w.Abort()
		return StoredJobLog{}, err
	}
	if err := renameFile(w.tmp, w.target); err != nil {
		w.Abort()
		return StoredJobLog{}, err
	}
	_ = fsyncDir(filepath.Dir(w.target))
	w.file, w.tmp = nil, ""
	return StoredJobLog{SHA256: digest, Size: w.size}, nil
}

// Abort：放弃这次写入：关掉并删掉临时文件。已经落位的 job.log 不动。可以重复调用。
func (w *JobLogWriter) Abort() {
	file, tmp := w.file, w.tmp
	w.file, w.tmp = nil, ""
	if file != nil {
		_ = file.Close()
	}
	if tmp != "" {
		if err := os.Remove(tmp); err != nil {
			jobLogWarn("作业日志：临时文件删不掉", "path", tmp, "err", err)
		}
		pruneEmptyDir(filepath.Dir(tmp))
	}
}

// tailTruncated：_tail_truncated——日志最后一行（ndjson）的 truncated 字段是不是 true。
//
// 只读文件尾部一小段，不把整个文件读进内存。最后一行不是 JSON 对象、没有这个字段、或长到读的窗口里装不下，
// 都按「没有截断」回答。
func tailTruncated(file *os.File, size int64) (bool, error) {
	if size <= 0 {
		return false, nil
	}
	start := max(int64(0), size-JobLogTailBytes)
	tail := make([]byte, size-start)
	if _, err := file.ReadAt(tail, start); err != nil {
		return false, err
	}
	lines := bytes.Split(tail, []byte("\n"))
	if bytes.HasSuffix(tail, []byte("\n")) {
		lines = lines[:len(lines)-1] // 文件以换行结尾：最后一段是空串，不算一行
	}
	if start > 0 && len(lines) <= 1 {
		return false, nil // 窗口里没有完整的行：最后一行比窗口还长
	}
	last := bytes.Trim(lines[len(lines)-1], " \t\n\r\v\f") // bytes.strip() 只去 ASCII 空白
	if len(last) == 0 {
		return false, nil
	}
	doc, err := py.DecodeJSONOrdered(last) // 与 json.loads(bytes) 同规矩（含编码探测）
	if err != nil {
		return false, nil
	}
	od, ok := doc.(*py.OD)
	if !ok {
		return false, nil
	}
	value, _ := od.Get("truncated")
	return value == true, nil
}
