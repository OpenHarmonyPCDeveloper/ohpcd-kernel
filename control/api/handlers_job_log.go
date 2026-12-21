package api

// 作业日志应答的组装：日志所属的任务已经定位到之后，核对分段参数、开文件、数行数、取要返回的那一段、拼成流式应答。

import (
	"context"
	"io"
	"os"
	"strconv"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// logMediaType：LOG_MEDIA_TYPE——作业日志（工位上传的 ndjson）的 Content-Type。
const logMediaType = "application/x-ndjson"

// JobLogResponse：日志所属的任务已经定位到之后的几步——核对分段参数、开文件、数行数、取要返回的那一段、拼成流式应答。
// 登录后的那条（CI 登记的 getJobLog）与匿名只读的那条（getPublicJobLog，见 handlers_ci_portal.go）共用；可见范围的判定在各自
// 调用它之前做完了。defaultLines / defaultBytes：三个分段参数都不带时返回「最后这么多行、至多这么多字节」。
func (h *Handlers) JobLogResponse(ctx context.Context, req *Request, taskID string, defaultLines, defaultBytes int64) (any, error) {
	// 分段参数先于开文件核对：参数说不通（tail 与 offset / limit 同时给、超出 64 位范围）时不读任何东西
	var offset, limit, tail *int64
	for _, p := range []struct {
		name string
		to   **int64
	}{{"offset", &offset}, {"limit", &limit}, {"tail", &tail}} {
		value, err := qOptInt(req, p.name)
		if err != nil {
			return nil, err
		}
		*p.to = value
	}
	if tail != nil && (offset != nil || limit != nil) {
		return nil, &ValidationError{Errors: []map[string]any{
			IssueAt("value_error", []any{"query", "tail"}, "tail 不能与 offset、limit 同时给"),
		}}
	}
	// 开文件、数行数、读尾部判断截断标记都是同步 IO；文件句柄随后交给流式应答
	store, err := storage.NewArtifactStore(h.Svc.ArtifactDir)
	if err != nil {
		return nil, StorageError("日志存储不可用：", err, taskID)
	}
	opened, err := store.OpenJobLog(taskID)
	if err != nil {
		if de, ok := domain.AsError(err); ok {
			return nil, de
		}
		return nil, StorageError("日志存储不可用：", err, taskID)
	}
	if opened == nil {
		return nil, domain.NotFound("job log not found").WithCode("log_not_found")
	}
	file := opened.File
	handedOff := false
	defer func() {
		if !handedOff {
			_ = file.Close()
		}
	}()
	index, err := storage.IndexJobLog(file, opened.Size)
	if err != nil {
		return nil, StorageError("读日志失败：", err, taskID)
	}
	window, err := jobLogWindow(file, index, offset, limit, tail, defaultLines, defaultBytes)
	if err != nil {
		return nil, StorageError("读日志失败：", err, taskID)
	}
	size := strconv.FormatInt(opened.Size, 10)
	uploadTruncated := "0"
	if opened.Truncated {
		uploadTruncated = "1"
	}
	more := "0"
	if window.StartLine > 0 || window.EndLine < index.Lines {
		more = "1"
	}
	handedOff = true
	return &RawResponse{
		mediaType: logMediaType,
		headers: [][2]string{
			{"Content-Length", strconv.FormatInt(window.End-window.Start, 10)},
			{"X-Ohpcd-Log-Bytes", size},
			{"X-Ohpcd-Log-Truncated", uploadTruncated},
			{"X-Ohpcd-Log-Offset", strconv.FormatInt(window.StartLine, 10)},
			{"X-Ohpcd-Log-Returned", strconv.FormatInt(window.Lines(), 10)},
			{"X-Ohpcd-Log-Total-Lines", strconv.FormatInt(index.Lines, 10)},
			{"X-Ohpcd-Log-More", more},
			// 日志来自不可信的作业代码：不让浏览器缓存，也不让它嗅探成别的类型
			{"Cache-Control", "no-store"},
			{"X-Content-Type-Options", "nosniff"},
		},
		gzipable: true,
		// 只读要返回的那一段，分块读、边读边发：几十 MiB 的日志也不整个读进内存
		body: func(w io.Writer) error {
			defer file.Close()
			return index.WriteTo(file, window, w)
		},
	}, nil
}

// qOptInt：可选的整数查询参数（路由表里登记成 OptInt 的那些）→ 指针；没给是 nil。
//
// 超出 64 位范围的整数（如一长串 9）能过请求管线的校验（管线按 pydantic 的规矩，整数不分大小）；
// Go 这边装不下，按「参数不合法」回 422（同管线对不是整数的回答）。
func qOptInt(req *Request, name string) (*int64, error) {
	v := req.Query[name]
	if v == nil {
		return nil, nil
	}
	n, err := py.Int(v)
	if err != nil {
		return nil, &ValidationError{Errors: []map[string]any{
			IssueAt("int_parsing_size", []any{"query", name}, "超出 64 位整数范围"),
		}}
	}
	return &n, nil
}

// jobLogWindow：按 offset / tail / limit 算出要返回的行区间（三个都不给时是缺省的「最后一段」：最后 defaultLines 行、
// 至多 defaultBytes 字节，见 getJobLog）。
func jobLogWindow(file *os.File, index *storage.JobLogIndex, offset, limit, tail *int64, defaultLines, defaultBytes int64) (storage.JobLogWindow, error) {
	switch {
	case tail != nil:
		start := index.Lines - *tail
		if start < 0 {
			start = 0
		}
		return index.Locate(file, start, *tail)
	case offset != nil || limit != nil:
		var start int64
		if offset != nil {
			start = *offset
		}
		count := int64(-1)
		if limit != nil {
			count = *limit
		}
		return index.Locate(file, start, count)
	default:
		start := index.Lines - defaultLines
		if start < 0 {
			start = 0
		}
		window, err := index.Locate(file, start, defaultLines)
		if err != nil {
			return window, err
		}
		return index.FitBytes(file, window, defaultBytes)
	}
}
