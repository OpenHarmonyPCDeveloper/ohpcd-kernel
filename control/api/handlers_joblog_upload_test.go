package api

// 作业日志上传这一条接口（不连库）：工位上传 PUT /v1/runners/tasks/{task_id}/logs。
//
// 鉴权里要查库的部分（工位令牌、带 fencing 的进度上报）在这里用桩替掉（处理器的两个测试口子）；落盘本身是真的
// （临时目录）。真流程的连库测试在持续集成功能包里（ohpcd-ci 仓库的 build_records_pgtest_test.go）。
// 鉴权依赖本身（没带令牌 401、缺 fencing 头 422）走真的 Server，不连库就能回答。
// 读取那一条接口归持续集成功能包，它的测试在 ohpcd-ci 仓库里（handlers_joblog_test.go）。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	jlTask   = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"
	jlWorker = "0b1c2d3e-4f50-4a6b-8c7d-8e9f0a1b2c3d"
	// jlLogRel：日志落在产物目录里的位置
	jlLogRel = "3f/" + jlTask + "/job.log"
)

// jlWorkerToken：工位令牌的占位值（单元测试用，不是凭证；上面的桩只验请求头的规格）。
var jlWorkerToken = "w" + strings.Repeat("w", 47)

var jlLog = []byte(`{"step": 1, "text": "hello"}` + "\n" + `{"step": 1, "state": "success"}` + "\n")

func jlSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// jlReport：一次带 fencing 的进度上报（桩记下的实参）。
type jlReport struct {
	taskID, workerID string
	fencing          int64
	progress         map[string]any
}

// jlEnv：处理器 + 临时产物目录 + 记调用的桩。limit 是单个日志的上限（OHPCD_CONTROL_JOB_LOG_MAX_BYTES）；0 = 用缺省值。
type jlEnv struct {
	t         *testing.T
	srv       *Server
	svc       *Services
	root      string
	reports   []jlReport
	reportErr error // 进度上报这一步要报的错（nil = 成功）
}

// newJL：只挂上传这一条接口的服务端。工位令牌本身要查库：这里只验请求头合不合规格（没有令牌照样 401），
// 合规格就当成那个工位。
func newJL(t *testing.T, limit int) *jlEnv {
	t.Helper()
	root := filepath.Join(t.TempDir(), "artifacts")
	overrides := map[string]string{
		"OHPCD_CONTROL_ADMIN_USERNAMES": "admin",
		"OHPCD_CONTROL_ARTIFACT_DIR":    root,
	}
	if limit > 0 {
		overrides["OHPCD_CONTROL_JOB_LOG_MAX_BYTES"] = strconv.Itoa(limit)
	}
	auth := testAuth(t, overrides)
	e := &jlEnv{t: t, root: root}
	e.svc = &Services{Settings: auth.Settings, ArtifactDir: root}
	h := NewHandlerBase(e.svc)
	h.JobLogTx = func(ctx context.Context, fn func(pgx.Tx) error) error { return fn(nil) }
	h.JobLogReport = func(_ context.Context, _ pgx.Tx, f lease.Fenced, progress map[string]any, _ *string) error {
		e.reports = append(e.reports, jlReport{taskID: f.TaskID, workerID: f.WorkerID, fencing: f.FencingToken, progress: progress})
		return e.reportErr
	}
	e.srv = &Server{
		Auth: auth,
		AuthenticateWorker: func(_ context.Context, authorization *string) (*credential.WorkerIdentity, error) {
			if _, err := BearerToken(authorization, "工位令牌"); err != nil {
				return nil, err
			}
			return &credential.WorkerIdentity{WorkerID: jlWorker, TenantID: "t", JTI: "jti", ExpiresAt: time.Now().Add(time.Hour)}, nil
		},
		Handlers: map[string]Handler{"upload_job_log": h.uploadJobLog},
	}
	return e
}

// jlChunks：「有人迭代才给下一块」的请求体——每次 Read 只给一块，记下给出去过几块（断言接口读没读请求体、
// 读到哪一块）。errAfter 之前的块给完后不报 EOF 而报 err（连接中途断开）。
type jlChunks struct {
	chunks   [][]byte
	seen     int
	errAfter int   // 给完这么多块之后断开（-1 = 不断）
	err      error // 断开时报的错
	closed   bool  // Close 被调用过（出错的分支要把请求体关掉）
}

func (c *jlChunks) Read(p []byte) (int, error) {
	if c.seen >= len(c.chunks) || (c.errAfter >= 0 && c.seen >= c.errAfter) {
		if c.errAfter >= 0 && c.seen >= c.errAfter {
			return 0, c.err
		}
		return 0, io.EOF
	}
	chunk := c.chunks[c.seen]
	c.seen++
	return copy(p, chunk), nil
}

func (c *jlChunks) Close() error {
	c.closed = true
	return nil
}

// jlResp：一次应答——状态、头、正文原文、解出来的信封（不是 JSON 对象时为 nil）。
type jlResp struct {
	status int
	header http.Header
	raw    []byte
	body   *py.OD
}

func (r jlResp) code() string { return gStr(gOptOD(r.body, "error"), "code") }
func (r jlResp) data() *py.OD { return gOptOD(r.body, "data") }
func (r jlResp) text() string { return string(r.raw) }

// jlSend：发一条请求。headers 里带了 content-length 就照声明的发给接口（请求体可以与声明不符）。
func (e *jlEnv) jlSend(method, path string, headers map[string]string, body io.Reader) jlResp {
	e.t.Helper()
	rawPath, rawQuery, _ := strings.Cut(path, "?")
	req := &http.Request{
		Method:     method,
		URL:        &url.URL{Path: rawPath, RawQuery: rawQuery},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		RequestURI: path,
		Host:       "testserver",
		Header:     make(http.Header),
		Body:       http.NoBody,
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if body != nil {
		if rc, ok := body.(io.ReadCloser); ok {
			// 本来就能关的请求体原样交出去（端点关没关，测试里看得见）
			req.Body = rc
		} else {
			req.Body = io.NopCloser(body)
		}
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	r := jlResp{status: rec.Code, header: rec.Header(), raw: rec.Body.Bytes()}
	if v, err := py.DecodeJSONOrdered(r.raw); err == nil {
		r.body, _ = v.(*py.OD)
	}
	return r
}

// jlUpload：工位上传作业日志（原始字节体，像 httpx 那样自动带 Content-Length）。extra 并进请求头
// （X-Ohpcd-Sha256、Content-Length、Content-Type 这些；给了 Content-Length 就以它为准）。
func (e *jlEnv) jlUpload(body []byte, fencing string, extra map[string]string) jlResp {
	e.t.Helper()
	headers := map[string]string{"authorization": "Bearer " + jlWorkerToken, "x-ohpcd-fencing-token": fencing,
		"content-length": strconv.Itoa(len(body))}
	for key, value := range extra {
		headers[key] = value
	}
	return e.jlSend(http.MethodPut, "/v1/runners/tasks/"+jlTask+"/logs", headers, strings.NewReader(string(body)))
}

// jlUploadChunks：分块的请求体，不带 Content-Length（边读边计数）。
func (e *jlEnv) jlUploadChunks(body *jlChunks, fencing string, extra map[string]string) jlResp {
	e.t.Helper()
	headers := map[string]string{"authorization": "Bearer " + jlWorkerToken, "x-ohpcd-fencing-token": fencing}
	for key, value := range extra {
		headers[key] = value
	}
	return e.jlSend(http.MethodPut, "/v1/runners/tasks/"+jlTask+"/logs", headers, body)
}

// jlFiles：产物目录里全部文件的相对路径（POSIX 写法，升序）；目录不在就是空。
func (e *jlEnv) jlFiles() []string {
	e.t.Helper()
	var out []string
	err := filepath.WalkDir(e.root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(e.root, path)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		e.t.Fatalf("遍历 %s：%v", e.root, err)
	}
	slices.Sort(out)
	return out
}

func (e *jlEnv) jlRead(name string) []byte {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(name)))
	if err != nil {
		e.t.Fatalf("读 %s：%v", name, err)
	}
	return data
}

// jlToken：门户 JWT（HS256，密钥是夹具里的 testSecret）。
func jlToken(t *testing.T, username, role string) string {
	t.Helper()
	return makeToken(t, tokenPayload(map[string]any{"sub": "u-" + username, "username": username, "role": role}), testSecret, "HS256")
}

func jlBearer(token string) map[string]string {
	return map[string]string{"authorization": "Bearer " + token}
}

// jlWant：断言应答的信封与一段 JSON 原文相同。
func jlWant(t *testing.T, what string, got *py.OD, want string) {
	t.Helper()
	g, err := py.Dumps(got)
	if err != nil {
		t.Fatalf("%s：Go 的应答编不成 JSON：%v", what, err)
	}
	// 期望值先按应答正文的形态解一遍（对象不看键序、整数是 json.Number），再写出来比较
	expected, err := py.DecodeJSONTextOrdered(want)
	if err != nil {
		t.Fatalf("%s：期望值不是合法 JSON：%v", what, err)
	}
	w, err := py.Dumps(expected)
	if err != nil {
		t.Fatalf("%s：期望值编不成 JSON：%v", what, err)
	}
	if g != w {
		t.Errorf("%s：得到 %s，应为 %s", what, g, w)
	}
}

// jlWantCode：断言应答是「status + error.code」的失败信封。
func jlWantCode(t *testing.T, what string, r jlResp, status int, code string) {
	t.Helper()
	if r.status != status || r.code() != code {
		t.Errorf("%s：得到 %d %s，应为 %d %s", what, r.status, r.raw, status, code)
	}
}

func jlBytes(n int, c byte) []byte { return []byte(strings.Repeat(string(c), n)) }

// ═════════════════════════════════════════════════════════════
// 上传
// ═════════════════════════════════════════════════════════════

func TestJobLogUpload_Success(t *testing.T) {
	e := newJL(t, 0)
	r := e.jlUpload(jlLog, "3", map[string]string{"content-type": "application/x-ndjson", "x-ohpcd-sha256": jlSHA256(jlLog)})
	if r.status != 200 {
		t.Fatalf("上传日志：状态 %d，正文 %s", r.status, r.raw)
	}
	jlWant(t, "上传日志的应答", r.body, `{"ok": true, "data": {"bytes": `+strconv.Itoa(len(jlLog))+`, "sha256": "`+
		jlSHA256(jlLog)+`"}, "error": null}`)
	if got := e.jlFiles(); !slices.Equal(got, []string{jlLogRel}) {
		t.Errorf("产物目录里应只有这一份日志：得到 %v", got)
	}
	if got := e.jlRead(jlLogRel); string(got) != string(jlLog) {
		t.Errorf("落盘的内容不对：%q", got)
	}
	// 先后两次带 fencing 的进度上报：确认仍持有租约，然后记下落盘结果
	want := []jlReport{
		{jlTask, jlWorker, 3, map[string]any{"log": "uploading", "bytes": int64(len(jlLog))}},
		{jlTask, jlWorker, 3, map[string]any{"log": jlLogRel, "bytes": int64(len(jlLog)), "sha256": jlSHA256(jlLog)}},
	}
	if !reflect.DeepEqual(e.reports, want) {
		t.Errorf("两次进度上报应为 %+v，得到 %+v", want, e.reports)
	}
}

func TestJobLogUpload_Overwrites(t *testing.T) {
	e := newJL(t, 0)
	first := e.jlUpload([]byte("v1"), "1", nil)
	second := e.jlUpload([]byte("version two"), "1", nil)
	jlWant(t, "第一次上传的应答", first.data(), `{"bytes": 2, "sha256": "`+jlSHA256([]byte("v1"))+`"}`)
	jlWant(t, "第二次上传的应答", second.data(), `{"bytes": 11, "sha256": "`+jlSHA256([]byte("version two"))+`"}`)
	if got := e.jlFiles(); !slices.Equal(got, []string{jlLogRel}) {
		t.Errorf("重复上传应覆盖同一个文件：得到 %v", got)
	}
	if got := e.jlRead(jlLogRel); string(got) != "version two" {
		t.Errorf("落盘的内容不对：%q", got)
	}
}

func TestJobLogUpload_CountedWhileReading(t *testing.T) {
	e := newJL(t, 0)
	body := &jlChunks{chunks: [][]byte{jlLog[:10], jlLog[10:]}, errAfter: -1}
	r := e.jlUploadChunks(body, "1", nil)
	if r.status != 200 || body.seen != 2 || gInt(t, r.data(), "bytes") != len(jlLog) {
		t.Fatalf("没有 Content-Length 的上传：状态 %d、读了 %d 块、应答 %s", r.status, body.seen, r.raw)
	}
	// 不知道长度就不报字节数
	if len(e.reports) == 0 || !reflect.DeepEqual(e.reports[0].progress, map[string]any{"log": "uploading"}) {
		t.Errorf("前置的那次上报应为 {log: uploading}，得到 %+v", e.reports)
	}
}

func TestJobLogUpload_OversizedByContentLengthIsRejectedWithoutReading(t *testing.T) {
	e := newJL(t, 1024)
	body := &jlChunks{chunks: [][]byte{jlBytes(600, 'x'), jlBytes(600, 'x')}, errAfter: -1}
	r := e.jlUploadChunks(body, "1", map[string]string{"content-length": "1200"})
	jlWantCode(t, "Content-Length 已超限", r, 413, "log_too_large")
	if body.seen != 0 {
		t.Errorf("Content-Length 已超限：一个字节都不读，却读了 %d 块", body.seen)
	}
	if len(e.reports) != 0 {
		t.Errorf("也就不做进度上报、不查库，却上报了 %d 次", len(e.reports))
	}
	if _, err := os.Stat(e.root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("被拒的上传连产物目录都不该建：%v", err)
	}
}

func TestJobLogUpload_OversizedWhileStreaming(t *testing.T) {
	e := newJL(t, 1024)
	body := &jlChunks{chunks: [][]byte{jlBytes(500, 'x'), jlBytes(500, 'x'), jlBytes(500, 'x'), jlBytes(500, 'x')}, errAfter: -1}
	r := e.jlUploadChunks(body, "1", nil)
	jlWantCode(t, "边读边计数超限", r, 413, "log_too_large")
	if body.seen != 3 {
		t.Errorf("超限的那一块读到就停，后面的不再读；读了 %d 块", body.seen)
	}
	if got := e.jlFiles(); len(got) != 0 {
		t.Errorf("临时文件删掉，目录里不留半截日志：得到 %v", got)
	}
	if len(e.reports) != 1 {
		t.Errorf("只做了前置的那一次上报，得到 %d 次", len(e.reports))
	}
}

func TestJobLogUpload_UntrustedContentLengthIsStillCounted(t *testing.T) {
	e := newJL(t, 1024)
	// 声明 10 字节、实际更多：声明值不可信，照样按实际字节数拦
	r := e.jlUpload(jlBytes(1500, 'x'), "1", map[string]string{"content-length": "10"})
	jlWantCode(t, "声明值不可信", r, 413, "log_too_large")
	if _, err := os.Stat(e.root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("被拒的上传连产物目录都不该建：%v", err)
	}
}

func TestJobLogUpload_ShortBodyIsNotStored(t *testing.T) {
	e := newJL(t, 0)
	if r := e.jlUpload([]byte("good"), "1", nil); r.status != 200 {
		t.Fatalf("先传一份日志：状态 %d，正文 %s", r.status, r.raw)
	}
	// 声明的字节数没有传完：半截日志不落盘
	r := e.jlUpload([]byte("cut"), "1", map[string]string{"content-length": "500"})
	jlWantCode(t, "没传完的请求体", r, 400, "log_incomplete")
	if got := e.jlFiles(); !slices.Equal(got, []string{jlLogRel}) || string(e.jlRead(jlLogRel)) != "good" {
		t.Errorf("没传完的日志不该动已有的那份：文件 %v", got)
	}
	// 成功那次两次上报，被拒这次只有前置的那一次
	if len(e.reports) != 3 || !reflect.DeepEqual(e.reports[2].progress, map[string]any{"log": "uploading", "bytes": int64(500)}) {
		t.Errorf("进度上报应为 3 次、最后一次带声明的字节数，得到 %+v", e.reports)
	}
}

func TestJobLogUpload_DisconnectIsNotStored(t *testing.T) {
	for _, c := range []struct {
		name     string
		chunks   [][]byte
		errAfter int
	}{
		{"传到一半断开", [][]byte{[]byte("partial")}, 1},
		{"一个字节都没给就断开", nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newJL(t, 0)
			body := &jlChunks{chunks: c.chunks, errAfter: c.errAfter, err: errors.New("client disconnected")}
			r := e.jlUploadChunks(body, "1", nil)
			jlWantCode(t, "连接中途断开", r, 400, "log_incomplete")
			// 写到一半的临时文件删掉，不落 job.log
			if got := e.jlFiles(); len(got) != 0 {
				t.Errorf("写到一半的临时文件应删掉：得到 %v", got)
			}
			if len(e.reports) != 1 {
				t.Errorf("只做了前置的那一次上报，得到 %d 次", len(e.reports))
			}
		})
	}
}

func TestJobLogUpload_Sha256Mismatch(t *testing.T) {
	e := newJL(t, 0)
	r := e.jlUpload(jlLog, "1", map[string]string{"x-ohpcd-sha256": strings.Repeat("0", 64)})
	jlWantCode(t, "摘要不符", r, 422, "log_sha256_mismatch")
	if got := e.jlFiles(); len(got) != 0 {
		t.Errorf("摘要不符不该落盘：得到 %v", got)
	}
	if len(e.reports) != 1 {
		t.Errorf("只做了前置的那一次上报，得到 %d 次", len(e.reports))
	}
}

func TestJobLogUpload_MalformedSha256IsRejectedBeforeReading(t *testing.T) {
	e := newJL(t, 0)
	body := &jlChunks{chunks: [][]byte{jlLog}, errAfter: -1}
	r := e.jlUploadChunks(body, "1", map[string]string{"x-ohpcd-sha256": "not-hex"})
	jlWantCode(t, "摘要格式不对", r, 422, "log_invalid_sha256")
	if body.seen != 0 || len(e.reports) != 0 {
		t.Errorf("格式不对的摘要在读请求体之前就拒掉：读了 %d 块、上报 %d 次", body.seen, len(e.reports))
	}
}

func TestJobLogUpload_FailedUploadKeepsThePreviousLog(t *testing.T) {
	e := newJL(t, 0)
	e.jlUpload([]byte("good"), "1", nil)
	r := e.jlUpload([]byte("broken"), "1", map[string]string{"x-ohpcd-sha256": jlSHA256([]byte("neither"))})
	if r.status != 422 {
		t.Errorf("摘要不符应是 422，得到 %d %s", r.status, r.raw)
	}
	if got := e.jlFiles(); !slices.Equal(got, []string{jlLogRel}) || string(e.jlRead(jlLogRel)) != "good" {
		t.Errorf("被拒的上传不该动已有的日志：文件 %v", got)
	}
}

func TestJobLogUpload_EmptyBody(t *testing.T) {
	e := newJL(t, 0)
	r := e.jlUpload([]byte{}, "1", nil)
	jlWantCode(t, "空请求体", r, 422, "log_empty")
	if _, err := os.Stat(e.root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("空请求体连产物目录都不该建：%v", err)
	}
}

// 让产物目录落在一个建不了目录的位置，写盘同样失败。
func TestJobLogUpload_StorageFailureIs503(t *testing.T) {
	e := newJL(t, 0)
	blocker := filepath.Join(filepath.Dir(e.root), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("file, not a directory"), 0o666); err != nil {
		t.Fatal(err)
	}
	e.svc.ArtifactDir = filepath.Join(blocker, "artifacts")
	r := e.jlUpload(jlLog, "1", nil)
	jlWantCode(t, "存储故障", r, 503, "storage_error")
	if got := e.jlFiles(); len(got) != 0 {
		t.Errorf("存储故障不该留下文件：得到 %v", got)
	}
}

func TestJobLogUpload_LostLease(t *testing.T) {
	e := newJL(t, 0)
	e.reportErr = domain.NewError(409, "fencing_conflict", "progress rejected: stale owner")
	body := &jlChunks{chunks: [][]byte{jlLog}, errAfter: -1}
	r := e.jlUploadChunks(body, "9", nil)
	jlWantCode(t, "租约已易主", r, 409, "fencing_conflict")
	if body.seen != 0 {
		t.Errorf("租约已易主：请求体一个字节都不读，却读了 %d 块", body.seen)
	}
	if _, err := os.Stat(e.root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("租约已易主不该写盘：%v", err)
	}
}

func TestJobLogUpload_Gatekeeping(t *testing.T) {
	e := newJL(t, 0)
	// 缺 fencing 头：422，不查库、不写盘
	r := e.jlSend(http.MethodPut, "/v1/runners/tasks/"+jlTask+"/logs",
		map[string]string{"authorization": "Bearer worker-token", "content-length": strconv.Itoa(len(jlLog))}, strings.NewReader(string(jlLog)))
	jlWantCode(t, "缺 fencing 头", r, 422, "validation_error")
	if len(e.reports) != 0 {
		t.Errorf("缺 fencing 头不该查库，却上报了 %d 次", len(e.reports))
	}
	if _, err := os.Stat(e.root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("缺 fencing 头不该写盘：%v", err)
	}
	// 没有工位令牌：401（鉴权依赖确实挂着）
	r = e.jlSend(http.MethodPut, "/v1/runners/tasks/"+jlTask+"/logs", map[string]string{"x-ohpcd-fencing-token": "1"},
		strings.NewReader(string(jlLog)))
	jlWantCode(t, "没有工位令牌", r, 401, "auth_required")
	// task_id 不是 UUID：422 log_invalid_task_id（它会变成目录名）
	r = e.jlSend(http.MethodPut, "/v1/runners/tasks/not-a-uuid/logs",
		map[string]string{"authorization": "Bearer worker-token", "x-ohpcd-fencing-token": "1"}, strings.NewReader(string(jlLog)))
	jlWantCode(t, "task_id 不是 UUID", r, 422, "log_invalid_task_id")
	if len(e.reports) != 0 {
		t.Errorf("task_id 不合法不该查库，却上报了 %d 次", len(e.reports))
	}
}

// 上传作业日志时，读请求体的那几个出错分支（边读边计数超过上限、连接中途断开、落盘失败）在提前
// 应答之前把请求体关掉——剩下的字节不再占着连接。读请求体之前就拒掉的分支（申报超限、摘要格式不对、租约已易主）
// 本来一个字节都不读，谈不上关。
func TestJobLogUpload_ErrorBranchesCloseTheBody(t *testing.T) {
	// 边读边计数超过上限：超限的那一块读到就停，请求体关掉
	e := newJL(t, 1024)
	body := &jlChunks{chunks: [][]byte{jlBytes(500, 'x'), jlBytes(500, 'x'), jlBytes(500, 'x'), jlBytes(500, 'x')}, errAfter: -1}
	jlWantCode(t, "边读边计数超限", e.jlUploadChunks(body, "1", nil), 413, "log_too_large")
	if !body.closed {
		t.Error("边读边计数超限：提前应答之后请求体没有关")
	}

	// 连接中途断开
	e = newJL(t, 0)
	body = &jlChunks{chunks: [][]byte{[]byte("partial")}, errAfter: 1, err: errors.New("client disconnected")}
	jlWantCode(t, "连接中途断开", e.jlUploadChunks(body, "1", nil), 400, "log_incomplete")
	if !body.closed {
		t.Error("连接中途断开：提前应答之后请求体没有关")
	}

	// 落盘失败（产物目录落在一个建不了目录的位置）
	e = newJL(t, 0)
	blocker := filepath.Join(filepath.Dir(e.root), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("file, not a directory"), 0o666); err != nil {
		t.Fatal(err)
	}
	e.svc.ArtifactDir = filepath.Join(blocker, "artifacts")
	body = &jlChunks{chunks: [][]byte{jlLog[:20], jlLog[20:]}, errAfter: -1}
	jlWantCode(t, "落盘失败", e.jlUploadChunks(body, "1", nil), 503, "storage_error")
	if !body.closed {
		t.Error("落盘失败：提前应答之后请求体没有关")
	}
	if body.seen != 1 {
		t.Errorf("落盘失败：写出错的那一块读到就停，后面的不再读；读了 %d 块", body.seen)
	}

	// 对照：读请求体之前就拒掉的两个分支，请求体没被读过，也没有去关它
	e = newJL(t, 1024)
	body = &jlChunks{chunks: [][]byte{jlBytes(600, 'x'), jlBytes(600, 'x')}, errAfter: -1}
	jlWantCode(t, "申报超限", e.jlUploadChunks(body, "1", map[string]string{"content-length": "1200"}), 413, "log_too_large")
	if body.seen != 0 || body.closed {
		t.Errorf("申报超限：不该读也不需要关请求体，读了 %d 块、关了 %v", body.seen, body.closed)
	}
	e = newJL(t, 0)
	body = &jlChunks{chunks: [][]byte{jlLog}, errAfter: -1}
	jlWantCode(t, "摘要格式不对", e.jlUploadChunks(body, "1", map[string]string{"x-ohpcd-sha256": "not-hex"}), 422, "log_invalid_sha256")
	if body.seen != 0 || body.closed {
		t.Errorf("摘要格式不对：不该读也不需要关请求体，读了 %d 块、关了 %v", body.seen, body.closed)
	}
}
