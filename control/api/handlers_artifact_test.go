package api

// 上传产物的先后（不连库）：身份 → 任务归属 / 栅栏令牌 / 租约 → 大小。
//
// 读请求体之前的那一次核对与落盘前后的两次进度上报，用 handlers 的测试口子换掉（artifactTx / artifactHeld /
// JobLogTx / JobLogReport）；落盘是真的（临时目录）。真流程在 build_records_pgtest_test.go。

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
)

// artEnv：处理器 + 记调用的桩。核对那一步按 wantToken / wantWorker 判（不等于就是「任务不在这个工位手上」，
// 报 FencingConflict）；另有 heldErr 时报它（租约被收回）。
type artEnv struct {
	*blEnv
	root       string
	wantToken  int64
	wantWorker string
	heldErr    error
	heldCalls  int
	heldToken  int64
	heldWorker string
	reports    []map[string]any
}

const artifactLimit = storage.DefaultMaxBytes + bodyLimitSlack

func newArtifact(t *testing.T) *artEnv {
	t.Helper()
	e := &artEnv{blEnv: newBL(t), wantToken: 7, wantWorker: blWorkerID}
	e.root = filepath.Join(t.TempDir(), "artifacts")
	h := &Handlers{Svc: &Services{Settings: e.srv.Auth.Settings, ArtifactDir: e.root}}
	h.artifactTx = func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) }
	h.artifactHeld = func(_ context.Context, _ pgx.Tx, f lease.Fenced) error {
		e.heldCalls++
		e.heldToken, e.heldWorker = f.FencingToken, f.WorkerID
		if f.FencingToken != e.wantToken || f.WorkerID != e.wantWorker {
			return lease.FencingConflict(fmt.Sprintf("progress rejected: task=%s token=%d", f.TaskID, f.FencingToken))
		}
		return e.heldErr
	}
	h.JobLogTx = func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) }
	h.JobLogReport = func(_ context.Context, _ pgx.Tx, f lease.Fenced, progress map[string]any, _ *string) error {
		e.reports = append(e.reports, progress)
		return nil
	}
	e.srv.Handlers["upload_artifact"] = h.uploadArtifact
	return e
}

const artifactPath = "/v1/runners/tasks/" + blTaskID + "/artifact"

// artHeaders：工位令牌 + 栅栏令牌（令牌值可以换；不带的几项用 with 覆盖）。
func artHeaders(fencing string) map[string]string {
	return map[string]string{"authorization": "Bearer " + blWorkerToken, "x-ohpcd-fencing-token": fencing}
}

// artEndless：要多少给多少的请求体——真去读就会超限，又不用占内存。
type artEndless struct{}

func (artEndless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func (e *artEnv) files(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(e.root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			out = append(out, filepath.ToSlash(strings.TrimPrefix(path, e.root)))
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("遍历产物目录：%v", err)
	}
	return out
}

// 栅栏令牌不对：哪怕申报长度超限、或者请求体真去读就会超限，也是先报 409 fencing_conflict，请求体一个字节都不读
func TestArtifactUpload_WrongFencingBeforeSize(t *testing.T) {
	for _, c := range []struct {
		what   string
		stream bool // 不申报长度、请求体要多少有多少
	}{
		{"申报长度超限", false},
		{"不申报长度、请求体超限", true},
	} {
		e := newArtifact(t)
		var r blResp
		if c.stream {
			r = e.blSendReader(http.MethodPut, artifactPath, artHeaders("8"), artEndless{}, -1)
		} else {
			r = e.blSend(http.MethodPut, artifactPath, artHeaders("8"), []byte("x"), artifactLimit+1)
		}
		if r.Code != http.StatusConflict || r.code() != lease.CodeFencingConflict {
			t.Errorf("%s：%d %s；要 409 fencing_conflict", c.what, r.Code, r.Body.String())
		}
		if r.read != 0 {
			t.Errorf("%s：服务端读了 %d 字节，应为 0", c.what, r.read)
		}
		if e.heldCalls != 1 || e.heldToken != 8 {
			t.Errorf("%s：核对被调用 %d 次（令牌 %d），应为 1 次（令牌 8）", c.what, e.heldCalls, e.heldToken)
		}
		if len(e.reports) != 0 || len(e.files(t)) != 0 {
			t.Errorf("%s：进度上报 %d 次、落盘 %d 个文件，都应为 0", c.what, len(e.reports), len(e.files(t)))
		}
	}
}

// 任务在别的工位手上：同上
func TestArtifactUpload_OtherWorkerBeforeSize(t *testing.T) {
	e := newArtifact(t)
	e.wantWorker = "00000000-0000-0000-0000-000000000009"
	r := e.blSendReader(http.MethodPut, artifactPath, artHeaders("7"), artEndless{}, -1)
	if r.Code != http.StatusConflict || r.code() != lease.CodeFencingConflict || r.read != 0 {
		t.Errorf("任务不在手上：%d %s，读了 %d 字节；要 409 fencing_conflict、读 0 字节", r.Code, r.Body.String(), r.read)
	}
	if e.heldCalls != 1 || len(e.reports) != 0 {
		t.Errorf("核对 %d 次、进度上报 %d 次，应为 1 / 0", e.heldCalls, len(e.reports))
	}
}

// 租约已经被收回：核对那一步报错，请求体不读
func TestArtifactUpload_LostLeaseBeforeSize(t *testing.T) {
	e := newArtifact(t)
	e.heldErr = lease.FencingConflict(fmt.Sprintf("progress rejected: task=%s token=7", blTaskID))
	r := e.blSendReader(http.MethodPut, artifactPath, artHeaders("7"), artEndless{}, -1)
	if r.Code != http.StatusConflict || r.code() != lease.CodeFencingConflict || r.read != 0 {
		t.Errorf("租约被收回：%d %s，读了 %d 字节；要 409 fencing_conflict、读 0 字节", r.Code, r.Body.String(), r.read)
	}
	if len(e.reports) != 0 {
		t.Errorf("进度上报 %d 次，应为 0 次", len(e.reports))
	}
}

// 身份最前：没带工位令牌时不核对、不读
func TestArtifactUpload_NoTokenReadsNothing(t *testing.T) {
	e := newArtifact(t)
	r := e.blSendReader(http.MethodPut, artifactPath, map[string]string{"x-ohpcd-fencing-token": "7"}, artEndless{}, artifactLimit+1)
	if r.Code != http.StatusUnauthorized || r.read != 0 || e.heldCalls != 0 {
		t.Errorf("没带令牌：%d，读了 %d 字节，核对 %d 次；要 401 / 0 / 0", r.Code, r.read, e.heldCalls)
	}
}

// 核对通过之后才管大小：申报长度超限 → 413，不读
func TestArtifactUpload_SizeAfterCheck(t *testing.T) {
	e := newArtifact(t)
	r := e.blSend(http.MethodPut, artifactPath, artHeaders("7"), []byte("x"), artifactLimit+1)
	want := fmt.Sprintf("请求体 %d 字节超过这条接口的上限 %d 字节", artifactLimit+1, artifactLimit)
	if r.Code != http.StatusRequestEntityTooLarge || r.code() != storage.CodeLogTooLarge || r.message() != want {
		t.Errorf("申报超限：%d %s；要 413 log_too_large / %q", r.Code, r.Body.String(), want)
	}
	if r.read != 0 || e.heldCalls != 1 || len(e.reports) != 0 || len(e.files(t)) != 0 {
		t.Errorf("读了 %d 字节、核对 %d 次、进度上报 %d 次、落盘 %d 个文件；要 0 / 1 / 0 / 0",
			r.read, e.heldCalls, len(e.reports), len(e.files(t)))
	}
}

// 核对通过、不申报长度、请求体超限：读到上限多一个字节就停，413；没有落盘，也没有进度上报
func TestArtifactUpload_StreamingOverLimit(t *testing.T) {
	e := newArtifact(t)
	r := e.blSendReader(http.MethodPut, artifactPath, artHeaders("7"), artEndless{}, -1)
	want := fmt.Sprintf("请求体超过这条接口的上限 %d 字节", artifactLimit)
	if r.Code != http.StatusRequestEntityTooLarge || r.code() != storage.CodeLogTooLarge || r.message() != want {
		t.Errorf("请求体超限：%d %s；要 413 log_too_large / %q", r.Code, r.Body.String(), want)
	}
	if r.read != artifactLimit+1 {
		t.Errorf("服务端读了 %d 字节，应为 %d 字节", r.read, artifactLimit+1)
	}
	if len(e.reports) != 0 || len(e.files(t)) != 0 {
		t.Errorf("进度上报 %d 次、落盘 %d 个文件，都应为 0", len(e.reports), len(e.files(t)))
	}
}

// 核对通过、大小在上限内：读完才落盘；两次进度上报在核对之后
func TestArtifactUpload_SuccessChecksFirst(t *testing.T) {
	e := newArtifact(t)
	data := []byte("artifact-bytes")
	r := e.blSend(http.MethodPut, artifactPath, artHeaders("7"), data, int64(len(data)))
	if r.Code != http.StatusOK {
		t.Fatalf("上传产物：%d %s", r.Code, r.Body.String())
	}
	if e.heldCalls != 1 || r.read != int64(len(data)) {
		t.Errorf("核对 %d 次、读了 %d 字节；要 1 次 / %d 字节", e.heldCalls, r.read, len(data))
	}
	// 两次进度上报：先记「开始上传、多少字节」，落盘后记产物的引用
	if len(e.reports) != 2 {
		t.Errorf("进度上报 %d 次，应为 2 次", len(e.reports))
	} else if e.reports[0]["artifact"] != "uploading" || e.reports[0]["bytes"] != len(data) {
		t.Errorf("第一次进度上报是 %v，应为 artifact=uploading、bytes=%d", e.reports[0], len(data))
	} else if ref, ok := e.reports[1]["artifact"].(string); !ok || !strings.HasSuffix(ref, "/artifact.bin") {
		t.Errorf("第二次进度上报是 %v，应带产物的引用", e.reports[1])
	}
	stored := e.files(t)
	if len(stored) != 1 || !strings.HasSuffix(stored[0], "/artifact.bin") {
		t.Errorf("产物目录里是 %v，应只有一份 artifact.bin", stored)
	}
}
