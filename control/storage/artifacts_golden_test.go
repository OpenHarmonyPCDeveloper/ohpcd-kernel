package storage

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// ── 金样 ──────────────────────────────────────────────────────────────────────────────
//
// testdata/python_golden.json 是固定的回归基线：
// 同一批输入 → 返回值 / 抛出的异常 / 目录里事后剩下的文件。这里拿同一批输入喂 Go 版逐行对。校验的顺序、
// 文案、错误码、状态码、Root 的解析（符号链接与 ..），哪一条岔开了都先在金样上叫。行为是有意改动时，按新的预期
// 更新金样里对应的条目（不改 meta）。
//
// 行里的输入带 Python 类型标签（str / none / int / float / bool / list / dict / bytes / uuid）。Python 靠
// isinstance 拒掉的入参，Go 这边多半靠签名就传不进来——那几行调不出对应的调用，但金样记着 Python 是拒的
// （gaTypeGuaranteed），两边的入参约定才算对上。
//
// 每行还带着录制时写下的预期（录制时对着它自断言过）。Go 这边先核「录到的结果与预期一致」再用：改金样里的
// 结果时漏改预期（或反过来），在这里叫。

type gaTyped struct {
	Kind  string          `json:"kind"`
	Value json.RawMessage `json:"value"`
}

// gaErr：Python 抛出的异常。业务错误（ControlError）带 code / http_status；别的异常只有类名与文案。
type gaErr struct {
	Class      string          `json:"class"`
	Code       string          `json:"code"`
	HTTPStatus int             `json:"http_status"`
	Message    string          `json:"message"`
	Details    json.RawMessage `json:"details"`
}

type gaValueRow struct {
	Input  gaTyped `json:"input"`
	Expect string  `json:"expect"`
	OK     bool    `json:"ok"`
	Value  string  `json:"value"`
	Err    *gaErr  `json:"error"`
}

type gaRootRow struct {
	Name    string `json:"name"`
	Input   string `json:"input"`
	Expect  string `json:"expect"` // 相对当前目录的路径；空 = 预期报错
	UseHome bool   `json:"use_home"`
	OK      bool   `json:"ok"`
	Value   string `json:"value"`
	Err     *gaErr `json:"error"`
}

type gaPutRow struct {
	Name       string          `json:"name"`
	TaskID     gaTyped         `json:"task_id"`
	MaxBytes   int64           `json:"max_bytes"`
	DataHex    string          `json:"data_hex"`
	DataType   string          `json:"data_type"`
	Data       *gaTyped        `json:"data"`
	Declared   json.RawMessage `json:"declared"`
	BeforeHex  string          `json:"before_hex"`
	Expect     string          `json:"expect"`
	OK         bool            `json:"ok"`
	Value      StoredArtifact  `json:"value"`
	Err        *gaErr          `json:"error"`
	FilesAfter []string        `json:"files_after"`
}

type gaGet struct {
	OK    bool   `json:"ok"`
	Value string `json:"value"` // 取回的字节，十六进制
	Err   *gaErr `json:"error"`
}

type gaExists struct {
	OK    bool   `json:"ok"`
	Value bool   `json:"value"`
	Err   *gaErr `json:"error"`
}

type gaReadRow struct {
	Name         string      `json:"name"`
	Ref          gaTyped     `json:"ref"`
	MaxBytes     int64       `json:"max_bytes"`
	Puts         [][2]string `json:"puts"` // 摆目录用：[task_id, 字节的十六进制]
	Layout       string      `json:"layout"`
	ExpectGet    string      `json:"expect_get"`
	ExpectExists string      `json:"expect_exists"`
	Get          gaGet       `json:"get"`
	Exists       gaExists    `json:"exists"`
}

type gaGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
		Source     struct {
			Root  string            `json:"root"`
			Git   *string           `json:"git"`
			Dirty *bool             `json:"dirty"`
			Files map[string]string `json:"files"`
		} `json:"source"`
		Stdlib map[string]string `json:"stdlib"`
	} `json:"meta"`
	Constants struct {
		ArtifactName          string `json:"ARTIFACT_NAME"`
		DefaultMaxBytes       int64  `json:"DEFAULT_MAX_BYTES"`
		JobLogName            string `json:"JOB_LOG_NAME"`
		DefaultJobLogMaxBytes int64  `json:"DEFAULT_JOB_LOG_MAX_BYTES"`
		JobLogReadChunk       int64  `json:"JOB_LOG_READ_CHUNK"`
		JobLogTailBytes       int64  `json:"JOB_LOG_TAIL_BYTES"`
	} `json:"constants"`
	Root    []gaRootRow  `json:"root"`
	RefFor  []gaValueRow `json:"ref_for"`
	PathFor []gaValueRow `json:"path_for"`
	Put     []gaPutRow   `json:"put"`
	Read    []gaReadRow  `json:"read"`
	// 作业日志（job.log）的五段：形状与上面各段对应（joblog_golden_test.go）
	JobLogPath   []gaValueRow     `json:"job_log_path"`
	JobLogPut    []gaLogPutRow    `json:"job_log_put"`
	JobLogWriter []gaLogWriterRow `json:"job_log_writer"`
	JobLogOpen   []gaLogOpenRow   `json:"job_log_open"`
	JobLogPrune  []gaLogPruneRow  `json:"job_log_prune"`
}

func loadArtifactsGolden(t *testing.T) *gaGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样：%v", err)
	}
	var g gaGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样解不开：%v", err)
	}
	for _, section := range []struct {
		name string
		n    int
	}{
		{"root", len(g.Root)}, {"ref_for", len(g.RefFor)}, {"path_for", len(g.PathFor)},
		{"put", len(g.Put)}, {"read", len(g.Read)},
		{"job_log_path", len(g.JobLogPath)}, {"job_log_put", len(g.JobLogPut)},
		{"job_log_writer", len(g.JobLogWriter)}, {"job_log_open", len(g.JobLogOpen)},
		{"job_log_prune", len(g.JobLogPrune)},
	} {
		if section.n == 0 {
			t.Errorf("金样的 %s 段是空的", section.name)
		}
	}
	return &g
}

func gaUnmarshal(t *testing.T, raw json.RawMessage, out any) {
	t.Helper()
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("金样里的值 %s 解不开：%v", gaBrief(raw), err)
	}
}

// gaValue：带类型标签的输入 → Go 值。str→string、none→nil、int→int64、float→float64、bool→bool、
// list→[]any、dict→map、bytes→[]byte、uuid→control.UUID（Python 那边传的是 uuid.UUID 对象）。
func gaValue(t *testing.T, in gaTyped) any {
	t.Helper()
	switch in.Kind {
	case "str", "bytes":
		var s string
		gaUnmarshal(t, in.Value, &s)
		if in.Kind == "bytes" {
			return []byte(s)
		}
		return s
	case "none":
		return nil
	case "int":
		var n int64
		gaUnmarshal(t, in.Value, &n)
		return n
	case "float":
		var f float64
		gaUnmarshal(t, in.Value, &f)
		return f
	case "bool":
		var b bool
		gaUnmarshal(t, in.Value, &b)
		return b
	case "list":
		var items []gaTyped
		gaUnmarshal(t, in.Value, &items)
		out := make([]any, len(items))
		for i, item := range items {
			out[i] = gaValue(t, item)
		}
		return out
	case "dict":
		var m map[string]gaTyped
		gaUnmarshal(t, in.Value, &m)
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[k] = gaValue(t, v)
		}
		return out
	case "uuid":
		var s string
		gaUnmarshal(t, in.Value, &s)
		id, err := control.ParseUUID(s)
		if err != nil {
			t.Fatalf("金样里的 uuid 入参 %q 解析不了：%v", s, err)
		}
		return id
	}
	t.Fatalf("金样里有不认识的输入类型 %q", in.Kind)
	return nil
}

// gaBrief：失败信息里用的输入摘要——原始 JSON 文本加引号（控制字符可见），过长截断。
func gaBrief(raw json.RawMessage) string {
	runes := []rune(string(raw))
	if len(runes) > 48 {
		return strconv.Quote(string(runes[:48])) + "…"
	}
	return strconv.Quote(string(runes))
}

// gaExpectHolds：金样里这一行录到的结果与录制时写下的预期是否一致，在 Go 这边再核一遍。预期是
// ok / ok:true / ok:false / code:<错误码> / class:<异常类>。
func gaExpectHolds(want string, ok bool, value string, err *gaErr) bool {
	kind, rest, _ := strings.Cut(want, ":")
	if kind == "ok" {
		return ok && (rest == "" || strings.ToLower(value) == rest)
	}
	if ok || err == nil {
		return false
	}
	if err.Code != "" {
		return want == "code:"+err.Code
	}
	return want == "class:"+err.Class
}

// gaCheckError：Go 也必须报错。Python 抛的是业务错误（有 code）→ Go 必须是领域错误，且状态码 / 错误码 /
// 文案 / details 一致；Python 抛的是别的异常 → Go 同样不能给业务错误（API 层把这类翻成 503），Linux 上
// 再对一下 errno。root 不为空时，Go 文案里那个目录先换成 {ROOT}（金样里的文案做过同样的替换）。
func gaCheckError(t *testing.T, where string, err error, want *gaErr, root string) {
	t.Helper()
	if want == nil {
		t.Fatalf("%s：Go 报了错，Python 没有：%v", where, err)
	}
	if err == nil {
		t.Fatalf("%s：Python 抛 %s（%s），Go 没报", where, want.Class, want.Message)
	}
	got, isDomain := domain.AsError(err)
	if want.Code == "" {
		if isDomain {
			t.Fatalf("%s：Python 抛的是 %s（不是业务错误），Go 却给了业务错误：%d %s %q",
				where, want.Class, got.Status, got.Code, got.Message)
		}
		if runtime.GOOS != "windows" {
			var errno syscall.Errno
			switch want.Class {
			case "IsADirectoryError":
				errno = syscall.EISDIR
			case "NotADirectoryError":
				errno = syscall.ENOTDIR
			}
			if errno != 0 && !errors.Is(err, errno) {
				t.Errorf("%s：Python 是 %s，Go 的错误里没有对应的 errno（EISDIR / ENOTDIR）：%v", where, want.Class, err)
			}
		}
		return
	}
	if !isDomain {
		t.Fatalf("%s：Go 的错误不是领域错误（%T）：%v", where, err, err)
	}
	message := got.Message
	if root != "" {
		message = strings.ReplaceAll(message, filepath.ToSlash(root), "{ROOT}")
	}
	if got.Status != want.HTTPStatus || got.Code != want.Code || message != want.Message {
		t.Errorf("%s：错误与 Python 不一致\n  Go     ：%d %s %q\n  Python ：%d %s %q（%s）",
			where, got.Status, got.Code, message, want.HTTPStatus, want.Code, want.Message, want.Class)
	}
	// details：Python 的缺省是空字典，金样只在非空时记（否则没有这个键）；Go 的领域错误缺省也是空字典。
	// 空与缺省是一回事，两边都先归一成 nil 再比。
	gotJSON, marshalErr := json.Marshal(got.Details)
	if marshalErr != nil {
		t.Fatalf("%s：Go 的 details 写不成 JSON：%v", where, marshalErr)
	}
	var a, b any
	if err := json.Unmarshal(gotJSON, &a); err != nil {
		t.Fatalf("%s：Go 的 details 不是合法 JSON：%v", where, err)
	}
	details := []byte("null")
	if len(want.Details) > 0 {
		details = want.Details
	}
	gaUnmarshal(t, details, &b)
	for _, side := range []*any{&a, &b} {
		if m, ok := (*side).(map[string]any); ok && len(m) == 0 {
			*side = nil
		}
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%s：details 与 Python 不一致\n  Go     ：%s\n  Python ：%s", where, gotJSON, details)
	}
}

// gaTypeGuaranteed：Python 靠类型拒掉、Go 靠签名拒掉的那一行。Go 这边调不出对应的调用，所以不跑；
// 但金样必须记着 Python 是拒的（422 + 那个错误码），否则两边的入参约定就岔开了。
func gaTypeGuaranteed(t *testing.T, where string, ok bool, err *gaErr, code string) {
	t.Helper()
	if ok || err == nil || err.Code != code || err.HTTPStatus != 422 {
		t.Fatalf("%s：Python 靠类型拒掉的入参，金样却不是「422 %s」——核对后更新这条约定", where, code)
	}
}

// gaSameFiles：操作做完，目录里剩下的文件必须一样（被拒的 put 不留东西、临时文件不泄漏）。
func gaSameFiles(t *testing.T, where, root string, want []string) {
	t.Helper()
	if got := filesUnder(t, root); !slices.Equal(got, want) {
		t.Errorf("%s：目录里事后剩下的文件不一致\n  Go     ：%v\n  Python ：%v", where, got, want)
	}
}

func gaHex(t *testing.T, where, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("%s：金样里的十六进制解不开：%v", where, err)
	}
	return data
}

// 金样自己得是自洽的：每一行录到的结果与录制时写下的预期一致。
func TestGoldenArtifactsIsSelfConsistent(t *testing.T) {
	g := loadArtifactsGolden(t)
	check := func(holds bool, where, want string) {
		t.Helper()
		if !holds {
			t.Errorf("%s：录到的结果与预期 %q 不一致（改金样里的结果时，expect 要一起改）", where, want)
		}
	}
	for i, row := range g.RefFor {
		check(gaExpectHolds(row.Expect, row.OK, row.Value, row.Err), fmt.Sprintf("ref_for 第 %d 行", i), row.Expect)
	}
	for i, row := range g.PathFor {
		check(gaExpectHolds(row.Expect, row.OK, row.Value, row.Err), fmt.Sprintf("path_for 第 %d 行", i), row.Expect)
	}
	for _, row := range g.Put {
		where := "put " + row.Name
		check(gaExpectHolds(row.Expect, row.OK, "", row.Err), where, row.Expect)
		// 被拒的 put 不留文件（校验都在碰磁盘之前）
		check(row.Expect == "ok" || len(row.FilesAfter) == 0, where+" 事后", "ok")
	}
	for _, row := range g.Read {
		where := "read " + row.Name
		check(gaExpectHolds(row.ExpectGet, row.Get.OK, "", row.Get.Err), where+" get", row.ExpectGet)
		check(gaExpectHolds(row.ExpectExists, row.Exists.OK, fmt.Sprint(row.Exists.Value), row.Exists.Err),
			where+" exists", row.ExpectExists)
	}
	for _, row := range g.Root {
		check(row.OK == (row.Expect != "") && (!row.OK || row.Value == row.Expect), "root "+row.Name, row.Expect)
	}
}

func TestGoldenArtifactsConstants(t *testing.T) {
	g := loadArtifactsGolden(t)
	if ArtifactName != g.Constants.ArtifactName {
		t.Errorf("ARTIFACT_NAME：Go %q，Python %q", ArtifactName, g.Constants.ArtifactName)
	}
	if DefaultMaxBytes != g.Constants.DefaultMaxBytes {
		t.Errorf("DEFAULT_MAX_BYTES：Go %d，Python %d", DefaultMaxBytes, g.Constants.DefaultMaxBytes)
	}
}

// task_id → 引用。几种等价写法（大小写 / 花括号 / urn / uuid 对象）落成同一条引用；不是 UUID 的拒掉，
// 文案里带入参的 repr（str / 数字 / 布尔 / list / dict 各一类）。
func TestGoldenArtifactsRefFor(t *testing.T) {
	g := loadArtifactsGolden(t)
	for i, row := range g.RefFor {
		where := fmt.Sprintf("ref_for 第 %d 行（%s %s）", i, row.Input.Kind, gaBrief(row.Input.Value))
		got, err := RefFor(gaValue(t, row.Input))
		if !row.OK {
			gaCheckError(t, where, err, row.Err, "")
			continue
		}
		if err != nil {
			t.Fatalf("%s：Python 接受，Go 报错：%v", where, err)
		}
		if got != row.Value {
			t.Errorf("%s：引用不一致\n  Go     ：%q\n  Python ：%q", where, got, row.Value)
		}
	}
}

// ref → 路径。只认约定的形态；文案是 str(ref) 前 200 个字符的 repr——list / dict 进去出来的是 repr 形状。
func TestGoldenArtifactsPathFor(t *testing.T) {
	g := loadArtifactsGolden(t)
	store := newStore(t)
	for i, row := range g.PathFor {
		where := fmt.Sprintf("path_for 第 %d 行（%s %s）", i, row.Input.Kind, gaBrief(row.Input.Value))
		got, err := store.PathFor(gaValue(t, row.Input))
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

// put：返回值 / 抛出的异常 / 目录里事后剩下的文件。校验顺序在这里露出来：大小 → 声明的摘要 → task_id → 落盘。
func TestGoldenArtifactsPut(t *testing.T) {
	g := loadArtifactsGolden(t)
	for i, row := range g.Put {
		where := fmt.Sprintf("put 第 %d 行（%s）", i, row.Name)
		root := filepath.Join(t.TempDir(), "store")
		if row.BeforeHex != "" {
			// 先落一份旧产物，再看这次 put 是覆盖、还是被拒后原样留着
			old, err := NewArtifactStore(root)
			if err != nil {
				t.Fatalf("%s：NewArtifactStore：%v", where, err)
			}
			if _, err := old.Put(pyTaskUUID, gaHex(t, where, row.BeforeHex), nil); err != nil {
				t.Fatalf("%s：摆旧产物：%v", where, err)
			}
		}
		store, err := NewArtifactStoreWithLimit(root, row.MaxBytes)
		if err != nil {
			t.Fatalf("%s：NewArtifactStoreWithLimit：%v", where, err)
		}
		if row.Data != nil {
			gaTypeGuaranteed(t, where+"：data 不是 bytes", row.OK, row.Err, CodeInvalidData)
			gaSameFiles(t, where, root, row.FilesAfter)
			continue
		}
		data := gaHex(t, where, row.DataHex)
		declaredJSON := bytes.TrimSpace(row.Declared)
		var declared *string
		switch {
		case len(declaredJSON) == 0 || bytes.Equal(declaredJSON, []byte("null")):
		case declaredJSON[0] == '"':
			var text string
			gaUnmarshal(t, row.Declared, &text)
			declared = &text
		default:
			// 声明的摘要不是字符串：Python 是 str(declared).strip().lower() 之后才查十六进制，所以是 422 而不是崩
			gaTypeGuaranteed(t, where+"：declared 不是字符串", row.OK, row.Err, CodeInvalidSHA256)
			gaSameFiles(t, where, root, row.FilesAfter)
			continue
		}
		got, err := store.Put(gaValue(t, row.TaskID), data, declared)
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

// get / exists：取回的字节、缺失（404）、超上限、目录占着位置 / 路径中间是文件（操作系统的异常，不是 404）、
// ref 非法。
func TestGoldenArtifactsRead(t *testing.T) {
	g := loadArtifactsGolden(t)
	for i, row := range g.Read {
		where := fmt.Sprintf("read 第 %d 行（%s）", i, row.Name)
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
			if _, err := setup.Put(p[0], gaHex(t, where, p[1]), nil); err != nil {
				t.Fatalf("%s：摆目录：%v", where, err)
			}
		}
		target := filepath.Join(root, filepath.FromSlash(pyTaskRef))
		switch row.Layout {
		case "":
		case "oversized":
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatalf("%s：%v", where, err)
			}
			if err := os.WriteFile(target, bytes.Repeat([]byte{0xff}, 5000), 0o666); err != nil {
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
		store, err := NewArtifactStoreWithLimit(root, row.MaxBytes)
		if err != nil {
			t.Fatalf("%s：NewArtifactStoreWithLimit：%v", where, err)
		}
		ref := gaValue(t, row.Ref)
		text, isStr := ref.(string)
		if !isStr {
			// ref 不是字符串：Get / Exists 的第一步就是 PathFor，Go 的签名（string）在这一步之前挡掉
			_, err := store.PathFor(ref)
			gaCheckError(t, where+" get", err, row.Get.Err, root)
			gaCheckError(t, where+" exists", err, row.Exists.Err, root)
			continue
		}
		data, err := store.Get(text)
		if !row.Get.OK {
			gaCheckError(t, where+" get", err, row.Get.Err, root)
		} else if err != nil {
			t.Fatalf("%s：Python 取到了，Go 报错：%v", where, err)
		} else if hex.EncodeToString(data) != row.Get.Value {
			t.Errorf("%s：取回的字节不一致（Go %d 字节，Python %d 字节）", where, len(data), len(row.Get.Value)/2)
		}
		exists, err := store.Exists(text)
		if !row.Exists.OK {
			gaCheckError(t, where+" exists", err, row.Exists.Err, root)
		} else if err != nil {
			t.Fatalf("%s：Python 没报，Go 报错：%v", where, err)
		} else if exists != row.Exists.Value {
			t.Errorf("%s：exists 不一致（Go %t，Python %t）", where, exists, row.Exists.Value)
		}
	}
}

// Root 的解析：os.path.realpath(strict=False) 的语义——先跟符号链接再算 ..，成环报错；~ 展开只认 ~ 与 ~/…
// （~user 定不了家目录同样报错）。在录制时搭的同一棵目录树上对，值是相对当前目录的路径。
func TestGoldenArtifactsRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上建符号链接要特权；这一段在交叉测试里对")
	}
	g := loadArtifactsGolden(t)
	cwd := t.TempDir()
	for _, rel := range []string{"x/y/c", "real/newdir"} {
		if err := os.MkdirAll(filepath.Join(cwd, filepath.FromSlash(rel)), 0o777); err != nil {
			t.Fatalf("搭目录：%v", err)
		}
	}
	for _, link := range [][2]string{{"x/y", "link"}, {"loop", "loop"}, {"b", "a"}, {"a", "b"}} {
		if err := os.Symlink(link[0], filepath.Join(cwd, link[1])); err != nil {
			t.Fatalf("建符号链接：%v", err)
		}
	}
	if err := os.Symlink(filepath.Join(cwd, "x", "y"), filepath.Join(cwd, "abslink")); err != nil {
		t.Fatalf("建符号链接：%v", err)
	}
	t.Chdir(cwd)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd：%v", err)
	}
	for _, row := range g.Root {
		where := fmt.Sprintf("root %s（%q）", row.Name, row.Input)
		if row.UseHome {
			t.Setenv("HOME", cwd)
		}
		store, err := NewArtifactStore(row.Input)
		if !row.OK {
			if err == nil {
				t.Fatalf("%s：Python 抛 %s，Go 没报（Root=%s）", where, row.Err.Class, store.Root)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s：Python 接受，Go 报错：%v", where, err)
		}
		rel, err := filepath.Rel(wd, store.Root)
		if err != nil {
			t.Fatalf("%s：%v", where, err)
		}
		if filepath.ToSlash(rel) != row.Value {
			t.Errorf("%s：Root 不一致\n  Go     ：%s\n  Python ：%s", where, filepath.ToSlash(rel), row.Value)
		}
	}
}
