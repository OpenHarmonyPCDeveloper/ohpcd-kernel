package storage

// 作业日志行索引的用例（不连库；见 joblog_page.go 开头的 P1–P5）。

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pgTask = "11111111-2222-4333-8444-555555555555" // 测试用的任务编号（随便一个 UUID）

// pgOpen：摆一份日志（content 就是要写进去的字节）并打开，返回已打开的句柄与行索引。
func pgOpen(t *testing.T, content []byte) (*OpenJobLog, *JobLogIndex) {
	t.Helper()
	store, err := NewArtifactStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.PutJobLog(pgTask, [][]byte{content}, nil); err != nil {
		t.Fatal(err)
	}
	opened, err := store.OpenJobLog(pgTask)
	if err != nil || opened == nil {
		t.Fatalf("打开日志：%v（%v）", err, opened)
	}
	t.Cleanup(func() { _ = opened.File.Close() })
	index, err := IndexJobLog(opened.File, opened.Size)
	if err != nil {
		t.Fatal(err)
	}
	return opened, index
}

// pgLines：content 按行拆开（与索引无关的朴素算法，用来对照）。
func pgLines(content string) []string {
	lines := strings.Split(content, "\n")
	if strings.HasSuffix(content, "\n") {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// pgWant：lines 里第 start 行起 count 行拼回去的字节（count < 0 表示到末尾）。每行后面补回换行符，
// 只有选到了原文的最后一行、而它没有换行符结尾时不补。
func pgWant(content string, start, count int) string {
	lines := pgLines(content)
	if start >= len(lines) || count == 0 {
		return ""
	}
	end := len(lines)
	if count >= 0 && start+count < end {
		end = start + count
	}
	out := strings.Join(append([]string(nil), lines[start:end]...), "\n")
	if end == len(lines) && !strings.HasSuffix(content, "\n") {
		return out
	}
	return out + "\n"
}

// pgRead：把一段读出来。
func pgRead(t *testing.T, opened *OpenJobLog, index *JobLogIndex, w JobLogWindow) string {
	t.Helper()
	var out bytes.Buffer
	if err := index.WriteTo(opened.File, w, &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// P1：行数。
func TestJobLogIndex_LineCount(t *testing.T) {
	for content, want := range map[string]int64{
		"\n":                   1,
		"a\n":                  1,
		"a\nb\n":               2,
		"a\nb":                 2,
		"\n\n":                 2,
		"a\n\nb\n":             3,
		"a\r\nb\r\n":           2, // 只认 \n
		"{\"n\":1}\n{\"n\":2}": 2,
	} {
		opened, index := pgOpen(t, []byte(content))
		if index.Size != int64(len(content)) || index.Lines != int64(want) || index.Lines != int64(len(pgLines(content))) {
			t.Errorf("%q 的索引：大小 %d、行数 %d，应为 %d 与 %d", content, index.Size, index.Lines, len(content), want)
		}
		if pos, _ := opened.File.Seek(0, 1); pos != 0 {
			t.Errorf("%q：数行数之后句柄的读写位置是 %d，应仍为 0", content, pos)
		}
	}
	// 空文件：0 行（落盘的日志不会是空文件，索引对它也要有定义）
	path := filepath.Join(t.TempDir(), "empty.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	index, err := IndexJobLog(file, 0)
	if err != nil || index.Lines != 0 || index.Size != 0 {
		t.Errorf("空文件的索引：行数 %d、大小 %d（%v），应为 0 与 0", index.Lines, index.Size, err)
	}
	if w, err := index.Locate(file, 0, -1); err != nil || w.Lines() != 0 {
		t.Errorf("空文件的第 0 行起到末尾：%d 行（%v），应为 0 行", w.Lines(), err)
	}
}

// P2 / P3：各种起点与行数的区间与朴素算法一致；超出范围是空的，不报错。
func TestJobLogIndex_Locate(t *testing.T) {
	const content = "l0\nl1\nl2\nl3\nl4" // 5 行，最后一行没有换行符结尾
	opened, index := pgOpen(t, []byte(content))
	for _, c := range []struct {
		start, count int64
		want         string
	}{
		{0, -1, content}, {0, 5, content}, {0, 100, content},
		{0, 3, "l0\nl1\nl2\n"}, {1, 2, "l1\nl2\n"}, {4, 1, "l4"}, {4, -1, "l4"},
		{2, 0, ""}, {5, 1, ""}, {5, -1, ""}, {7, 3, ""}, {0, 0, ""},
	} {
		w, err := index.Locate(opened.File, c.start, c.count)
		if err != nil {
			t.Fatalf("Locate(%d, %d)：%v", c.start, c.count, err)
		}
		if got := pgRead(t, opened, index, w); got != c.want || c.want != pgWant(content, int(c.start), int(c.count)) {
			t.Errorf("第 %d 行起 %d 行：得到 %q，应为 %q", c.start, c.count, got, c.want)
		}
		wantLines := int64(0)
		if c.want != "" {
			wantLines = int64(len(pgLines(c.want)))
		}
		if w.Lines() != wantLines {
			t.Errorf("第 %d 行起 %d 行：区间说是 %d 行，应为 %d 行", c.start, c.count, w.Lines(), wantLines)
		}
	}
}

// P4：字节上限把起点往后挪到完整的行；连最后一行都放不下时是 0 行；不限字节数时原样。
func TestJobLogIndex_FitBytes(t *testing.T) {
	const content = "aa\nbb\ncc\ndd\nee\nff" // 6 行：前 5 行各 3 字节，最后一行 2 字节，共 17 字节
	opened, index := pgOpen(t, []byte(content))
	whole, err := index.Locate(opened.File, 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		maxBytes int64
		want     string
	}{
		{0, content}, {-1, content}, {1000, content}, {17, content}, // 不限，或放得下
		{16, "bb\ncc\ndd\nee\nff"}, // 14 字节
		{14, "bb\ncc\ndd\nee\nff"},
		{13, "cc\ndd\nee\nff"}, // 11 字节
		{11, "cc\ndd\nee\nff"},
		{10, "dd\nee\nff"}, // 8 字节
		{8, "dd\nee\nff"},
		{7, "ee\nff"}, // 5 字节
		{5, "ee\nff"},
		{4, "ff"}, // 2 字节
		{2, "ff"},
		{1, ""}, // 最后一行 2 字节也放不下
	} {
		w, err := index.FitBytes(opened.File, whole, c.maxBytes)
		if err != nil {
			t.Fatalf("FitBytes(%d)：%v", c.maxBytes, err)
		}
		if got := pgRead(t, opened, index, w); got != c.want {
			t.Errorf("上限 %d 字节：得到 %q，应为 %q", c.maxBytes, got, c.want)
		}
	}
	// 只对中间几行套上限：末尾不变，起点往后挪
	head, _ := index.Locate(opened.File, 1, 3) // bb cc dd，9 字节
	w, err := index.FitBytes(opened.File, head, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got := pgRead(t, opened, index, w); got != "cc\ndd\n" || w.StartLine != 2 || w.EndLine != 4 {
		t.Errorf("对第 1–3 行套 7 字节上限：得到 %q（第 %d–%d 行），应为 %q（第 2–4 行）", got, w.StartLine, w.EndLine, "cc\ndd\n")
	}
}

// 换行符恰好落在读取块的边界上（第 65535、131071 个字节处）：按索引定位不差一位。
func TestJobLogIndex_BlockBoundaries(t *testing.T) {
	// 第一行长 JobLogIndexChunk-1 字节：它的换行符是第一块的最后一个字节；第二行也是这么长：换行符是第二块的
	// 最后一个字节；第三行很短，没有换行符结尾
	line0, line1 := strings.Repeat("a", JobLogIndexChunk-1), strings.Repeat("b", JobLogIndexChunk-1)
	opened, index := pgOpen(t, []byte(line0+"\n"+line1+"\nend"))
	if index.Lines != 3 || len(index.blockEnd) != 3 || index.blockEnd[0] != 1 || index.blockEnd[1] != 2 {
		t.Fatalf("索引：行数 %d、各块末尾累计 %v，应为 3 与 [1 2 2]", index.Lines, index.blockEnd)
	}
	for _, c := range []struct {
		start, count int64
		want         string
	}{{0, 1, line0 + "\n"}, {1, 1, line1 + "\n"}, {2, 1, "end"}, {0, 2, line0 + "\n" + line1 + "\n"}, {1, -1, line1 + "\nend"}} {
		w, err := index.Locate(opened.File, c.start, c.count)
		if err != nil {
			t.Fatalf("Locate(%d, %d)：%v", c.start, c.count, err)
		}
		if got := pgRead(t, opened, index, w); got != c.want {
			t.Errorf("第 %d 行起 %d 行：得到 %d 字节，应为 %d 字节", c.start, c.count, len(got), len(c.want))
		}
	}
	// 第二行加第三行一共 JobLogIndexChunk+3 字节：上限比它少 1 字节时只剩第三行
	whole, _ := index.Locate(opened.File, 0, -1)
	w, err := index.FitBytes(opened.File, whole, JobLogIndexChunk+2)
	if err != nil {
		t.Fatal(err)
	}
	if got := pgRead(t, opened, index, w); got != "end" || w.StartLine != 2 {
		t.Errorf("上限比第二、三行总长短 1 字节：得到第 %d–%d 行 %q，应只剩第 3 行", w.StartLine, w.EndLine, got)
	}
}

// P5：索引数好之后文件被改短：定位被截掉的那部分时报错；没被截到的行照常。
func TestJobLogIndex_FileChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "job.log")
	if err := os.WriteFile(path, []byte("l0\nl1\nl2\nl3\nl4\nl5\nl6\nl7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	index, err := IndexJobLog(file, 24)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("l0\nl1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := index.Locate(file, 5, 2); !errors.Is(err, ErrJobLogChanged) {
		t.Errorf("文件变短之后定位第 5 行：错误是 %v，应为 ErrJobLogChanged", err)
	}
	w, err := index.Locate(file, 0, 2)
	if err != nil {
		t.Fatalf("文件变短之后定位第 0–1 行：%v", err)
	}
	var out bytes.Buffer
	if err := index.WriteTo(file, w, &out); err != nil || out.String() != "l0\nl1\n" {
		t.Errorf("文件变短之后读第 0–1 行：%q（%v）", out.String(), err)
	}
}

// 一份大小超过好几个读取块的日志：行数、尾部、分段都与朴素算法一致。索引里每个读取块只记一个整数
// （整份文件不留在内存里由实现保证）。
func TestJobLogIndex_ManyLines(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 9000; i++ {
		_, _ = sb.WriteString(strings.Repeat("x", i%97) + "\n")
	}
	content := sb.String()
	opened, index := pgOpen(t, []byte(content))
	if index.Size != int64(len(content)) || index.Size <= 2*JobLogIndexChunk || index.Lines != 9000 {
		t.Fatalf("索引：大小 %d、行数 %d，应为 %d 与 9000", index.Size, index.Lines, len(content))
	}
	for _, c := range []struct{ start, count int64 }{{8999, 1}, {7000, 2000}, {7000, 5000}, {1234, 7}, {8999, 5}} {
		w, err := index.Locate(opened.File, c.start, c.count)
		if err != nil {
			t.Fatalf("Locate(%d, %d)：%v", c.start, c.count, err)
		}
		if got, want := pgRead(t, opened, index, w), pgWant(content, int(c.start), int(c.count)); got != want {
			t.Errorf("第 %d 行起 %d 行：得到 %d 字节，应为 %d 字节", c.start, c.count, len(got), len(want))
		}
	}
	tail, err := index.Locate(opened.File, index.Lines-2000, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if tail.Lines() != 2000 || tail.StartLine != 7000 {
		t.Errorf("最后 2000 行是第 %d–%d 行，应为第 7000–9000 行", tail.StartLine, tail.EndLine)
	}
}
