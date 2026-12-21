package storage

// 作业日志的分段读取（作业日志接口只取尾部、分段取、单次下载有上限）。
//
// job.log 是作业结束后一次写成的 ndjson，磁盘上只有这一个文件，没有行索引。行数与分段位置靠顺序读一遍文件数出来：
// 整份文件只顺序读这一遍（按块读，读过的块不留），内存里只记每个块末尾处的累计行数；定位某一行时再读它所在的
// 那一个块。要返回的那几行按字节区间流式抄给调用方给的 io.Writer，不拼成一个整块。
//
// 行的规矩（joblog_page_test.go 逐条覆盖）：
//
//	P1 行数 = 换行符的个数；最后一行没有换行符结尾时多算一行。空文件是 0 行
//	P2 第 i 行（从 0 起）从「第 i-1 个换行符之后」开始（第 0 行从 0 开始），到第 i 个换行符（含）为止；
//	   最后一行没有换行符结尾时到文件末尾为止。返回的是完整的行，不会从一行中间切开
//	P3 行号超出范围：起点不小于行数时区间是空的（0 行），不报错
//	P4 字节上限只把起点往后挪到满足上限的第一行，挪到头（连最后一行都放不下）就是 0 行
//	P5 数行数与定位读的都是同一个已打开的句柄；索引数好之后文件变了（重复上传覆盖）时定位会报错，不会发出错位的字节

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sort"
)

// JobLogIndexChunk：数行数时每次读多少字节（与接口层流式回给网页的块一样大）。
const JobLogIndexChunk = JobLogReadChunk

// ErrJobLogChanged：行索引数好之后文件的内容变了（同一个任务的日志被重复上传覆盖），按索引定位时对不上。
var ErrJobLogChanged = errors.New("job log changed while indexing")

// JobLogIndex：一份作业日志的行索引（见 IndexJobLog）。
type JobLogIndex struct {
	Size  int64 // 文件字节数
	Lines int64 // 行数（见 P1）
	// blockEnd[i]：文件开头到第 i 个读取块末尾（(i+1) * JobLogIndexChunk 字节处）一共有多少个换行符，递增。
	blockEnd []int32 // 每个块最多 JobLogIndexChunk 个换行符，int32 装得下
}

// IndexJobLog：顺序读一遍 file（长 size 字节）数出行数。file 是已打开的句柄，只读不改它的读写位置。
// 空文件（size 为 0）的索引是 0 行。
func IndexJobLog(file *os.File, size int64) (*JobLogIndex, error) {
	idx := &JobLogIndex{Size: size}
	if size <= 0 {
		return idx, nil
	}
	buf := make([]byte, JobLogIndexChunk)
	var count int32
	last := byte('\n')
	for offset := int64(0); offset < size; {
		chunk := buf[:min(int64(len(buf)), size-offset)]
		n, err := file.ReadAt(chunk, offset)
		if n > 0 {
			count += int32(bytes.Count(chunk[:n], []byte("\n")))
			last = chunk[n-1]
			offset += int64(n)
			idx.blockEnd = append(idx.blockEnd, count)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && offset >= size {
				break // 恰好读到文件末尾：有的实现在这里也回 EOF
			}
			return nil, err
		}
	}
	idx.Lines = int64(count)
	if last != '\n' {
		idx.Lines++ // 最后一行没有换行符结尾
	}
	return idx, nil
}

// newlineAt：第 k 个换行符（从 0 起）的字节偏移。没有第 k 个换行符时 ok 为假。
func (x *JobLogIndex) newlineAt(file *os.File, k int64) (int64, bool, error) {
	if k < 0 || len(x.blockEnd) == 0 || k >= int64(x.blockEnd[len(x.blockEnd)-1]) {
		return 0, false, nil
	}
	// 第 k 个换行符在第一个「到块末尾的换行符个数超过 k」的块里
	block := sort.Search(len(x.blockEnd), func(i int) bool { return int64(x.blockEnd[i]) > k })
	before := int64(0) // 这个块开头之前有几个换行符
	if block > 0 {
		before = int64(x.blockEnd[block-1])
	}
	start := int64(block) * JobLogIndexChunk
	chunk := make([]byte, min(int64(JobLogIndexChunk), x.Size-start))
	// 文件比数行数的时候短了（只可能是日志被原地改写；落盘的日志是改名替换的，不会这样）：按实际读到的字节找，
	// 找不到就按「索引与文件对不上」报错，不会把别处的字节当成要的行发出去
	n, err := file.ReadAt(chunk, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, false, err
	}
	chunk = chunk[:n]
	seen := before
	for p, c := range chunk {
		if c == '\n' {
			if seen == k {
				return start + int64(p), true, nil
			}
			seen++
		}
	}
	// 走到这里说明索引与文件对不上：块里实际有的换行符比索引记的少
	return 0, false, ErrJobLogChanged
}

// LineStart：第 line 行（从 0 起）第一个字节的偏移。line 等于行数时是文件末尾（即「从这里起一行都没有」）。
func (x *JobLogIndex) LineStart(file *os.File, line int64) (int64, error) {
	if line <= 0 {
		return 0, nil
	}
	pos, ok, err := x.newlineAt(file, line-1)
	if err != nil {
		return 0, err
	}
	if !ok {
		if line == x.Lines {
			return x.Size, nil // 最后一行没有换行符结尾：文件末尾
		}
		return 0, ErrJobLogChanged
	}
	return pos + 1, nil
}

// LineEnd：第 line 行（从 0 起）结束处的偏移（不含）：这一行的换行符之后，或没有换行符结尾时是文件末尾。
func (x *JobLogIndex) LineEnd(file *os.File, line int64) (int64, error) {
	if line < 0 || line >= x.Lines {
		return 0, errors.New("job log: line out of range")
	}
	pos, ok, err := x.newlineAt(file, line)
	if err != nil {
		return 0, err
	}
	if !ok {
		if line == x.Lines-1 {
			return x.Size, nil
		}
		return 0, ErrJobLogChanged
	}
	return pos + 1, nil
}

// Window：要返回的那几行（第 StartLine 行到第 EndLine 行，不含 EndLine）在文件里占的字节区间 [Start, End)。
// 行的编号从 0 起。
type JobLogWindow struct {
	StartLine int64
	EndLine   int64
	Start     int64
	End       int64
}

// Lines：这次返回多少行。
func (w JobLogWindow) Lines() int64 { return w.EndLine - w.StartLine }

// Locate：第 startLine 行起、最多 count 行（count < 0 表示直到文件末尾）的那一段。startLine 不小于行数、或 count 为 0
// 时是空的一段（P3）。
func (x *JobLogIndex) Locate(file *os.File, startLine, count int64) (JobLogWindow, error) {
	w := JobLogWindow{StartLine: startLine, EndLine: startLine}
	if startLine < 0 {
		return w, errors.New("job log: negative line")
	}
	if startLine >= x.Lines || count == 0 {
		w.Start, w.End = x.Size, x.Size
		return w, nil
	}
	end := x.Lines
	if count >= 0 && count < end-startLine {
		end = startLine + count
	}
	start, err := x.LineStart(file, startLine)
	if err != nil {
		return w, err
	}
	stop, err := x.LineEnd(file, end-1)
	if err != nil {
		return w, err
	}
	return JobLogWindow{StartLine: startLine, EndLine: end, Start: start, End: stop}, nil
}

// FitBytes：把一段的起点往后挪，挪到从那里到这一段原来的末尾不超过 maxBytes 字节（挪过之后仍是完整的行，末尾不变）。
// maxBytes 不大于 0 表示不限字节数。连末尾那一行都比 maxBytes 长时结果一段是空的（P4）。
func (x *JobLogIndex) FitBytes(file *os.File, w JobLogWindow, maxBytes int64) (JobLogWindow, error) {
	if maxBytes <= 0 || w.Lines() <= 0 {
		return w, nil
	}
	threshold := w.End - maxBytes // 新起点的偏移不能小于它
	if threshold <= 0 || w.Start >= threshold {
		return w, nil
	}
	// 起点的偏移随行号递增：找起点偏移不小于 threshold 的第一行
	lo, hi := w.StartLine, w.EndLine
	for lo < hi {
		mid := (lo + hi) / 2
		pos, err := x.LineStart(file, mid)
		if err != nil {
			return w, err
		}
		if pos >= threshold {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return x.Locate(file, lo, w.EndLine-lo)
}

// WriteTo：把 w 这一段的字节原样抄给 out（分块读，不在内存里拼整块）。
func (x *JobLogIndex) WriteTo(file *os.File, w JobLogWindow, out io.Writer) error {
	if w.End <= w.Start {
		return nil
	}
	_, err := io.Copy(out, io.NewSectionReader(file, w.Start, w.End-w.Start))
	return err
}
