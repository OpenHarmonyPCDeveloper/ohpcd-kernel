package pyre

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// SyntaxError：模式写错了（Python 那边是 re.error）。Pos 是出错处的字符下标。
type SyntaxError struct {
	Msg string
	Pos int
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("%s at position %d", e.Msg, e.Pos) }

// parser：递归下降，按字符读模式。
type parser struct {
	src []rune
	i   int
}

func (p *parser) errorAt(pos int, format string, args ...any) error {
	return &SyntaxError{Msg: fmt.Sprintf(format, args...), Pos: pos}
}

// alternation：分支用 | 连起来，一直到串尾或没配对的 )。
func (p *parser) alternation() (node, error) {
	var branches []node
	for {
		n, err := p.concatenation()
		if err != nil {
			return nil, err
		}
		branches = append(branches, n)
		if p.i >= len(p.src) || p.src[p.i] != '|' {
			break
		}
		p.i++
	}
	if len(branches) == 1 {
		return branches[0], nil
	}
	return &alt{nodes: branches}, nil
}

// concatenation：一个分支里依次的几项。相邻的字面量并成一段。
func (p *parser) concatenation() (node, error) {
	var seq []node
	for p.i < len(p.src) && p.src[p.i] != '|' && p.src[p.i] != ')' {
		n, err := p.repeat()
		if err != nil {
			return nil, err
		}
		if lit, ok := n.(*lits); ok && len(seq) > 0 {
			if prev, ok := seq[len(seq)-1].(*lits); ok {
				seq[len(seq)-1] = &lits{rs: append(slices.Clone(prev.rs), lit.rs...)}
				continue
			}
		}
		seq = append(seq, n)
	}
	switch len(seq) {
	case 0:
		return empty{}, nil
	case 1:
		return seq[0], nil
	}
	return &cat{nodes: seq}, nil
}

// repeat：一项，后面可以跟一个量词。注释 (?#…) 不算一项：a(?#x)* 的量词还是加在 a 上。
func (p *parser) repeat() (node, error) {
	if err := p.skipComments(); err != nil {
		return nil, err
	}
	if p.i >= len(p.src) || p.src[p.i] == '|' || p.src[p.i] == ')' {
		return empty{}, nil
	}
	at := p.i
	grouped := p.src[p.i] == '('
	item, err := p.atom()
	if err != nil {
		return nil, err
	}
	quantified := false
	for {
		if err := p.skipComments(); err != nil {
			return nil, err
		}
		min, max, lazy, ok, err := p.quantifier()
		if err != nil {
			return nil, err
		}
		if !ok {
			return item, nil
		}
		if quantified {
			return nil, p.errorAt(p.i, "multiple repeat")
		}
		switch item.(type) {
		case assertion:
			// 没套括号的断言不能加量词。套了括号的 Python 收（(?:^)* 是零宽的重复），这里按重复体能匹配空拒
			if !grouped {
				return nil, p.errorAt(at, "nothing to repeat")
			}
		case *look:
			return nil, p.errorAt(at, "unsupported: quantified lookaround")
		}
		if lo, _ := item.width(); lo == 0 {
			return nil, p.errorAt(at, "unsupported: the repeat body can match empty")
		}
		if p.i < len(p.src) && p.src[p.i] == '+' {
			return nil, p.errorAt(p.i, "unsupported: possessive quantifier")
		}
		item = &rep{min: min, max: max, lazy: lazy, body: item}
		quantified = true
	}
}

// skipComments：跳过这里的注释 (?#…)。没配对的 ) 在这里报错。
func (p *parser) skipComments() error {
	for p.i+2 < len(p.src) && p.src[p.i] == '(' && p.src[p.i+1] == '?' && p.src[p.i+2] == '#' {
		if _, err := p.group(); err != nil {
			return err
		}
	}
	return nil
}

// quantifier：* + ? {n} {n,} {n,m} {,m} {,}，后面可以再跟一个 ?（惰性）。ok=false 表示这里没有量词。
func (p *parser) quantifier() (min, max int, lazy, ok bool, err error) {
	if p.i >= len(p.src) {
		return 0, 0, false, false, nil
	}
	switch p.src[p.i] {
	case '*':
		min, max = 0, -1
	case '+':
		min, max = 1, -1
	case '?':
		min, max = 0, 1
	case '{':
		if min, max, ok, err = p.count(); err != nil || !ok {
			return 0, 0, false, false, err
		}
	default:
		return 0, 0, false, false, nil
	}
	p.i++
	if p.i < len(p.src) && p.src[p.i] == '?' {
		lazy = true
		p.i++
	}
	return min, max, lazy, true, nil
}

// maxRepeat：Python 的 sre.MAXREPEAT（2**32-1）。量词里的数字到了这个数，Python 报 OverflowError。
const maxRepeat = 1<<32 - 1

// count：{ 处试着读量词——{n} {n,} {n,m} {,m} {,}：下限省略就是 0，上限省略就是不封顶。
// 不是量词（直接是 {}，或者后面没有 }）就把 { 当普通字符：ok=false，读过的位置退回去。
func (p *parser) count() (min, max int, ok bool, err error) {
	at := p.i
	defer func() {
		if err != nil || !ok {
			p.i = at
		}
	}()
	p.i++
	if p.i < len(p.src) && p.src[p.i] == '}' {
		return 0, 0, false, nil
	}
	lo := p.number()
	hi, max := lo, lo.n
	if p.i < len(p.src) && p.src[p.i] == ',' {
		p.i++
		if hi = p.number(); hi.missing {
			max = -1
		} else {
			max = hi.n
		}
	}
	if p.i >= len(p.src) || p.src[p.i] != '}' {
		return 0, 0, false, nil
	}
	if lo.big || hi.big {
		return 0, 0, false, p.errorAt(at, "the repetition number is too large")
	}
	if !hi.missing && lo.n > hi.n {
		return 0, 0, false, p.errorAt(at, "min repeat greater than max repeat")
	}
	return lo.n, max, true, nil
}

// num：量词里的一串数字。missing：这里没写数字；big：数字大到 Python 也报错。
type num struct {
	n       int
	missing bool
	big     bool
}

// number：一串十进制数字，读过之后 p.i 停在数字后面。
func (p *parser) number() num {
	j := p.i
	for j < len(p.src) && '0' <= p.src[j] && p.src[j] <= '9' {
		j++
	}
	if j == p.i {
		return num{missing: true}
	}
	value, err := strconv.Atoi(string(p.src[p.i:j]))
	p.i = j
	if err != nil {
		return num{big: true}
	}
	return num{n: value, big: uint64(value) >= maxRepeat}
}

// atom：一项的单体。
func (p *parser) atom() (node, error) {
	r := p.src[p.i]
	switch r {
	case '(':
		return p.group()
	case '[':
		return p.class()
	case '.':
		p.i++
		return dot{}, nil
	case '^':
		p.i++
		return assertBegin, nil
	case '$':
		p.i++
		return assertEndFlex, nil
	case '\\':
		return p.escapeNode()
	case '*', '+', '?':
		return nil, p.errorAt(p.i, "nothing to repeat")
	case '{':
		at := p.i
		if _, _, ok, err := p.count(); err != nil {
			return nil, err
		} else if ok {
			return nil, p.errorAt(at, "nothing to repeat")
		}
	}
	p.i++
	return &lits{rs: []rune{r}}, nil
}

// group：(…)、(?:…)、环视、注释。捕获组这里不取组，等同非捕获组。
func (p *parser) group() (node, error) {
	open := p.i
	p.i++
	var behind, neg, isLook bool
	if p.i < len(p.src) && p.src[p.i] == '?' {
		p.i++
		if p.i >= len(p.src) {
			return nil, p.errorAt(open, "unexpected end of pattern")
		}
		switch p.src[p.i] {
		case ':':
			p.i++
		case '=':
			isLook, p.i = true, p.i+1
		case '!':
			isLook, neg, p.i = true, true, p.i+1
		case '<':
			if p.i+1 >= len(p.src) || (p.src[p.i+1] != '=' && p.src[p.i+1] != '!') {
				return nil, p.errorAt(open, "unsupported: named groups")
			}
			behind, isLook, neg = true, true, p.src[p.i+1] == '!'
			p.i += 2
		case '#':
			for p.i < len(p.src) && p.src[p.i] != ')' {
				p.i++
			}
			if p.i >= len(p.src) {
				return nil, p.errorAt(open, "missing ), unterminated comment")
			}
			p.i++
			return empty{}, nil
		default:
			return nil, p.errorAt(open, "unsupported: flags / named groups / conditionals")
		}
	}
	body, err := p.alternation()
	if err != nil {
		return nil, err
	}
	if p.i >= len(p.src) || p.src[p.i] != ')' {
		return nil, p.errorAt(open, "missing ), unterminated subpattern")
	}
	p.i++
	if isLook {
		return &look{behind: behind, neg: neg, body: body}, nil
	}
	return body, nil
}

// class：[...]。第一个位置上的 ] 是普通字符；区间两端都是单个字符，类别不能当端点。
func (p *parser) class() (node, error) {
	open := p.i
	p.i++
	n := &class{}
	if p.i < len(p.src) && p.src[p.i] == '^' {
		n.neg, p.i = true, p.i+1
	}
	items := 0
	var ranges []rrange
	for {
		if p.i >= len(p.src) {
			return nil, p.errorAt(open, "unterminated character set")
		}
		if p.src[p.i] == ']' && items > 0 {
			break
		}
		at := p.i
		lo, cat, err := p.classItem()
		if err != nil {
			return nil, err
		}
		items++
		// 后面不是区间（是 -] 的话这个 - 是普通字符）
		if p.i+1 >= len(p.src) || p.src[p.i] != '-' || p.src[p.i+1] == ']' {
			if cat != nil {
				n.cats = append(n.cats, cat)
			} else {
				ranges = append(ranges, rrange{lo: lo, hi: lo})
			}
			continue
		}
		// 区间：两端都得是单个字符，类别不能当端点；上端点不能小于下端点
		p.i++
		hi, cat2, err := p.classItem()
		if err != nil {
			return nil, err
		}
		if cat != nil || cat2 != nil || lo > hi {
			return nil, p.errorAt(at, "bad character range")
		}
		items++
		ranges = append(ranges, rrange{lo: lo, hi: hi})
	}
	p.i++
	n.ranges = merged(ranges)
	return n, nil
}

// classItem：字符类里的一项——单个字符，或 \d \s \w 这类类别。
func (p *parser) classItem() (r rune, cat func(rune) bool, err error) {
	if p.src[p.i] != '\\' {
		r, p.i = p.src[p.i], p.i+1
		return r, nil, nil
	}
	e, err := p.escaped(true)
	if err != nil {
		return 0, nil, err
	}
	return e.r, e.cat, nil
}

// merged：区间排序，并掉重叠与相接的。
func merged(ranges []rrange) []rrange {
	slices.SortFunc(ranges, func(a, b rrange) int { return cmp.Compare(a.lo, b.lo) })
	out := ranges[:0]
	for _, r := range ranges {
		if n := len(out); n > 0 && r.lo <= out[n-1].hi+1 {
			out[n-1].hi = max(out[n-1].hi, r.hi)
		} else {
			out = append(out, r)
		}
	}
	return out
}

// escapeNode：字符类之外的转义——类别是只含这一类的字符类，断言是断言，其余是单个字符。
func (p *parser) escapeNode() (node, error) {
	e, err := p.escaped(false)
	if err != nil {
		return nil, err
	}
	switch {
	case e.cat != nil:
		return &class{cats: []func(rune) bool{e.cat}}, nil
	case e.asrt != 0:
		return e.asrt, nil
	}
	return &lits{rs: []rune{e.r}}, nil
}

// esc：反斜杠转义读出来的东西——三者之一：单个字符、字符类别、零宽断言。
type esc struct {
	r    rune
	cat  func(rune) bool
	asrt assertion
}

// escaped：\ 之后的部分。inClass：在字符类里（\b 是退格，\B 与 \A \Z 是错的，数字 1–7 开头的是八进制、8 9 是错的）。
func (p *parser) escaped(inClass bool) (esc, error) {
	at := p.i
	p.i++
	if p.i >= len(p.src) {
		return esc{}, p.errorAt(at, "bad escape (end of pattern)")
	}
	r := p.src[p.i]
	p.i++
	switch r {
	case 'd':
		return esc{cat: isDigit}, nil
	case 'D':
		return esc{cat: notCat(isDigit)}, nil
	case 's':
		return esc{cat: py.IsSpace}, nil
	case 'S':
		return esc{cat: notCat(py.IsSpace)}, nil
	case 'w':
		return esc{cat: isWord}, nil
	case 'W':
		return esc{cat: notCat(isWord)}, nil
	case 'b':
		if inClass {
			return esc{r: '\b'}, nil
		}
		return esc{asrt: assertWord}, nil
	case 'B', 'A', 'Z':
		if inClass {
			return esc{}, p.errorAt(at, "bad escape \\%c in character class", r)
		}
		switch r {
		case 'B':
			return esc{asrt: assertNotWord}, nil
		case 'A':
			return esc{asrt: assertBegin}, nil
		}
		return esc{asrt: assertEnd}, nil
	case 'n':
		return esc{r: '\n'}, nil
	case 't':
		return esc{r: '\t'}, nil
	case 'r':
		return esc{r: '\r'}, nil
	case 'f':
		return esc{r: '\f'}, nil
	case 'v':
		return esc{r: '\v'}, nil
	case 'a':
		return esc{r: '\a'}, nil
	case 'x':
		value, err := p.hex(2, at)
		return esc{r: value}, err
	case 'u':
		value, err := p.hex(4, at)
		return esc{r: value}, err
	case 'U':
		value, err := p.hex(8, at)
		return esc{r: value}, err
	case 'N':
		return esc{}, p.errorAt(at, "unsupported: \\N{…}")
	}
	switch {
	case r == '0':
		// 八进制：\0 后面最多再跟两位（\0 \07 \077），没有超范围这一说
		value := r - '0'
		for k := 0; k < 2 && p.octDigit(); k++ {
			value, p.i = value*8+(p.src[p.i]-'0'), p.i+1
		}
		return esc{r: value}, nil
	case '1' <= r && r <= '9':
		// 类外：三位都是八进制数字才是八进制字面量（\123 = S）；否则是组引用（\12x 是第 12 组，x 另算）。
		// 组引用这里不做。类里没有组引用：1–7 开头的是八进制，8 9 是错的
		if !inClass && p.i < len(p.src) && isDigit(p.src[p.i]) {
			second := p.src[p.i]
			p.i++
			if r <= '7' && second <= '7' && p.octDigit() {
				third := p.src[p.i]
				p.i++
				value := (r-'0')*64 + (second-'0')*8 + (third - '0')
				if value > 0o377 {
					return esc{}, p.octalRange(at)
				}
				return esc{r: value}, nil
			}
			return esc{}, p.errorAt(at, "unsupported: backreference \\%s", string(p.src[at+1:p.i]))
		}
		if inClass {
			if r > '7' {
				return esc{}, p.errorAt(at, "bad escape \\%c", r)
			}
			value := r - '0'
			for k := 0; k < 2 && p.octDigit(); k++ {
				value, p.i = value*8+(p.src[p.i]-'0'), p.i+1
			}
			if value > 0o377 {
				return esc{}, p.octalRange(at)
			}
			return esc{r: value}, nil
		}
		return esc{}, p.errorAt(at, "unsupported: backreference \\%c", r)
	case isASCIIAlnum(r):
		return esc{}, p.errorAt(at, "bad escape \\%c", r)
	}
	// 标点：就是它本身（\. \- \] \{ 这些）
	return esc{r: r}, nil
}

// octDigit：这里是不是八进制数字。
func (p *parser) octDigit() bool {
	return p.i < len(p.src) && '0' <= p.src[p.i] && p.src[p.i] <= '7'
}

// octalRange：三位八进制超过了 0o377。
func (p *parser) octalRange(at int) error {
	return p.errorAt(at, "octal escape value \\%s outside of range 0-0o377", string(p.src[at+1:p.i]))
}

// hex：\xHH、\uHHHH、\UHHHHHHHH 的十六进制部分，必须正好 n 位。
func (p *parser) hex(n int, at int) (rune, error) {
	if p.i+n > len(p.src) {
		return 0, p.errorAt(at, "incomplete escape")
	}
	value, err := strconv.ParseUint(string(p.src[p.i:p.i+n]), 16, 32)
	if err != nil {
		return 0, p.errorAt(at, "incomplete escape")
	}
	p.i += n
	if value > utf8.MaxRune {
		// Python 这里是 chr() 抛 ValueError、落到「bad escape」——文案跟着它
		return 0, p.errorAt(at, "bad escape \\%s", string(p.src[at:p.i]))
	}
	return rune(value), nil
}

func isASCIIAlnum(r rune) bool {
	return '0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z'
}
