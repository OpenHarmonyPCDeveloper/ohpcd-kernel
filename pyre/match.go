package pyre

// 匹配器：回溯。每个节点只回答一个问题——「从 pos 起我这一段能不能匹配上；能的话，后面的部分
// （续延 k）在接上的位置还能不能走通」。节点自己决定试的先后：量词贪婪的先多后少、惰性的先少后多，
// 分支按书写顺序——所以第一个走通的路径与 Python 的回溯一致。
//
// 位置一律按字符（码点）计。

import (
	"slices"
	"sort"
	"unicode"
)

// cont：后文。pos 是前面部分匹配完之后的位置；返回 true 表示整条路走通了。
type cont func(pos int) bool

type matcher struct {
	rs []rune
}

// node：模式里的一项。width 是这一项最少 / 最多吃掉几个字符（最多不限为 -1）——
// 环视向后看要知道往前数多远，search 靠它跳过尾部不够长的起点。
type node interface {
	match(m *matcher, pos int, k cont) bool
	width() (min, max int)
}

// empty：空串（空分支、注释组）。
type empty struct{}

func (empty) match(_ *matcher, pos int, k cont) bool { return k(pos) }
func (empty) width() (int, int)                      { return 0, 0 }

// lits：连着的字面量字符（解析时把相邻的单个字符合并进来，匹配时不用层层递归）。
type lits struct{ rs []rune }

// eat：从 pos 起吃掉这几个字符。
func (n *lits) eat(m *matcher, pos int) (int, bool) {
	end := pos + len(n.rs)
	if end > len(m.rs) || !slices.Equal(m.rs[pos:end], n.rs) {
		return pos, false
	}
	return end, true
}

func (n *lits) match(m *matcher, pos int, k cont) bool {
	end, ok := n.eat(m, pos)
	return ok && k(end)
}

func (n *lits) width() (int, int) { return len(n.rs), len(n.rs) }

// dot：. —— 换行以外的任意字符（没有 DOTALL）。
type dot struct{}

func (dot) match(m *matcher, pos int, k cont) bool {
	if pos >= len(m.rs) || m.rs[pos] == '\n' {
		return false
	}
	return k(pos + 1)
}

func (dot) width() (int, int) { return 1, 1 }

// class：字符类 [...]。普通字符收进有序、不相交的区间表，\d \s \w 这类记成判定函数。
type class struct {
	neg    bool
	ranges []rrange
	cats   []func(rune) bool
}

// rrange：闭区间。
type rrange struct{ lo, hi rune }

func (n *class) has(r rune) bool {
	for _, f := range n.cats {
		if f(r) {
			return true
		}
	}
	i := sort.Search(len(n.ranges), func(i int) bool { return n.ranges[i].hi >= r })
	return i < len(n.ranges) && n.ranges[i].lo <= r
}

func (n *class) match(m *matcher, pos int, k cont) bool {
	if pos >= len(m.rs) || n.has(m.rs[pos]) == n.neg {
		return false
	}
	return k(pos + 1)
}

func (n *class) width() (int, int) { return 1, 1 }

// isWord：Python 的 \w——字母、数字、下划线（str.isalnum() 加下划线）。
func isWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r)
}

// isDigit：Python 的 \d——十进制数字（Nd）。
func isDigit(r rune) bool { return unicode.IsDigit(r) }

// notCat：类别的取反（\W \S \D）。
func notCat(f func(rune) bool) func(rune) bool {
	return func(r rune) bool { return !f(r) }
}

// cat：依次匹配的几项。
type cat struct{ nodes []node }

func (n *cat) match(m *matcher, pos int, k cont) bool { return n.rest(m, pos, 0, k) }

// rest：第 i 项起的后半截。开头的字面量直接吃掉，不成闭包。
func (n *cat) rest(m *matcher, pos, i int, k cont) bool {
	for ; i < len(n.nodes); i++ {
		next, ok := n.nodes[i].(*lits)
		if !ok {
			break
		}
		if pos, ok = next.eat(m, pos); !ok {
			return false
		}
	}
	if i == len(n.nodes) {
		return k(pos)
	}
	return n.nodes[i].match(m, pos, func(p int) bool { return n.rest(m, p, i+1, k) })
}

func (n *cat) width() (int, int) {
	lo, hi := 0, 0
	for _, sub := range n.nodes {
		l, h := sub.width()
		lo = satAdd(lo, l)
		if h < 0 || hi < 0 {
			hi = -1
		} else {
			hi = satAdd(hi, h)
		}
	}
	return lo, hi
}

// huge：宽度算到这个数就封顶。量词里的数字可以到 2**32-2，嵌套几层乘出来会超出 int；宽度只在 search 时
// 当剪枝的下界用（环视向后看还拿它当枚举上限），封顶只会少剪、不会剪错。
const huge = 1 << 40

// satAdd：到 huge 封顶的加法（两个操作数都不超过 huge）。
func satAdd(a, b int) int {
	if a+b > huge {
		return huge
	}
	return a + b
}

// satMul：到 huge 封顶的乘法（两个操作数都不超过 huge，或者其中一个是量词次数）。
func satMul(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	if a > huge/b {
		return huge
	}
	return a * b
}

// alt：分支 |，按书写顺序试。
type alt struct{ nodes []node }

func (n *alt) match(m *matcher, pos int, k cont) bool {
	for _, sub := range n.nodes {
		if sub.match(m, pos, k) {
			return true
		}
	}
	return false
}

func (n *alt) width() (int, int) {
	lo, hi := 0, 0
	for i, sub := range n.nodes {
		l, h := sub.width()
		if i == 0 || l < lo {
			lo = l
		}
		if h < 0 {
			hi = -1
		} else if hi >= 0 && h > hi {
			hi = h
		}
	}
	return lo, hi
}

// rep：重复体 min 到 max 次（max < 0 表示不限）；lazy 为惰性。
// 重复体至少吃一个字符——能匹配空的重复体解析时就拒了（(?:a?)* 这类，语义不保证）。
type rep struct {
	min, max int
	lazy     bool
	body     node
}

func (n *rep) match(m *matcher, pos int, k cont) bool {
	if n.lazy {
		return n.least(m, pos, 0, k)
	}
	return n.most(m, pos, 0, k)
}

// most：贪婪——次数不够必须再匹配一次；够了也先试着多匹配一次，不行再接后文。
func (n *rep) most(m *matcher, pos, count int, k cont) bool {
	more := func(p int) bool { return n.most(m, p, count+1, k) }
	if count < n.min {
		return n.body.match(m, pos, more)
	}
	if (n.max < 0 || count < n.max) && n.body.match(m, pos, more) {
		return true
	}
	return k(pos)
}

// least：惰性——够次数就先接后文，后文走不通再多匹配一次。
func (n *rep) least(m *matcher, pos, count int, k cont) bool {
	if count < n.min {
		return n.body.match(m, pos, func(p int) bool { return n.least(m, p, count+1, k) })
	}
	if k(pos) {
		return true
	}
	if n.max < 0 || count < n.max {
		return n.body.match(m, pos, func(p int) bool { return n.least(m, p, count+1, k) })
	}
	return false
}

func (n *rep) width() (int, int) {
	l, h := n.body.width()
	if h < 0 || n.max < 0 {
		return satMul(n.min, l), -1
	}
	return satMul(n.min, l), satMul(n.max, h)
}

// assertion：零宽断言。
type assertion uint8

const (
	assertWord    assertion = iota + 1 // \b
	assertNotWord                      // \B
	assertBegin                        // ^ 与 \A：串首
	assertEndFlex                      // $：串尾，或末尾换行之前
	assertEnd                          // \Z：串尾
)

func (a assertion) match(m *matcher, pos int, k cont) bool {
	ok := false
	switch a {
	case assertWord, assertNotWord:
		before := pos > 0 && isWord(m.rs[pos-1])
		after := pos < len(m.rs) && isWord(m.rs[pos])
		ok = before != after
		if a == assertNotWord {
			// Python 3.12：空串上 \B 一律不成立（不管在哪个位置），非空串才是 \b 的否定。
			// 3.14 起空串上也成立（金样里 13 条用例就是这一个差别）——部署的是 3.12，照 3.12。
			ok = len(m.rs) > 0 && !ok
		}
	case assertBegin:
		ok = pos == 0
	case assertEndFlex:
		ok = pos == len(m.rs) || (pos == len(m.rs)-1 && m.rs[pos] == '\n')
	case assertEnd:
		ok = pos == len(m.rs)
	}
	return ok && k(pos)
}

func (assertion) width() (int, int) { return 0, 0 }

// look：环视。behind 向后看，neg 取反。本身不吃字符。
type look struct {
	behind bool
	neg    bool
	body   node
}

// yes：只要子模式匹配得上，不问吃到了哪里。
func yes(int) bool { return true }

func (n *look) match(m *matcher, pos int, k cont) bool {
	if n.seen(m, pos) == n.neg {
		return false
	}
	return k(pos)
}

// seen：从这个位置往前（或往后）看，子模式成不成立。
func (n *look) seen(m *matcher, pos int) bool {
	if !n.behind {
		return n.body.match(m, pos, yes)
	}
	// 向后看：不知道子模式有多长，把可能的每个起点都试一遍——以 pos 收尾才算
	lo, hi := n.body.width()
	if hi < 0 || hi > pos {
		hi = pos
	}
	for length := lo; length <= hi; length++ {
		start := pos - length
		if n.body.match(m, start, func(p int) bool { return p == pos }) {
			return true
		}
	}
	return false
}

func (n *look) width() (int, int) { return 0, 0 }
