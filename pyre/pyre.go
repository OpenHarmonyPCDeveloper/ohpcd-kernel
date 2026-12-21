// Package pyre 是 Python re 的一个子集在 Go 里的实现（回溯匹配，匹配结果与 Python 一致）。
//
// 为什么要自己写：Go 标准库的 regexp 是 RE2——不支持环视，\b / \w / \s / \d 只认 ASCII；而控制面的
// 提示注入筛查（approval 包）靠的正是这几样：Unicode 词边界、负向前瞻、负向后顾。那里的正则模式串逐字
// 照搬，只能带一个按 Python 语义走的引擎。
//
// 支持的范围（够用即可；不在范围内的写法编译时报错，不猜）：
//
//	字面量（含 \n \t 这类转义、\xHH \uHHHH \UHHHHHHHH、八进制 \0 \07 \077 \123）、.（换行以外的任意字符）、
//	字符类 [...]（取反、区间、\d \s \w 及其大写取反）
//	分组 (?:…) 与 (…)（不取组，等同非捕获组）
//	量词 * + ? {n} {n,} {n,m} {,m} {,}，后面加 ? 是惰性
//	锚点 ^ $ \A \Z——没有 MULTILINE / DOTALL：^ 只在串首，$ 在串尾或末尾换行之前
//	断言 \b \B——照 Python 3.12：空串上 \B 不成立（3.14 起成立；部署的是 3.12，金样在它上面录）
//	环视 (?=…) (?!…) (?<=…) (?<!…)——向后看不限宽度，比 Python 宽一点
//	注释 (?#…)——不算一项，a(?#x)* 的量词还是加在 a 上
//
// Python 拒的模式这里也拒（错的类别对得上，文案不逐字相同：模式是源码里的常量，编译不过就是程序写错了）。
// 反过来 Python 收、这里有意不做的写法，错的文案以「unsupported」开头，好区分：反向引用、命名分组、条件组、
// 内联开关（(?i) 这类）、占有量词、量词化的环视、\N{…}、能匹配空的重复体（(?:a?)*、()*、套了括号的
// 断言 (?:^)* 都算）。
//
// 字符类按 Python 的 str 模式：\w = [\p{L}\p{N}_]，\d = Nd，\s = Python 认的空白（py.IsSpace）。
// 查表用的是 Go 标准库的 Unicode 数据，版本比部署的 Python 新：两边都认识的字符结论相同，
// 只差「Python 的 Unicode 版本还没分配」的那一批——全码位的对照见 approval 包的金样测试。
// 锚点 \z 是 Python 3.14 才加的，部署的是 3.12——照 3.12 拒。
//
// 匹配按字符（Python 的码点）计：返回的区间是字符下标，不是字节下标。
package pyre

import "github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"

// Regexp：编译好的模式。
type Regexp struct {
	src  string
	root node
	minW int // 整个模式最少要吃掉几个字符（search 时尾部不够长就不必再试）
}

// Compile：编译模式；写错了返回 *SyntaxError（Python 那边是 re.error）。
func Compile(pattern string) (*Regexp, error) {
	p := &parser{src: []rune(pattern)}
	root, err := p.alternation()
	if err != nil {
		return nil, err
	}
	if p.i < len(p.src) {
		// alternation 只会被没配对的 ) 挡住
		return nil, p.errorAt(p.i, "unbalanced parenthesis")
	}
	minW, _ := root.width()
	return &Regexp{src: pattern, root: root, minW: minW}, nil
}

// MustCompile：模式是写在源码里的常量，编译不过就是程序写错了——直接 panic。
func MustCompile(pattern string) *Regexp {
	re, err := Compile(pattern)
	if err != nil {
		panic(err)
	}
	return re
}

// String：模式原文（Python 的 pattern.pattern）。
func (re *Regexp) String() string { return re.src }

// Search：re.search——从左往右找第一个能匹配的起点；同一个起点上先找到的那条路径算数
// （量词贪婪 / 惰性、分支先后都按 Python 的回溯顺序）。
func (re *Regexp) Search(s string) (start, end int, ok bool) {
	return re.search(py.Runes(s))
}

// SearchRunes：同 Search，字符序列已经切好的时候用（省得一个文本切多遍）。
func (re *Regexp) SearchRunes(rs []rune) (start, end int, ok bool) {
	return re.search(rs)
}

func (re *Regexp) search(rs []rune) (start, end int, ok bool) {
	m := &matcher{rs: rs}
	for start := 0; start+re.minW <= len(rs); start++ {
		if re.root.match(m, start, stopAt(&end)) {
			return start, end, true
		}
	}
	return 0, 0, false
}

// Match：re.match——只从第 0 个字符起试。
func (re *Regexp) Match(s string) (start, end int, ok bool) {
	return re.match(py.Runes(s))
}

// MatchRunes：同 Match。
func (re *Regexp) MatchRunes(rs []rune) (start, end int, ok bool) {
	return re.match(rs)
}

func (re *Regexp) match(rs []rune) (start, end int, ok bool) {
	if re.minW > len(rs) || !re.root.match(&matcher{rs: rs}, 0, stopAt(&end)) {
		return 0, 0, false
	}
	return 0, end, true
}

// FullMatch：re.fullmatch——整个文本恰好是一次匹配。
func (re *Regexp) FullMatch(s string) bool {
	return re.fullMatch(py.Runes(s))
}

// FullMatchRunes：同 FullMatch。
func (re *Regexp) FullMatchRunes(rs []rune) bool {
	return re.fullMatch(rs)
}

func (re *Regexp) fullMatch(rs []rune) bool {
	if re.minW > len(rs) {
		return false
	}
	n := len(rs)
	return re.root.match(&matcher{rs: rs}, 0, func(p int) bool { return p == n })
}

// FindAll：re.finditer——从左往右一串不重叠的匹配区间。上一个匹配是空的，紧挨着它的那个起点只认非空匹配
// （Python 3.7 起：非空匹配可以紧跟在一个空匹配之后），再往后的起点又可以是空的。
func (re *Regexp) FindAll(s string) [][2]int {
	return re.findAll(py.Runes(s))
}

// FindAllRunes：同 FindAll。
func (re *Regexp) FindAllRunes(rs []rune) [][2]int {
	return re.findAll(rs)
}

func (re *Regexp) findAll(rs []rune) [][2]int {
	var out [][2]int
	m := &matcher{rs: rs}
	for pos, mustAdvance := 0, false; pos <= len(rs); {
		found := false
		for start := pos; start+re.minW <= len(rs); start++ {
			var end int
			accept := cont(stopAt(&end))
			if start == pos && mustAdvance {
				accept = func(p int) bool {
					if p == start {
						return false
					}
					end = p
					return true
				}
			}
			if !re.root.match(m, start, accept) {
				continue
			}
			out = append(out, [2]int{start, end})
			pos, mustAdvance, found = end, end == start, true
			break
		}
		if !found {
			break
		}
	}
	return out
}

// stopAt：记下匹配的终点并停下（只要第一个结果）。
func stopAt(end *int) cont {
	return func(p int) bool {
		*end = p
		return true
	}
}
