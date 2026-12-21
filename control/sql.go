package control

// Package control 是控制面的应用层装配：配置、数据库连接、SQL 绑定展开、迁移。
// 业务逻辑在下面的子包里（domain / audit / credential / lease …），这里只有它们共用的基础设施。
//
//	config.go      环境变量 + .env，启动即校验，校验报错不回显密钥
//	db.go          连接池（10 常驻 + 10 溢出、取连接先探活、30 分钟回收）
//	sql.go         SQL 里的 `:name` 绑定在启动时展开成 `$n`
//	migrate.go  内嵌迁移 SQL，按 version 登记，幂等

import (
	"fmt"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Stmt：一条带 `:name` 绑定的 SQL，
// 启动时展开成 PostgreSQL 的 `$n`——同名参数只占一个位置，按首次出现的顺序编号。
//
// 为什么不用 pgx 自带的 `@name`：认领 SQL 里有 `<@`（jsonb 包含）运算符，与 `@` 绑定冲突；
// 而且 SQL 文本保持与金样逐字相同，对照时才能直接比。
type Stmt struct {
	Src   string   // 原文（报错时用）
	SQL   string   // 展开后的 SQL
	Names []string // $1…$n 对应的名字
}

// MustCompile：模块加载时编译一条 SQL。SQL 写错了在这里就炸（启动失败），不等第一个请求。
func MustCompile(src string) *Stmt {
	s, err := Compile(src)
	if err != nil {
		panic("control: SQL 绑定展开失败: " + err.Error() + "\n" + src)
	}
	return s
}

// Compile：把 `:name` 展开成 `$n`。规则与 SQLAlchemy text() 的绑定正则一致：
//
//	(?<![:\w\x5c]):(\w+)(?!:)
//
// 即：前面是 `:` / 字母数字下划线 / 反斜杠的不算绑定，后面紧跟 `:` 的也不算（所以 `::type` 类型转换、
// `a:b` 这类写法原样保留）；`\:` 转义成字面冒号。字符串字面量、引号标识符、
// 注释、美元引号里的内容一律不碰。
func Compile(src string) (*Stmt, error) {
	var b strings.Builder
	b.Grow(len(src) + 16)
	var names []string
	index := map[string]int{}
	n := len(src)
	i := 0
	var prev byte // 上一个读过的原文字节（初始 0）
	for i < n {
		c := src[i]
		switch {
		case c == '\'':
			// 字符串字面量：'' 是转义的单引号
			b.WriteByte(c)
			i++
			for i < n {
				if src[i] == '\'' {
					if i+1 < n && src[i+1] == '\'' {
						b.WriteString("''")
						i += 2
						continue
					}
					b.WriteByte('\'')
					i++
					break
				}
				b.WriteByte(src[i])
				i++
			}
		case c == '"':
			// 引号标识符："" 是转义的双引号
			b.WriteByte(c)
			i++
			for i < n {
				if src[i] == '"' {
					if i+1 < n && src[i+1] == '"' {
						b.WriteString(`""`)
						i += 2
						continue
					}
					b.WriteByte('"')
					i++
					break
				}
				b.WriteByte(src[i])
				i++
			}
		case c == '-' && i+1 < n && src[i+1] == '-':
			// 行注释到行尾（换行符留在注释外，保持原样）
			for i < n && src[i] != '\n' {
				b.WriteByte(src[i])
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			// 块注释（PostgreSQL 支持嵌套）
			depth := 0
			for i < n {
				if i+1 < n && src[i] == '/' && src[i+1] == '*' {
					depth++
					b.WriteString("/*")
					i += 2
					continue
				}
				if i+1 < n && src[i] == '*' && src[i+1] == '/' {
					depth--
					b.WriteString("*/")
					i += 2
					if depth == 0 {
						break
					}
					continue
				}
				b.WriteByte(src[i])
				i++
			}
		case c == '$' && i+1 < n && !isDigit(src[i+1]):
			// 美元引号 $tag$ … $tag$（tag 不能以数字开头；也可以是空的 $$）。$1 这类位置参数原样保留。
			j := i + 1
			for j < n && isNameByte(src[j]) {
				j++
			}
			if j < n && src[j] == '$' {
				tag := src[i : j+1]
				end := strings.Index(src[j+1:], tag)
				if end < 0 {
					return nil, fmt.Errorf("美元引号 %s 没有闭合", tag)
				}
				b.WriteString(src[i : j+1+end+len(tag)])
				i = j + 1 + end + len(tag)
			} else {
				b.WriteByte(c)
				i++
			}
		case c == '\\' && i+1 < n && src[i+1] == ':':
			// \: → 字面冒号
			b.WriteByte(':')
			i += 2
		case c == ':' && i+1 < n && src[i+1] == ':':
			// :: 类型转换
			b.WriteString("::")
			i += 2
		case c == ':' && !isBindExcludedPrev(prev):
			// 绑定：:name，name 是 \w+，且后面不能紧跟 :
			j := i + 1
			for j < n && isNameByte(src[j]) {
				j++
			}
			if j == i+1 || (j < n && src[j] == ':') {
				// 不是绑定（空名或 :name:），原样保留
				b.WriteByte(c)
				i++
				break
			}
			name := src[i+1 : j]
			pos, ok := index[name]
			if !ok {
				pos = len(names) + 1
				index[name] = pos
				names = append(names, name)
			}
			fmt.Fprintf(&b, "$%d", pos)
			i = j
		default:
			b.WriteByte(c)
			i++
		}
		if i > 0 {
			prev = src[i-1]
		}
	}
	return &Stmt{Src: src, SQL: b.String(), Names: names}, nil
}

// Args：按 `$n` 的顺序排出实参。缺任何一个名字都报错——拼错的键在第一次用到这条语句时就暴露，
// 而不是把 NULL 悄悄写进库里；多出来的键同样报错。
func (s *Stmt) Args(m map[string]any) ([]any, error) {
	if len(m) != len(s.Names) {
		// 先报缺的，再报多的（两边都只报名字，不报值——实参里可能有密钥）
		var missing []string
		for _, name := range s.Names {
			if _, ok := m[name]; !ok {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("SQL 参数缺名字: %s（语句: %s）", strings.Join(missing, ", "), headline(s.Src))
		}
		var extra []string
		for name := range m {
			found := false
			for _, want := range s.Names {
				if want == name {
					found = true
					break
				}
			}
			if !found {
				extra = append(extra, name)
			}
		}
		return nil, fmt.Errorf("SQL 参数多了名字: %s（语句: %s）", strings.Join(extra, ", "), headline(s.Src))
	}
	out := make([]any, len(s.Names))
	for i, name := range s.Names {
		out[i] = m[name]
	}
	return out, nil
}

// ArgsOf：SQL 里出现的名字（去重，按出现顺序）。测试与诊断用。
func (s *Stmt) ArgsOf() []string { return append([]string(nil), s.Names...) }

// headline：语句的第一行非空内容。SQL 文本以换行开头，直接取第一行是空的。
func headline(src string) string {
	for _, line := range strings.Split(src, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return py.Trunc(line, 60)
		}
	}
	return ""
}

func isNameByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isBindExcludedPrev：`:` 前面是 `:` / 反斜杠 / 名字字符时不是绑定（SQLAlchemy 的 (?<![:\w\x5c])）。
// 只看 ASCII：`中文:x` 这种写法在 SQL 里不会出现。
func isBindExcludedPrev(prev byte) bool {
	return prev == ':' || prev == '\\' || isNameByte(prev)
}
