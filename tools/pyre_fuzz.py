"""pyre 的随机模式生成器（差分对拍用）。

正式的金样由同目录的 record_control_truth.py --pyre-out 在测试机上生成：用这个文件、按固定种子；开发时在本机跑
差分脚本用的是同一个文件、同一个种子。金样里记的是生成出来的用例本身（模式 + 文本），Go 那边回放用例，不重新生成
（标准库只保证 random() 的序列跨版本不变，choice / sample / shuffle 不保证）。

gen_cases：只生成 pyre 支持的那个子集——字面量、.、字符类、分支、(?:…) 与 (…)、量词（含惰性与 {,n} 写法）、
锚点 ^ $ \\A \\Z、断言 \\b \\B、环视（向后看只用定宽的）。量词的重复体一律至少吃一个字符（pyre 把「能匹配空的
重复体」拒了）。两边都必须编译得过，结果必须相同。

gen_mutants：把合法模式改一两处，多半是坏模式。Python 拒的 pyre 也必须拒；两边都收的比结果；Python 收、
pyre 以「unsupported」拒的算已知限制，单列。

gen_edges：手写的边角用例（不随机）——锚点与断言在空串 / 换行上的表现、字符类的各种写法、量词的每种形式与惰性、
空匹配在 findall 里怎么往前走、环视、注释与分组、字面量转义、Unicode 的词 / 数字 / 空白。每条都该两边都编译得过、
结果相同。标准库 re 跨版本改过的行为（\\B 在空串上成不成立）靠这一批钉住。

同一个种子、同一个 Python 版本生成同一批。当脚本跑只是开发时自检（只出合法批）：
    python -I -X utf8 pyre_fuzz.py <用例数> <每个用例的文本数> <输出 json>   （只读，不碰仓库文件）
"""

from __future__ import annotations

import json
import random
import sys

# 不用转义就能写进模式的字符（字符类里不能用 -：会跟后面的字符连成区间）
PLAIN = "abdc1 _~-#/=:,é中añ"
CLASS_CHARS = "abdc1 _~#/=:,é中añ"
# 要转义的写法：模式里的样子 → 匹配到的字符
ESCAPED = [
    ("\\n", "\n"), ("\\t", "\t"), ("\\r", "\r"), ("\\f", "\f"), ("\\v", "\v"),
    ("\\.", "."), ("\\{", "{"), ("\\}", "}"), ("\\(", "("), ("\\)", ")"), ("\\[", "["), ("\\]", "]"),
    ("\\|", "|"), ("\\^", "^"), ("\\$", "$"), ("\\*", "*"), ("\\+", "+"), ("\\?", "?"), ("\\\\", "\\"),
    ("\\x41", "A"), ("\\u00e9", "é"),
]
# 文本字母表：各种边角（词边界、空白、换行、非 ASCII、组合符号）
ALPHABETS = ["ab", "abc", "abc ", "a b\nc", "abé中", "aA1_", " .-", "a1 é", "\t\n\r ", "a\u00a0b", "x\u0301y", "{|}"]
# solid 后面能跟的量词：下限至少是 1，整体才仍然至少吃一个字符（下限是 0 的放 NULLABLE_QUANT，只能包在
# nullable_repeat 里——那层结果不能再被套量词）
SOLID_QUANT = ["+", "{2}", "{1,2}", "{2,}", "{3}", "{1}"]
# 次数从 0 起的量词（{,n} 就是 {0,n}）
NULLABLE_QUANT = ["*", "?", "{0,3}", "{,3}", "{,2}", "{,}", "{0,1}"]
# 字符类里带区间的写法（两端都是单个字符；类别后面只能跟普通字符或 -]）
CLASS_TAILS = [".-", "a-c", "\\-_", "a-c1-3", "\\x41-\\x43", "\\n-\\r", "\\--/", "-", "a-"]
# 变体用的字符：语法符号加上转义的开头字母
MUTANT_CHARS = list("\\()[]{}*+?|-.^$,:!=<>#&~01awdsPSNxuU8")


class Gen:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.literal_chars: list[str] = []  # 模式里出现过的字面量字符——生成文本时偏向用它们

    def pick(self, items):
        return self.rng.choice(items)

    # ── 叶子 ────────────────────────────────────────────────────────────────────

    def one_char(self) -> str:
        """恰好一个字符的字面量（转义写法或原样）。"""
        if self.rng.random() < 0.25:
            esc, ch = self.pick(ESCAPED)
        else:
            ch = self.pick(PLAIN)
            esc = ch
        self.literal_chars.append(ch)
        return esc

    def literal(self) -> str:
        return "".join(self.one_char() for _ in range(2 if self.rng.random() < 0.2 else 1))

    def klass(self) -> str:
        parts: list[str] = []
        kind = self.rng.random()
        if kind < 0.3:
            parts.append("".join(self.rng.sample(["\\w", "\\d", "\\s", "\\W", "\\D", "\\S"], self.rng.randint(1, 3))))
            if self.rng.random() < 0.6:
                parts.append(self.pick(CLASS_TAILS))
        elif kind < 0.6:
            lo, hi = sorted(self.rng.sample("abcdefgz0139", 2))
            parts.append(f"{lo}-{hi}")
            if self.rng.random() < 0.5:
                parts.append(self.pick(CLASS_CHARS))
        else:
            parts.append("".join(self.rng.sample(CLASS_CHARS, self.rng.randint(1, 4))))
            if self.rng.random() < 0.15:
                parts.append(self.pick(CLASS_TAILS))
        body = "".join(parts)
        if self.rng.random() < 0.15:
            body = "]" + body  # 第一个位置上的 ] 是普通字符
        if self.rng.random() < 0.3:
            body = "^" + body
        return "[" + body + "]"

    def leaf(self) -> str:
        return self.literal() if self.rng.random() < 0.5 else (self.klass() if self.rng.random() < 0.75 else ".")

    # ── 组合 ────────────────────────────────────────────────────────────────────

    def solid(self, depth: int) -> str:
        """至少吃一个字符的项。"""
        r = self.rng.random()
        if depth <= 0 or r < 0.3:
            return self.leaf()
        if r < 0.5:
            # 依次：至少一段是 solid，其余随意
            parts = [self.solid(depth - 1)]
            for _ in range(self.rng.randint(0, 2)):
                parts.append(self.any(depth - 1) if self.rng.random() < 0.35 else self.solid(depth - 1))
            self.rng.shuffle(parts)
            return "".join(parts)
        if r < 0.65:
            # 分支：每条都 solid
            n = self.rng.randint(2, 3)
            body = "|".join(self.solid(depth - 1) for _ in range(n))
            return ("(" if self.rng.random() < 0.3 else "(?:") + body + ")"
        # 重复：次数至少一次，所以不管重复体宽窄，整体至少吃一个字符
        return "(?:" + self.solid(depth - 1) + ")" + self.pick(SOLID_QUANT) + ("?" if self.rng.random() < 0.4 else "")

    def nullable_repeat(self, depth: int) -> str:
        return "(?:" + self.solid(depth - 1) + ")" + self.pick(NULLABLE_QUANT) + ("?" if self.rng.random() < 0.4 else "")

    def any(self, depth: int) -> str:
        """可以不吃字符的项。"""
        r = self.rng.random()
        if r < 0.55:
            return self.solid(depth)
        if r < 0.7:
            return self.pick(["^", "$", "\\A", "\\Z", "\\b", "\\B"])
        if r < 0.85:
            return self.pick(["(?=", "(?!"]) + self.solid(max(depth - 1, 0)) + ")"
        if r < 0.92 and depth > 0:
            return self.nullable_repeat(depth)
        # 向后看：定宽——每条分支都是 width 个单字符项
        width = self.rng.randint(1, 2)
        body = "|".join("".join(self.one_char() if self.rng.random() < 0.6 else self.klass() for _ in range(width))
                        for _ in range(self.rng.randint(1, 2)))
        return self.pick(["(?<=", "(?<!"]) + body + ")"

    def top(self) -> str:
        out = "".join(self.any(3) for _ in range(self.rng.randint(1, 3)))
        if self.rng.random() < 0.25:
            out += "|" + "".join(self.any(3) for _ in range(self.rng.randint(1, 2)))
        return out

    def text(self) -> str:
        if self.literal_chars and self.rng.random() < 0.45:
            # 偏向用模式里的字面量字符
            pool = "".join(self.literal_chars) + self.pick(ALPHABETS)
        else:
            pool = self.pick(ALPHABETS)
        n = self.rng.choice([0, 1, 1, 2, 3, 4, 5, 6, 8, 10])
        return "".join(self.rng.choice(pool) for _ in range(n))


def mutate(rng: random.Random, pattern: str) -> str:
    """对一个合法模式做一处改动：删一个字符 / 插一个字符 / 换一个字符 / 复制一个字符。"""
    if not pattern:
        return rng.choice(MUTANT_CHARS)
    op = rng.choice(["del", "ins", "rep", "rep", "dup"])
    at = rng.randrange(len(pattern))
    if op == "ins":
        return pattern[:at] + rng.choice(MUTANT_CHARS) + pattern[at:]
    if op == "del":
        return pattern[:at] + pattern[at + 1:]
    if op == "dup":
        return pattern[:at] + pattern[at] * 2 + pattern[at + 1:]
    return pattern[:at] + rng.choice(MUTANT_CHARS) + pattern[at + 1:]


def gen_cases(count: int, per_case: int, seed: int) -> list[list]:
    """count 个合法用例：[模式, [文本…]]。同一个种子生成同一批。"""
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        gen = Gen(rng)
        out.append([gen.top(), [gen.text() for _ in range(per_case)]])
    return out


def gen_mutants(count: int, seed: int) -> list[list]:
    """count 个变体：合法模式改一两处，每条带两段文本。"""
    rng = random.Random(seed ^ 0x5EED)
    out = []
    for _ in range(count):
        gen = Gen(rng)
        pattern = gen.top()
        texts = [gen.text() for _ in range(2)]
        pattern = mutate(rng, pattern)
        if rng.random() < 0.25:
            pattern = mutate(rng, pattern)
        out.append([pattern, texts])
    return out


# ── 手写的边角用例 ──────────────────────────────────────────────────────────────
# (模式, [文本…])。模式用原始字符串：r"\u2028" 是正则转义；文本里的特殊字符一律写转义，不手敲
# （U+2028 这种行分隔符落盘会出事）。每条都该两边都编译得过、结果相同——哪条 Python 拒了，录制器会中止。

# \b \B 在各种字符上的表现：空串、纯空白、非 ASCII、组合符号、词内
BOUNDARY_TEXTS = [
    "", "a", " ", "ab cd", "_", "\u00e9", "a\u0301", "1", "\u4e2d", "a\u00b7b", "a-b",
    "\u00a0a", "ab\u00a0", "\u1d43", "\x1c",
]

EDGES: list[tuple[str, list[str]]] = [
    # 锚点：没有 MULTILINE / DOTALL。$ 在串尾，或末尾换行之前
    (r"^", ["", "a", "\n", "ab"]),
    (r"$", ["", "a", "\n", "a\n", "\n\n", "a\nb\n", "a\nb"]),
    (r"\A", ["", "a"]),
    (r"\Z", ["", "a", "\n", "a\n"]),
    (r"^a$", ["a", "a\n", "", "aa"]),
    (r"^$", ["", "\n", "a"]),
    (r"a$", ["a", "a\n", "a\n\n", "ba", "a\nb"]),
    (r"(?:^a|b$)", ["a", "b", "ab", "ba", "b\n"]),
    (r"\n$", ["\n", "\n\n", "a\n", "\n\n\n"]),
    (r"$\n", ["\n", "", "\n\n", "a\n"]),
    (r"(?<=^)a", ["a", "ba", ""]),
    (r"(?<=a$)", ["a", "ab", "ba"]),
    (r"x(?=$)", ["x", "x\n", "xy", "x\n\n"]),
    (r"^b", ["a\nb", "b", "b\na"]),
    (r"b$", ["a\nb", "b\na", "b"]),
    (r"^.*$", ["a\nb", "ab", "", "\n", "a\n"]),
    (r"[^\n]+\n", ["ab\ncd\n", "ab", "\n"]),
    # . 不吃换行；别的都吃
    (r".", ["", "a", "\n", "\r", "\u2028", "\u2029", "\x00", "\u00e9", "\U0001f600"]),
    (r".*", ["a\nb", "\n", "", "ab\ncd"]),
    (r".+?", ["abc", "a\nb"]),
    (r"a.b", ["a\nb", "a b", "a\rb", "a\u2028b", "ab"]),
    (r".{2,3}", ["ab", "abc", "abcd", "a\nc"]),
    # \b \B（\B 在空串上不成立是 Python 3.12 的规矩）
    (r"\b", BOUNDARY_TEXTS),
    (r"\B", BOUNDARY_TEXTS),
    (r"\b", ["\u00a0", "\u202f", "\x1c"]),
    (r"\ba\b", ["a", "ab", "ba", "a b", "(a)", "_a", "\u00e9a\u00e9", "a\u00b7"]),
    (r"\Ba\B", ["xa x", "a", " a ", "bab", "a\u00b7a"]),
    (r"\b\w+\b", ["hello world", "  spaced  ", "a_b c1", "\u00e9\u4e2d x"]),
    (r"\B\w", ["ab cd", "a", " ab"]),
    (r"\w\b", ["ab cd", "a ", "ab", " "]),
    (r"\b(?=\w)", ["", "a b", " ab"]),
    (r"(?=\b)\w", ["a b", " ab", "", "ab"]),
    (r"(?<=\b)a", ["a", "ba", " a", ""]),
    (r"a(?!\b)", ["ab", "a", "a b", "ba"]),
    (r"(?=\ba)", ["a", "ba", " a"]),
    (r"(?=\B)", ["", "a", "ab"]),
    (r"(?<!\B)", ["", "a", "ab"]),
    (r"(?:\B)|a", ["", "a"]),
    (r"a|\B", ["", "a"]),
    (r"\B|", ["", "a"]),
    (r"(?=\B)x?", ["", "x", "ax"]),
    (r"x?(?<=\B)", ["", "x", "ax"]),
    # 字符类
    (r"[]]", ["]", "a", "]]"]),
    (r"[^]]", ["a", "]", "\n", ""]),
    (r"[a-]", ["a", "-", "b", "a-"]),
    (r"[-a]", ["-", "a", "b"]),
    (r"[\]]", ["]", "\\"]),
    (r"[\]]+", ["]]", "a]]b", "\\]"]),
    (r"[\\\]]", ["\\", "]", "a"]),
    (r"[^\w]", ["a", " ", "_", "\n", "\u00e9"]),
    (r"[\d\D]", ["a", "5", "\n", ""]),
    (r"[\s\S]*", ["a\nb", "", "\n"]),
    (r"[a-c-e]", ["a", "-", "e", "d", "b"]),
    (r"[\x41-\x43]", ["A", "C", "D", "B"]),
    (r"[\u00e0-\u00e9]", ["\u00e9", "\u00e8", "\u00ea", "e", "\u00c9"]),
    (r"[\n-\r]", ["\n", "\x0b", "\r", "\x0e", " "]),
    (r"[--/]", ["-", ".", "/", "0", ",", "+"]),
    (r"[a-z]", ["\u00e9", "\u00c9", "\u4e2d", "a", "z", "A", "_"]),
    (r"[^a]", ["a", "\n", "b", ""]),
    (r"[a^]", ["^", "a", "b"]),
    (r"[\^a]", ["^", "a", "b"]),
    (r"[^\d]", ["5", "a", "\u0663", "\n"]),
    (r"[^\s]", [" ", "\n", "\x1c", "a"]),
    (r"[\w-]", ["a", "-", " ", "\u00e9", "_"]),
    (r"[a-b-c]", ["-", "a", "c", "b"]),
    (r"[\x00-\x1f]", ["\x00", "\x1f", " ", "\x20"]),
    (r"[\u0300-\u036f]", ["\u0301", "a", "\u00e9"]),
    (r"[[:alpha:]]", ["[:alpha:]", "a]", "h]", "x]"]),
    (r"[.]", [".", "a"]),
    (r"[$^]", ["$", "^", "a"]),
    (r"[(){}]", ["(", ")", "{", "}", "a"]),
    (r"[\u4e00-\u9fff]+", ["\u4e2d\u6587", "a\u4e2db", "\u65e5\u672c\u8a9e", "\u304b\u306a"]),
    (r"[\d]+", ["abc123", "\u0663\u0664", "\u2460\u2461", "\uff11\uff12", "\u00bd"]),
    (r"[\n]", ["\n", "\\n", "a"]),
    (r"[\b]", ["\x08", "a", "\\b"]),
    # \w \d \s 及其取反：按 Unicode 类别
    (r"\w+", [
        "hello_world", "\u00e9\u4e2d", "a\u00b7b", "\u1d43\u1d47", "\u2177", "\u2460", "\u00bd", "_",
        "\u0301", "\u0663",
    ]),
    (r"\s+", ["a b", "a\u00a0b", "a\u202fb", "\x1c\x1d", "\x85", "a\u200bb", "\ufeffa", "\u3000"]),
    (r"\S+", [" ab ", "\u00a0x\u00a0", "\x1cx", "\u00e9\u4e2d"]),
    (r"\D+", ["a1b2", "\u0663x", "\u2460\u2461\u2462", "\u00bd\u00be"]),
    (r"\W+", ["a-b", "\u00e9\u00b7\u4e2d", "_", "\u2177\u00b7", " x "]),
    # 字面量与转义
    (r"\n", ["\n", "\\n", "a\nb", "\r\n"]),
    (r"\r\n", ["\r\n", "\n", "\r"]),
    (r"\r?\n", ["\r\n", "\n", "\r", "a\r\nb\n"]),
    (r"\n+", ["\n", "\n\n\n", "a\n\nb", "a"]),
    (r"\t \x20", ["\t ", "\t\t", "\t"]),
    (r"\f\v\a", ["\f\v\a", "\f\v"]),
    (r"\x41\x42", ["AB", "ab", "A"]),
    (r"\u00e9", ["\u00e9", "e", "\u00c9"]),
    (r"\U0001f600+", ["\U0001f600", "\U0001f600\U0001f600", "\U0001f601"]),
    (r"\U0001F600+", ["\U0001f600", "x"]),
    # 八进制：首位是 0（\0 \07 \077），或者三位都是八进制数字（\123 = S）；其余带数字的是组引用，这里不写
    (r"\0", ["\x00", "0", "\x00\x00"]),
    (r"\07\010", ["\x07\x08", "\\07", "\x07"]),
    (r"\077", ["?", "77", "\x3f\x3f"]),
    (r"\377", ["\xff", "\x00", "\u0100"]),
    (r"\123", ["S", "s", "\n"]),
    (r"[\07]", ["\x07", "a"]),
    (r"[\123]", ["S", "s"]),
    (r"[\377]", ["\xff", "\u0100"]),
    (r"[\37]", ["\x1f", "37"]),
    (r"\.\*\+\?\(\)\[\]\{\}\|\^\$\\", [".*+?()[]{}|^$\\", "a"]),
    (r"a\-b", ["a-b", "ab"]),
    (r"\-", ["-", "a"]),
    (r"\ ", [" ", "a"]),
    (r"\/", ["/", "\\"]),
    (r"\#", ["#", "a"]),
    (r"\:\,\;", [":,;", "abc"]),
    (r"\}a\{", ["}a{", "a"]),
    (r"\x7f", ["\x7f", "a"]),
    (r"\x00+", ["\x00\x00", "\x00", "a"]),
    (r"\u00e9+", ["\u00e9\u00e9", "e", "\u00c9"]),
    (r"\u4e2d\u6587", ["\u4e2d\u6587", "\u4e2d", "\u6587"]),
    # 量词：每种形式、贪婪与惰性
    (r"a*", ["", "a", "aaa", "baab", "b"]),
    (r"a*?", ["", "a", "aaa", "baab"]),
    (r"a+", ["", "a", "aaa", "baab", "b"]),
    (r"a+?", ["", "a", "aaa", "baab"]),
    (r"a?", ["", "a", "aa", "b"]),
    (r"a??", ["", "a", "aa", "b"]),
    (r"a{2}", ["a", "aa", "aaa", "aaaa"]),
    (r"a{2,}", ["a", "aa", "aaaaa"]),
    (r"a{2,4}", ["a", "aa", "aaa", "aaaa", "aaaaa"]),
    (r"a{2,4}?", ["a", "aa", "aaa", "aaaa", "aaaaa"]),
    (r"a{,3}", ["", "a", "aa", "aaa", "aaaa"]),
    (r"a{,3}?", ["", "a", "aa", "aaa", "aaaa"]),
    (r"a{,}", ["", "a", "aaa"]),
    (r"a{,}?", ["", "a", "aaa"]),
    (r"a{0}", ["", "a", "aa"]),
    (r"a{0,0}", ["", "a"]),
    (r"a{1}", ["", "a", "aa"]),
    (r"a{1}?", ["", "a", "aa"]),
    (r"a{3}", ["aa", "aaa", "aaaa"]),
    (r"(?:ab)+", ["", "ab", "ababab", "ababa", "abab"]),
    (r"(?:ab)+?", ["abab", "ababab"]),
    (r"(?:ab){2,3}", ["ab", "abab", "ababab", "abababab"]),
    (r"(?:a|b)*", ["", "abba", "abc", "cab"]),
    (r"(?:a|aa){1,3}", ["aaa", "aaaa", "aa"]),
    (r"a|ab", ["ab", "a", "abc"]),
    (r"ab|a", ["ab", "a", "ac"]),
    (r"(?:a|ab)c", ["abc", "ac", "ab"]),
    (r"a+a", ["aaa", "aa", "a", "aaaa"]),
    (r"a+?a", ["aaa", "aa", "a"]),
    (r"a*a", ["", "a", "aa", "b", "ba"]),
    (r"a?a", ["", "a", "aa"]),
    (r"(a+)(b+)", ["aabb", "ab", "aab", "ba"]),
    (r"(?:x{2,3})+", ["xxxx", "xxx", "xx", "x", "xxxxx"]),
    (r"(?:a{1,2}?)+", ["aaa", "a", ""]),
    (r"(?:[a-z]{2}){3}", ["abcdef", "abcde", "abcdefghi"]),
    (r"[ab]*c", ["abc", "abac", "c", "ab", "bbb"]),
    (r"[^b]*", ["abc", "b", "", "ab"]),
    (r".*?b", ["abcb", "aab", "b", "ac"]),
    (r".*b", ["abcb", "aab", "b", "ac"]),
    (r".+?(?:b|$)", ["aab", "aa", "abab"]),
    (r".*(?:ab|$)", ["aabab", "abab", "x"]),
    (r"(?:.*?)(?:c|$)", ["abc", "ab", "c"]),
    (r"a.*?c", ["abcbc", "ac", "ab"]),
    (r"a.*c", ["abcbc", "ac", "ab"]),
    (r"(?:aa|a)+", ["aaaa", "aaa", "aa", "a"]),
    (r"(?:a|aa)+", ["aaaa", "aaa", "aa", "a"]),
    (r"(?:a+b)+", ["aab", "ab", "aabab", "aaab"]),
    (r"(?:a?b)+", ["ab", "b", "aababb", "aba"]),
    (r"x(?:a|b)*y", ["xy", "xaby", "xacy", "xab"]),
    (r"(?:(?!x).)*", ["abc", "axb", "", "a\nb"]),
    (r"(?:(?=a)a)+", ["aaa", "aa", "a", "ab"]),
    (r"(?:(?=a)ab)+", ["ababab", "ab", "ababa"]),
    (r"(?:a|b|c)+", ["abc", "abcd", ""]),
    (r"((?:a|b)+)c", ["abc", "bac", "c", "abd"]),
    # { 不是量词的时候就是字面
    (r"a{", ["a{", "a", "{"]),
    (r"a{1", ["a{1", "a"]),
    (r"a{,", ["a{,", "a"]),
    (r"a{}", ["a{}", "a"]),
    (r"a{}b", ["a{}b", "ab"]),
    (r"a{1,", ["a{1,", "a"]),
    (r"a{1x}", ["a{1x}", "a"]),
    (r"a{,x}", ["a{,x}", "a"]),
    (r"{", ["{", "a"]),
    # 空匹配在 findall 里怎么往前走
    (r"a*", ["", "b", "bab", "aabaa", "aa"]),
    (r"a*?", ["", "b", "bab", "aabaa"]),
    (r"x?", ["", "abc", "x", "axb"]),
    (r"(?:)", ["", "ab", "\n"]),
    (r"(?:a)?", ["", "b", "ab"]),
    (r"^", ["", "a", "\n\n"]),
    (r"$", ["", "\n\n", "a\nb"]),
    (r"(?:|a)", ["", "a", "aa"]),
    (r"a|", ["", "a", "aa"]),
    (r"|a", ["", "a", "aa"]),
    (r"x*|y", ["", "y", "xy"]),
    (r"\d*", ["ab", "a1b22", "", "1"]),
    (r"(?:a|)$", ["ba", "b", "a", ""]),
    # 环视
    (r"(?=a)", ["", "a", "ba", "ab"]),
    (r"(?!a)", ["", "a", "ba", "b", "ab"]),
    (r"a(?=b)", ["ab", "ac", "abab", "ba"]),
    (r"a(?!b)", ["ab", "ac", "aa", "ba"]),
    (r"\w+(?=\()", ["foo(bar", "foo bar", "foo", "(x)"]),
    (r"(?<=a)b", ["ab", "b", "aab", "ba"]),
    (r"(?<!a)b", ["ab", "b", "cb", "aab", "ba"]),
    (r"(?<=\$)\d+", ["$123", "$", "123", "a$45"]),
    (r"(?<=ab)c", ["abc", "bc", "aac", "abbc"]),
    (r"(?<!ab)c", ["abc", "bc", "abbc", "c"]),
    (r"(?=a(?=b))", ["ab", "ac", "abab"]),
    (r"(?!(?!a))", ["", "a", "b", "ab"]),
    (r"(?:(?=a)b)+", ["abab", "ab", "b", "aabab"]),
    (r"a(?=b)|a", ["ab", "ac", "aa"]),
    (r"(?<=a)b|b", ["ab", "b", "aab"]),
    (r"(?<!\d)\d+", ["123", "a123", "12a45", "x"]),
    (r"(?<=\d{3})(?=\d{4})", ["1234567", "123456", "12345678"]),
    (r"(?<=[ab])c", ["ac", "bc", "cc", "c"]),
    (r"(?<![ab])c", ["ac", "bc", "cc", "c", "dc"]),
    (r"(?<=a|b)c", ["ac", "bc", "cc"]),
    (r"(?=(?:ab)+)", ["abab", "ab", "ababab"]),
    (r"(?<=a{2})b", ["aab", "ab", "aaab"]),
    (r"(?<!a{2})b", ["aab", "ab", "aaab", "b"]),
    # 分组与注释
    (r"a(?#comment)b", ["ab", "acb", "a b"]),
    (r"(?#)", ["", "a"]),
    (r"(?#x)(?#y)", ["", "a"]),
    (r"(?:a)", ["a", "b", ""]),
    (r"((a))", ["a", "b", ""]),
    (r"(?:a(?:b(?:c)))", ["abc", "ab", "abbc"]),
    (r"a(?#x)*", ["", "a", "aaa", "b"]),
    (r"(?#x)a", ["a", ""]),
    # 几个像真实代码里会写的模式
    (r"[\w]+(?:\.[\w]+)*", ["a.b.c", "a", "a.", "a.b.", ".a"]),
    (r"https?://\S+", ["http://x", "https://x y", "ftp://x", "https://"]),
    (r"[A-Za-z0-9_]{3,16}", ["ab", "abc", "abcdefghijklmnopq", "a_b_c"]),
    (r"\d{4}-\d{2}-\d{2}", ["2024-01-31", "2024-1-31", "x2024-01-31y", "20240-01-31"]),
    (r"(?:\d{1,3}\.){3}\d{1,3}", ["192.168.1.1", "1.2.3", "1.2.3.4.5", "999.999.999.999"]),  # scan-allow
]


def gen_edges() -> list[list]:
    """手写的边角用例：[模式, [文本…]]。"""
    return [[pattern, list(texts)] for pattern, texts in EDGES]


def main() -> int:
    count, per_case, out_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    cases = gen_cases(count, per_case, seed=20261204)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cases, f, ensure_ascii=False)
    print(f"cases={len(cases)} texts={sum(len(t) for _, t in cases)} -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
