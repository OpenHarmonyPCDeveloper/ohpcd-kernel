r"""拿 Python 的 re 核 internal/pyre/pyre_test.go 里手写的预期。

表只有 Go 那一份：这里不另抄，直接读 pyre_test.go 里的用例，逐条在 Python 上跑。
  TestSearch、TestFindAll、TestMatchAndFullMatch 里的 full 表    search / finditer / fullmatch 的结果要一致
  TestCompileErrors                                              Python 也要拒，文案归成类别后要相同；
                                                                这里有意不做的（unsupported）只记数、不比类别
  TestEngineRefuses                                              Python 要收：这张表说的是「Python 收、这里有意不做」
  TestCompileOK                                                  Python 也要收，除了一条向后看变宽的：那是这里比 Python 宽

用法：python -I -X utf8 pyre_check_unit_table.py <pyre_test.go>
要在部署的那版 Python 上跑（测试机是 3.12）。本机是 3.14：\B 在空串上 3.14 成立、3.12 不成立，表是按 3.12 写的，
所以那几行在本机会报不一致——已知的版本差，不是表写错了。退出码 0 = 全部一致。
"""

import platform
import re
import sys
import warnings
from pathlib import Path

# 这里比 Python 宽的写法：Python 报 look-behind requires fixed-width pattern，这里收
SUPERSET = {"(?<=a|bc)x"}
LOOKBEHIND = "look-behind requires fixed-width pattern"
SIMPLE = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"'}
WIDTH = {"x": 2, "u": 4, "U": 8}


class TableError(Exception):
    """表读不出来：格式与这里认的不一样。"""


def go_string(src: str, i: int) -> tuple[str, int]:
    """从 i 起读一个 Go 字符串表达式（原始字符串、解释字符串，可以用 + 连起来），返回 (值, 下一个下标)。"""
    parts: list[str] = []
    while True:
        while i < len(src) and src[i] in " \t":
            i += 1
        if i >= len(src) or src[i] not in "`\"":
            raise TableError(f"位置 {i} 不是字符串的开头：{src[i : i + 20]!r}")
        if src[i] == "`":
            end = src.index("`", i + 1)
            parts.append(src[i + 1 : end])
            i = end + 1
        else:
            i += 1
            buf: list[str] = []
            while src[i] != '"':
                if src[i] != "\\":
                    buf.append(src[i])
                    i += 1
                    continue
                i += 1
                c = src[i]
                if c in SIMPLE:
                    buf.append(SIMPLE[c])
                    i += 1
                elif c in WIDTH:
                    buf.append(chr(int(src[i + 1 : i + 1 + WIDTH[c]], 16)))
                    i += 1 + WIDTH[c]
                elif c in "01234567":
                    buf.append(chr(int(src[i : i + 3], 8)))
                    i += 3
                else:
                    raise TableError(f"Go 字符串里不认的转义：\\{c}")
            parts.append("".join(buf))
            i += 1
        j = i
        while j < len(src) and src[j] in " \t":
            j += 1
        if j < len(src) and src[j] == "+":
            i = j + 1
            continue
        return "".join(parts), i


def parse_case(line: str) -> tuple[str, str, str]:
    """一行用例 {模式, 文本或文案, 其余}：返回 (模式, 第二项, 其余原文)——两项的用例其余是空串。"""
    if not line.startswith("{"):
        raise TableError(f"用例行要以 {{ 开头：{line[:30]!r}")
    pattern, i = go_string(line, 1)
    if not line.startswith(", ", i):
        raise TableError(f"用例的模式后面要是逗号：{line[:40]!r}")
    second, i = go_string(line, i + 2)
    if line.startswith("},", i):
        return pattern, second, ""
    if not line.startswith(", ", i) or not line.endswith("},"):
        raise TableError(f"用例行读不懂：{line[:40]!r}")
    return pattern, second, line[i + 2 : -2]


def body(src: str, name: str) -> str:
    head = f"func {name}(t *testing.T) {{\n"
    if src.count(head) != 1:
        raise TableError(f"没找到 {name}")
    at = src.index(head)
    return src[at + len(head) : src.index("\n}\n", at)]


def entries(text: str) -> list[tuple[str, str, str]]:
    """函数体里的用例行（以 { 开头的行）。"""
    return [parse_case(line.strip()) for line in text.splitlines() if line.strip().startswith("{")]


def compile_py(pattern: str) -> tuple[re.Pattern | None, str]:
    try:
        return re.compile(pattern), ""
    except re.error as exc:
        return None, exc.msg
    except OverflowError:
        # 量词里的数字到了 MAXREPEAT
        return None, "the repetition number is too large"


def category(msg: str) -> str:
    """文案归成类别（与 golden_test.go 的 errorCategory 同一张表）。"""
    for prefix in (
        "unbalanced parenthesis",
        "missing ), unterminated subpattern",
        "missing ), unterminated comment",
        "unterminated subpattern",
        "unterminated character set",
        "multiple repeat",
        "nothing to repeat",
        "min repeat greater than max repeat",
        "the repetition number is too large",
        "bad character range",
        "octal escape value",
        "incomplete escape",
        "unexpected end of pattern",
        "bad escape",
        LOOKBEHIND,
    ):
        if msg.startswith(prefix):
            return prefix
    return msg


def spans(rest: str) -> list[tuple[int, ...]]:
    """TestFindAll 的预期：nil 或 [][2]int{{0, 0}, {1, 2}}。"""
    if rest == "nil":
        return []
    if not (rest.startswith("[][2]int{") and rest.endswith("}")):
        raise TableError(f"TestFindAll 的预期不认：{rest!r}")
    inner = rest[len("[][2]int{") : -1]
    return [(int(start), int(end)) for start, end in re.findall(r"\{(\d+), (\d+)\}", inner)]


def main(path: Path) -> int:
    # 变体里会出现 [a--b] 这种写法：Python 只 FutureWarning，照样编译
    warnings.simplefilter("ignore", FutureWarning)
    src = path.read_text(encoding="utf-8")
    bad: list[str] = []
    same = 0

    def check(label: str, pattern: str, text: str, want: object, got: object) -> None:
        nonlocal same
        if want == got:
            same += 1
        else:
            bad.append(f"{label}({pattern!r}, {text!r})：表里写 {want!r}，Python 是 {got!r}")

    def report(name: str, total: int, before: int) -> None:
        print(f"{name}：{total} 条，不一致 {len(bad) - before}")

    def wider(pattern: str, err: str) -> bool:
        """这里比 Python 宽的写法（SUPERSET）：Python 报向后看要定宽。"""
        return pattern in SUPERSET and category(err) == LOOKBEHIND

    before = len(bad)
    table = entries(body(src, "TestSearch"))
    for pattern, text, rest in table:
        # 预期是 [2]int{起, 止}, true 或 [2]int{}, false（没匹配的时候花括号里是空的）
        m = re.fullmatch(r"\[2\]int\{(?:(?P<start>\d*), (?P<end>\d*))?\}, (?P<ok>true|false)", rest)
        if not m:
            raise TableError(f"TestSearch 的预期不认：{rest!r}")
        want: object = (int(m["start"]), int(m["end"])) if m["ok"] == "true" else None
        rx, err = compile_py(pattern)
        if rx is None:
            if not wider(pattern, err):
                bad.append(f"search({pattern!r}, {text!r})：Python 拒了（{err}），表里写 {want!r}")
            continue
        found = rx.search(text)
        check("search", pattern, text, want, found.span() if found else None)
    report(f"TestSearch（含比 Python 宽的 {len(SUPERSET)} 条）", len(table), before)

    before = len(bad)
    table = entries(body(src, "TestFindAll"))
    for pattern, text, rest in table:
        want = spans(rest)
        rx, err = compile_py(pattern)
        if rx is None:
            if not wider(pattern, err):
                bad.append(f"findall({pattern!r}, {text!r})：Python 拒了（{err}），表里写 {want!r}")
            continue
        check("findall", pattern, text, want, [m.span() for m in rx.finditer(text)])
    report("TestFindAll", len(table), before)

    before = len(bad)
    table = entries(body(src, "TestMatchAndFullMatch"))
    for pattern, text, rest in table:
        if rest not in ("true", "false"):
            raise TableError(f"TestMatchAndFullMatch 里的用例不是「模式, 文本, 结论」三段：{rest!r}")
        want = rest == "true"
        rx, err = compile_py(pattern)
        if rx is None:
            bad.append(f"fullmatch({pattern!r}, {text!r})：Python 拒了（{err}），表里写 {want!r}")
            continue
        check("fullmatch", pattern, text, want, rx.fullmatch(text) is not None)
    report("TestMatchAndFullMatch（full 表）", len(table), before)

    before = len(bad)
    unsupported = 0
    table = entries(body(src, "TestCompileErrors"))
    for pattern, msg, _ in table:
        rx, err = compile_py(pattern)
        if rx is not None:
            bad.append(f"compile({pattern!r})：Python 收了，表里写它报 {msg!r}")
            continue
        if msg.startswith("unsupported"):
            # 这里有意不做的写法：Python 自己怎么处理不比，只记数
            unsupported += 1
            continue
        check("compile", pattern, "", category(msg), category(err))
    report(f"TestCompileErrors（其中有意不做的 {unsupported} 条）", len(table), before)

    before = len(bad)
    table = entries(body(src, "TestEngineRefuses"))
    for pattern, _, _ in table:
        rx, err = compile_py(pattern)
        if rx is None:
            bad.append(f"{pattern!r}：Python 也拒了（{err}），不属于「Python 收、这里有意不做」")
    report("TestEngineRefuses", len(table), before)

    before = len(bad)
    text = body(src, "TestCompileOK")
    head = "for _, pattern := range []string{"
    if text.count(head) != 1:
        raise TableError("TestCompileOK 里找不到模式列表")
    i = text.index(head) + len(head)
    end = text.index("} {", i)
    total = 0
    while True:
        while i < end and text[i] in " \t\n,":
            i += 1
        if i >= end:
            break
        pattern, i = go_string(text, i)
        total += 1
        rx, err = compile_py(pattern)
        if pattern in SUPERSET:
            if rx is not None:
                bad.append(f"compile({pattern!r})：应当是 Python 拒（{LOOKBEHIND}），实际收了")
            elif category(err) != LOOKBEHIND:
                bad.append(f"compile({pattern!r})：应当是 Python 报 {LOOKBEHIND}，实际报「{err}」")
            continue
        if rx is None:
            bad.append(f"compile({pattern!r})：Python 拒了（{err}），TestCompileOK 里不该有它")
    report(f"TestCompileOK（含比 Python 宽的 {len(SUPERSET)} 条）", total, before)

    print(f"Python {platform.python_version()}：\\B 在空串上{'成立' if re.search(r'\B', '') else '不成立'}（表按 3.12 写：不成立）")
    print(f"一致 {same} 条，不一致 {len(bad)} 条")
    for row in bad[:60]:
        print("  " + row)
    if len(bad) > 60:
        print(f"  ……还有 {len(bad) - 60} 条")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    raise SystemExit(main(Path(sys.argv[1])))
