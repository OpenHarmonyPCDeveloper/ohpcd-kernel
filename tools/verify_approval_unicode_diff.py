"""核对 approval 金样里的四张已知差别表与合成表：Go 标准库（\\w \\d \\s）与 x/text 的分解表、nfkc_pairs.go 用的 Unicode 表
比录制金样的 Python 新，差在哪，是不是都列全了、列对了。

Go 测试（control/approval/golden_unicode_test.go）逐个码位把 pyre 的 \\w \\d \\s、py.IsSpace 与 nfkcPython
同金样比，不一致的码位必须列在四张已知差别表里。这个脚本不跑 Go，拿官方数据文件独立算一遍，与金样、与那几张表对：

  A. 推导规则：按金样那版推导出来的集合，必须与金样里从 Python 量出来的逐码位相同
       \\w = 字母（L*）、数字（N*）加下划线       \\d = Nd       \\s = White_Space 加 U+001C–U+001F
       NFKC 会改变的单个字符 = 分解到底、排好次序、再合成之后不是自己的（UAX #15；合成对子取官方数据，谚文按算法算），
       会改变的那些结果也要与金样记的逐字符相同
  B. 已知差别表：按 Go / x/text 那一版推导的集合减去金样那版的，必须恰好等于表里的码位；反方向必须为空
  C. 合成：紧凑文件里 NFKC 的各节，拿官方数据按 UAX #15 逐行算一遍，结果应与金样逐行相同
  D. 合成表：nfkc_pairs.go 必须恰好是 Go 那一版的合成对子；金样 nfkc.recompose 里能合成的对子必须恰好是金样那版的
     合成对子（第一个字符不带分解的那些）。两版之间多出来的对子，Go 会合成、部署的 Python 不合成（版本差，记在
     README 的近似条目里）

官方文件自己下载（各放一个空目录，只读）：
  https://www.unicode.org/Public/<版本>/ucd/UnicodeData.txt
  https://www.unicode.org/Public/<版本>/ucd/CompositionExclusions.txt
  https://www.unicode.org/Public/<版本>/ucd/PropList.txt
版本取金样里的 unicode 与 Go 测试里的 gaGoUnicode、gaXTextUnicode。

用法：verify_approval_unicode_diff.py <下载目录> <golden_unicode_test.go> <nfkc_pairs.go> <python_golden.json> <python_golden_bulk.json>
      （下载目录下有 <版本>/UnicodeData.txt、<版本>/CompositionExclusions.txt、<版本>/PropList.txt）
只用标准库；读的都是不可信数据，用 python -I 跑，路径当参数传。任何一项不对退出码为 1。
"""

import json
import re
import sys
from pathlib import Path

# Python 的 \s 比 White_Space 多这四个（文件分隔符到单元分隔符）
FILE_SEPARATORS = set(range(0x1C, 0x20))

# 谚文：声母 + 韵母 → 音节，音节 + 尾音 → 带尾音的音节。合成是算出来的，不在合成对子表里
HANGUL_SBASE, HANGUL_LBASE, HANGUL_VBASE, HANGUL_TBASE = 0xAC00, 0x1100, 0x1161, 0x11A7
HANGUL_LCOUNT, HANGUL_VCOUNT, HANGUL_TCOUNT = 19, 21, 28


def hangul_compose(first: int, second: int) -> int | None:
    """尾音的起点 U+11A7 占着「没有尾音」的位置，所以真正参与合成的是 U+11A8 起的 27 个。"""
    if HANGUL_LBASE <= first < HANGUL_LBASE + HANGUL_LCOUNT and HANGUL_VBASE <= second < HANGUL_VBASE + HANGUL_VCOUNT:
        return HANGUL_SBASE + ((first - HANGUL_LBASE) * HANGUL_VCOUNT + second - HANGUL_VBASE) * HANGUL_TCOUNT
    between = HANGUL_SBASE <= first < HANGUL_SBASE + 11172 and (first - HANGUL_SBASE) % HANGUL_TCOUNT == 0
    if between and HANGUL_TBASE < second < HANGUL_TBASE + HANGUL_TCOUNT:
        return first + second - HANGUL_TBASE
    return None


class Tables:
    """一版 Unicode 里做 NFKC 要用的东西：分解映射（规范的与兼容的都含）、组合类、合成对子。"""

    def __init__(self, ud: dict[int, list[str]], excl: set[int]) -> None:
        self.dm: dict[int, list[int]] = {}
        for cp, f in ud.items():
            text = f[5]
            if text:
                self.dm[cp] = [int(x, 16) for x in (text.partition(">")[2] if text.startswith("<") else text).split()]
        self.ccc = {cp: int(f[3]) for cp, f in ud.items() if f[3] != "0"}
        self.pairs: dict[tuple[int, int], int] = {}
        for cp, parts in self.dm.items():
            # 合成对子：规范分解恰好两个字符，第一个是起始字符（组合类为 0），且不在合成排除表里
            if not ud[cp][5].startswith("<") and len(parts) == 2 and parts[0] not in self.ccc and cp not in excl:
                self.pairs[(parts[0], parts[1])] = cp

    def class_of(self, cp: int) -> int:
        return self.ccc.get(cp, 0)

    def decompose(self, cp: int) -> list[int]:
        parts = self.dm.get(cp)
        if parts is None:
            return [cp]
        out: list[int] = []
        for part in parts:
            out.extend(self.decompose(part))
        return out

    def order(self, seq: list[int]) -> list[int]:
        """规范次序：相邻两个都是组合记号、且前一个的组合类更大，才交换。组合记号不越过起始字符，所以不能整体排序。"""
        i = 1
        while i < len(seq):
            if 0 < self.class_of(seq[i]) < self.class_of(seq[i - 1]):
                seq[i - 1], seq[i] = seq[i], seq[i - 1]
                if i > 1:
                    i -= 1
            else:
                i += 1
        return seq

    def nfkc(self, chars: list[int]) -> list[int]:
        """一串字符做 NFKC：分解到底、按组合类排次序、再合成（UAX #15）。"""
        seq: list[int] = []
        for cp in chars:
            seq.extend(self.decompose(cp))
        seq = self.order(seq)
        out: list[int] = []
        starter, last_class = 0, 0
        for ch in seq:
            cls = self.class_of(ch)
            # out 末尾那个字符的组合类小于 ch 的（或它就是起始字符），说明起始字符没有被挡住，可以试着合成
            if out and (last_class < cls or last_class == 0):
                composite = self.pairs.get((out[starter], ch))
                if composite is None:
                    composite = hangul_compose(out[starter], ch)
                if composite is not None:
                    out[starter] = composite
                    continue
            out.append(ch)
            if cls == 0:
                starter = len(out) - 1
            last_class = cls
        return out

    def changed(self) -> set[int]:
        return {cp for cp in self.dm if self.nfkc([cp]) != [cp]}


def parse_ud(path: Path) -> dict[int, list[str]]:
    """码位 → UnicodeData 的各字段；", First>" / ", Last>" 的范围行展开（范围里的字符字段相同）。"""
    out: dict[int, list[str]] = {}
    lines = [ln.split(";") for ln in path.read_text(encoding="utf-8").splitlines() if ln]
    i = 0
    while i < len(lines):
        f = lines[i]
        cp = int(f[0], 16)
        if f[1].endswith(", First>"):
            for c in range(cp, int(lines[i + 1][0], 16) + 1):
                out[c] = f
            i += 2
            continue
        out[cp] = f
        i += 1
    return out


def parse_excl(path: Path) -> set[int]:
    return {int(line.split("#")[0].strip(), 16) for line in path.read_text(encoding="utf-8").splitlines()
            if line.split("#")[0].strip()}


def parse_prop(path: Path, prop: str) -> set[int]:
    out: set[int] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        head = line.partition("#")[0]
        if ";" not in head:
            continue
        rng, name = (x.strip() for x in head.split(";", 1))
        if name != prop:
            continue
        lo, _, hi = rng.partition("..")
        out.update(range(int(lo, 16), int(hi or lo, 16) + 1))
    return out


def ranges(points) -> list[str]:
    """有序码位压成闭区间："lo-hi"，单个码位只写一个数；与录制器、Go 测试里的写法相同。"""
    pts = sorted(points)
    out: list[str] = []
    i = 0
    while i < len(pts):
        j = i
        while j + 1 < len(pts) and pts[j + 1] == pts[j] + 1:
            j += 1
        out.append(f"{pts[i]:x}" if i == j else f"{pts[i]:x}-{pts[j]:x}")
        i = j + 1
    return out


def expand(items) -> set[int]:
    out: set[int] = set()
    for item in items:
        lo, _, hi = str(item).partition("-")
        out.update(range(int(lo, 16), int(hi or lo, 16) + 1))
    return out


def go_list(src: str, name: str) -> set[int]:
    m = re.search(r"var " + name + r" = \[\]string\{([^}]*)\}", src)
    if not m:
        raise SystemExit(f"Go 测试里找不到 var {name}")
    return expand(re.findall(r'"([0-9a-fA-F]+(?:-[0-9a-fA-F]+)?)"', m.group(1)))


def go_const(src: str, name: str) -> str:
    m = re.search(r"const " + name + r' = "([0-9.]+)"', src)
    if not m:
        raise SystemExit(f"Go 测试里找不到 const {name}")
    return m.group(1)


def go_pairs(src: str) -> tuple[str, dict[tuple[int, int], int]]:
    """nfkc_pairs.go 里的表版本与合成对子（tools/gen_nfkc_pairs.py 生成的写法）。"""
    version = re.search(r'const nfkcPairTableVersion = "([0-9.]+)"', src)
    if not version:
        raise SystemExit("合成表里找不到 const nfkcPairTableVersion")
    rows = re.findall(r"\{0x([0-9A-Fa-f]+), 0x([0-9A-Fa-f]+)\}:\s+0x([0-9A-Fa-f]+)", src)  # gofmt 会对齐冒号后面的值
    return version.group(1), {(int(a, 16), int(b, 16)): int(c, 16) for a, b, c in rows}


def row_of(row: str) -> tuple[list[int], list[int]]:
    """「码位串>结果」→ 输入的码位与结果的码位（码位用空格或加号隔开，结果写的是字面文本）。"""
    left, _, right = row.partition(">")
    return [int(x, 16) for x in re.split(r"[ +]", left)], [ord(ch) for ch in right]


def golden_recompose_pairs(rows: list[str]) -> dict[tuple[int, int], int]:
    """金样 nfkc.recompose 里规范化之后只剩一个字符的行：「第一个字符 第二个字符>合成结果」。"""
    out: dict[tuple[int, int], int] = {}
    for row in rows:
        parts, result = row_of(row)
        if len(parts) == 2 and len(result) == 1:
            out[(parts[0], parts[1])] = result[0]
    return out


def word(ud) -> set[int]:
    return {c for c, f in ud.items() if f[2][0] in "LN"} | {0x5F}


def digit(ud) -> set[int]:
    return {c for c, f in ud.items() if f[2] == "Nd"}


def report(ok: bool, what: str, detail: str) -> bool:
    print(("  一致    " if ok else "  不一致  ") + what + ("：" + detail if detail else ""))
    return ok


def report_set(ok: bool, what: str, official: set[int], table: set[int], note: str = "") -> bool:
    detail = f"官方 {len(official)} 个（{len(ranges(official))} 段{note}）；表里 {len(table)} 个"
    if not ok:
        detail += f"；只在官方 {ranges(official - table)[:10]}；只在表里 {ranges(table - official)[:10]}"
    return report(ok, what, detail)


def show_pairs(pairs: dict[tuple[int, int], int], ud) -> str:
    return "  ".join(f"U+{p:05X} + U+{s:05X} > U+{c:05X}（{ud[c][1]}）" for (p, s), c in sorted(pairs.items()))


def differing(a: dict, b: dict) -> dict:
    return {k: v for k, v in a.items() if b.get(k) != v}


def main() -> int:
    if len(sys.argv) != 6:
        raise SystemExit("用法：verify_approval_unicode_diff.py <下载目录> <golden_unicode_test.go> <nfkc_pairs.go> "
                         "<python_golden.json> <python_golden_bulk.json>")
    root, go_path, pairs_path, golden_path, bulk_path = (Path(a) for a in sys.argv[1:6])
    golden = json.loads(golden_path.read_text(encoding="utf-8"))
    bulk = json.loads(bulk_path.read_text(encoding="utf-8"))
    go_src = go_path.read_text(encoding="utf-8")
    py_version = golden["meta"]["unicode"]
    go_unicode, xtext_unicode = go_const(go_src, "gaGoUnicode"), go_const(go_src, "gaXTextUnicode")
    need = sorted({py_version, go_unicode, xtext_unicode})
    vers = sorted((d.name for d in root.iterdir() if d.is_dir()), key=lambda v: tuple(int(x) for x in v.split(".")))
    missing = [v for v in need if v not in vers]
    if missing:
        raise SystemExit(f"下载目录里要有 {need} 这几版（缺 {missing}；现有：{vers}）")
    # 下载目录里有的版本都读进来：中间那些版本只用来说明差别是哪一版加进来的
    ud = {v: parse_ud(root / v / "UnicodeData.txt") for v in vers}
    excl = {v: parse_excl(root / v / "CompositionExclusions.txt") for v in vers}
    white = {v: parse_prop(root / v / "PropList.txt", "White_Space") for v in vers}
    tabs = {v: Tables(ud[v], excl[v]) for v in vers}
    print(f"金样 Python 的 Unicode {py_version}；Go 标准库 {go_unicode}；x/text 与合成表 {xtext_unicode}")
    for v in vers:
        print(f"  {v}: UnicodeData {len(ud[v])} 个码位，分解映射 {len(tabs[v].dm)} 条，合成排除 {len(excl[v])} 个，"
              f"合成对子 {len(tabs[v].pairs)} 对，White_Space {len(white[v])} 个")
    ok = True

    print("A 推导规则：按金样那版推导，应与金样逐码位相同")
    classes = golden["classes"]
    ok &= report_set(word(ud[py_version]) == expand(classes["word"]), "classes.word == L* ∪ N* ∪ 下划线",
                     word(ud[py_version]), expand(classes["word"]))
    ok &= report_set(digit(ud[py_version]) == expand(classes["digit"]), "classes.digit == Nd",
                     digit(ud[py_version]), expand(classes["digit"]))
    space = white[py_version] | FILE_SEPARATORS
    ok &= report_set(space == expand(classes["space"]), "classes.space == White_Space ∪ U+001C–U+001F",
                     space, expand(classes["space"]))
    golden_changed = {int(item.partition(">")[0], 16): [int(x, 16) for x in item.partition(">")[2].split()]
                      for item in bulk["nfkc"]["changed"]}
    changed_py = tabs[py_version].changed()
    ok &= report_set(changed_py == set(golden_changed), "nfkc.changed == NFKC 之后不是自己的",
                     changed_py, set(golden_changed))
    wrong = sorted(cp for cp in changed_py & set(golden_changed) if tabs[py_version].nfkc([cp]) != golden_changed[cp])
    ok &= report(not wrong, "nfkc.changed 记的结果 == 官方数据算出来的结果", f"{len(golden_changed)} 个逐个比过" + (
        "" if not wrong else "；不同的 " + " ".join(f"U+{c:04X}" for c in wrong[:12])))
    if golden["counts"]["nfkc"]["changed"] != len(golden_changed):
        ok &= report(False, "主文件 counts.nfkc.changed == 紧凑文件 nfkc.changed 的行数",
                     f"{golden['counts']['nfkc']['changed']} 对 {len(golden_changed)}")

    print("B 已知差别表：Go / x/text 那一版减去金样那版，应恰好等于表里的码位；反方向应为空")
    for name, fn in (("gaWordNewerUnicode", word), ("gaDigitNewerUnicode", digit)):
        new, gone = fn(ud[go_unicode]) - fn(ud[py_version]), fn(ud[py_version]) - fn(ud[go_unicode])
        ok &= report_set(new == go_list(go_src, name), f"{name} == 新一版多出来的", new, go_list(go_src, name))
        ok &= report(not gone, f"{name} 反方向（金样那版有、新一版没有）为空", f"{len(gone)} 个" + (
            "" if not gone else " " + " ".join(f"U+{c:04X}" for c in sorted(gone)[:12])))
    new, gone = white[go_unicode] - white[py_version], white[py_version] - white[go_unicode]
    ok &= report_set(new == go_list(go_src, "gaSpaceNewerUnicode"), "gaSpaceNewerUnicode == 新一版多出来的", new,
                     go_list(go_src, "gaSpaceNewerUnicode"))
    ok &= report(not gone, "gaSpaceNewerUnicode 反方向为空", f"{len(gone)} 个")
    new, gone = tabs[xtext_unicode].changed() - changed_py, changed_py - tabs[xtext_unicode].changed()
    ok &= report_set(new == go_list(go_src, "gaNFKCNewerUnicode"), "gaNFKCNewerUnicode == 新一版多出来的", new,
                     go_list(go_src, "gaNFKCNewerUnicode"))
    ok &= report(not gone, "gaNFKCNewerUnicode 反方向为空", f"{len(gone)} 个" + (
        "" if not gone else " " + " ".join(f"U+{c:04X}" for c in sorted(gone)[:12])))
    official_py = tabs[py_version].pairs
    for v in vers:
        if v != py_version:
            print(f"    {v} 相对 {py_version}：\\w 多 {len(word(ud[v]) - word(ud[py_version]))} 个，\\d 多 "
                  f"{len(digit(ud[v]) - digit(ud[py_version]))} 个，NFKC 会多改变 {len(tabs[v].changed() - changed_py)} 个字符，"
                  f"合成对子多 {len(differing(tabs[v].pairs, official_py))} 对")

    print("C 合成：紧凑文件里 NFKC 的每一行，按官方数据分解、排次序、再合成，结果应逐行相同")
    table_py = tabs[py_version]
    for name in ("recompose", "hangul", "marks", "nonbmp_starter", "nonbmp_mark"):
        rows = [row_of(row) for row in bulk["nfkc"][name]]
        wrong = [i for i, (chars, want) in enumerate(rows) if table_py.nfkc(chars) != want]
        ok &= report(not wrong, f"nfkc.{name}", f"{len(rows)} 行逐个比过" + (
            "" if not wrong else f"；不同的在第 {wrong[:10]} 行"))
    wrong = [i for i, (text, want) in enumerate(bulk["nfkc"]["sequences"])
             if table_py.nfkc([ord(ch) for ch in text]) != [ord(ch) for ch in want]]
    ok &= report(not wrong, "nfkc.sequences", f"{len(bulk['nfkc']['sequences'])} 行逐个比过" + (
        "" if not wrong else f"；不同的在第 {wrong[:10]} 行"))

    print("D 合成表：与官方合成对子逐对比")
    pairs_version, go_table = go_pairs(pairs_path.read_text(encoding="utf-8"))
    ok &= report(pairs_version == xtext_unicode, "nfkc_pairs.go 的表版本 == gaXTextUnicode",
                 f"{pairs_version} 对 {xtext_unicode}")
    official_go = tabs[xtext_unicode].pairs
    ok &= report(go_table == official_go, "nfkc_pairs.go == 官方合成对子（Go 那一版）",
                 f"{len(official_go)} 对；只在表里 {len(differing(go_table, official_go))}，只在官方 "
                 f"{len(differing(official_go, go_table))}")

    # 第一个字符自己会被 NFKC 改变的对子（带兼容分解的，如 U+212B），NFKC 先把它拆开，合成的就不是对子里的那个字符了；
    # 这类只在上面逐行比过。其余的对子 NFKC 与 NFC 的结论相同，进这张对照
    def plain(pairs: dict[tuple[int, int], int]) -> dict[tuple[int, int], int]:
        return {k: v for k, v in pairs.items() if table_py.nfkc([k[0]]) == [k[0]]}

    recorded = plain(golden_recompose_pairs(bulk["nfkc"]["recompose"]))
    official_plain = plain(official_py)
    ok &= report(recorded == official_plain, "金样 nfkc.recompose 里能合成的对子 == 官方合成对子（金样那一版）",
                 f"官方 {len(official_plain)} 对，金样 {len(recorded)} 对；只在金样 "
                 f"{len(differing(recorded, official_plain))}，只在官方 {len(differing(official_plain, recorded))}"
                 + f"；另有第一个字符自己会被 NFKC 改变、没进这张对照的 {len(official_py) - len(official_plain)} 对")
    newer = differing(official_go, official_py)
    ok &= report(not differing(official_py, official_go), "金样那版的合成对子，新一版里都还有", f"{len(official_py)} 对")
    old_composite = sorted({c for c in newer.values() if c in ud[py_version]})
    ok &= report(not old_composite, "新一版多出来的合成对子，合成结果都是金样那版还没有的字符",
                 f"多 {len(newer)} 对" + ("" if not old_composite else "；已有字符 " + " ".join(f"U+{c:05X}" for c in old_composite)))
    print(f"    {xtext_unicode} 比 {py_version} 多出的合成对子（Go 会合成，部署的 Python 不合成）：")
    print("      " + show_pairs(newer, ud[xtext_unicode]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
