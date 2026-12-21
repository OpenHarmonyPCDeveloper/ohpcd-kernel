"""核对 py.Lower 的已知差别表：Go 标准库的 Unicode 表与录制金样的 Python 版本差在哪，是不是都列全了、列对了。

Go 测试（control/registry/golden_lower_classes_test.go）逐个码位把 py.Lower 与金样比，不一致的码位必须列在
两张已知差别表里。这个脚本用官方数据文件独立算一遍「版本差」，与那两张表对：

  A. 新加的：官方 DerivedCoreProperties 的 Cased ∪ Case_Ignorable，从金样那版到 Go 那版新加的码位
     —— 应等于 rgLowerNewerUnicode
  B. 去掉的：同上，去掉的码位 —— 应等于 rgLowerChangedUnicode
  C. 金样那版已分配、到 Go 那版简单小写映射变了的码位 —— 应为 0 个（有的话 py.Lower 的映射部分也差，测试会报）
  D. Go 那版新分配、带小写映射、金样那版未分配的码位 —— 应都在 rgLowerNewerUnicode 里
  E. 金样的 lower_classes 两张区间表 —— 应与官方金样那版的 Cased、Case_Ignorable 逐码位相同

官方文件自己下载（各放一个空目录，只读）；两头的版本必须有，中间的版本有就一并算进去：
  https://www.unicode.org/Public/<版本>/ucd/DerivedCoreProperties.txt
  https://www.unicode.org/Public/<版本>/ucd/UnicodeData.txt
版本取金样里的 unicode 与 Go 的 unicode.Version（写在 Go 测试的注释里）。

用法：verify_lower_unicode_diff.py <下载目录> <golden_lower_classes_test.go> <python_golden.json>
      （下载目录下有 <版本>/DerivedCoreProperties.txt 与 <版本>/UnicodeData.txt）
只用标准库；读的都是不可信数据，用 python -I 跑，路径当参数传。任何一项不对退出码为 1。
"""

import json
import re
import sys
from pathlib import Path


def parse_dcp(path: Path) -> dict[str, set[int]]:
    props: dict[str, set[int]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        head = line.partition("#")[0]
        if ";" not in head:
            continue
        rng, prop = (x.strip() for x in head.split(";", 1))
        lo, _, hi = rng.partition("..")
        props.setdefault(prop, set()).update(range(int(lo, 16), int(hi or lo, 16) + 1))
    return props


def parse_ud(path: Path) -> dict[int, tuple[str, str]]:
    """码位 → (类别, 简单小写映射)；", First>" / ", Last>" 的范围行展开。"""
    out: dict[int, tuple[str, str]] = {}
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln]
    i = 0
    while i < len(lines):
        f = lines[i].split(";")
        cp = int(f[0], 16)
        if f[1].endswith(", First>"):
            for c in range(cp, int(lines[i + 1].split(";")[0], 16) + 1):
                out[c] = (f[2], f[13])
            i += 2
            continue
        out[cp] = (f[2], f[13])
        i += 1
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
        out.append(f"{pts[i]:04x}" if i == j else f"{pts[i]:04x}-{pts[j]:04x}")
        i = j + 1
    return out


def expand(items) -> set[int]:
    out: set[int] = set()
    for item in items:
        lo, _, hi = str(item).partition("-")
        out.update(range(int(lo, 16), int(hi or lo, 16) + 1))
    return out


def go_list(src: str, name: str) -> list[str]:
    m = re.search(r"var " + name + r" = \[\]string\{([^}]*)\}", src)
    if not m:
        raise SystemExit(f"Go 测试里找不到 var {name}")
    return re.findall(r'"([0-9a-fA-F]+(?:-[0-9a-fA-F]+)?)"', m.group(1))


def report(ok: bool, what: str, detail: str) -> bool:
    print(("  一致  " if ok else "  不一致  ") + what + ("：" + detail if detail else ""))
    return ok


def main() -> int:
    root, go_path, golden_path = (Path(a) for a in sys.argv[1:4])
    golden = json.loads(golden_path.read_text(encoding="utf-8"))
    go_src = go_path.read_text(encoding="utf-8")
    m = re.search(r"（([0-9]+\.[0-9]+\.[0-9]+) 对 ([0-9]+\.[0-9]+\.[0-9]+)）", go_src)
    if not m:
        raise SystemExit("Go 测试的注释里找不到「金样版本 对 Go 版本」")
    py_version, go_unicode = m.group(2), m.group(1)
    vers = sorted((d.name for d in root.iterdir() if d.is_dir()), key=lambda v: tuple(int(x) for x in v.split(".")))
    if py_version not in vers or go_unicode not in vers:
        raise SystemExit(f"下载目录里要有 {py_version} 与 {go_unicode} 两个子目录（现有：{vers}）")
    dcp = {v: parse_dcp(root / v / "DerivedCoreProperties.txt") for v in vers}
    ud = {v: parse_ud(root / v / "UnicodeData.txt") for v in vers}
    print(f"金样 Python 的 Unicode {py_version}；Go 的 {go_unicode}")
    for v in vers:
        print(f"  {v}: Cased {len(dcp[v]['Cased'])}、Case_Ignorable {len(dcp[v]['Case_Ignorable'])}、"
              f"UnicodeData {len(ud[v])} 个码位")

    newer = expand(go_list(go_src, "rgLowerNewerUnicode"))
    changed = expand(go_list(go_src, "rgLowerChangedUnicode"))
    u = {v: dcp[v]["Cased"] | dcp[v]["Case_Ignorable"] for v in vers}
    ok = True

    added = u[go_unicode] - u[py_version]
    per_version = "、".join(f"{v} 加的 {len(added & u[v] - u[p])} 个" for p, v in zip(vers, vers[1:]))
    ok &= report(added == newer, "A 新加的码位 == rgLowerNewerUnicode",
                 f"官方 {len(added)} 个（{len(ranges(added))} 段；{per_version}）；表里 {len(newer)} 个"
                 + ("" if added == newer else
                    f"；只在官方 {ranges(added - newer)[:8]}；只在表里 {ranges(newer - added)[:8]}"))
    ok &= report(all(c not in ud[py_version] for c in newer), "A 里的码位金样那版都未分配", "")

    removed = u[py_version] - u[go_unicode]
    ok &= report(removed == changed, "B 去掉的码位 == rgLowerChangedUnicode",
                 f"官方 {[f'U+{c:04X}' for c in sorted(removed)]}；表里 {len(changed)} 个"
                 + ("" if removed == changed else f"；只在表里 {[f'U+{c:04X}' for c in sorted(changed - removed)]}"))
    for c in sorted(changed):
        print(f"    U+{c:04X}：" + "  ".join(
            f"{v} 类别 {ud[v].get(c, ('未分配', ''))[0]}" for v in vers))

    remapped = sorted(c for c, (_cat, low) in ud[py_version].items()
                      if c in ud[go_unicode] and low != ud[go_unicode][c][1])
    ok &= report(not remapped, "C 金样那版已分配、Go 那版小写映射变了的",
                 f"{len(remapped)} 个" + ("" if not remapped else
                                         " " + " ".join(f"U+{c:04X}" for c in remapped[:12])))

    new_mapped = {c for c, (_cat, low) in ud[go_unicode].items() if low and c not in ud[py_version]}
    ok &= report(new_mapped <= newer, "D Go 那版新分配、带小写映射的都在 rgLowerNewerUnicode 里",
                 f"{len(new_mapped)} 个")

    classes = golden["lower_classes"]
    ok &= report(classes["unicode"] == py_version, "金样的 Unicode 版本", classes["unicode"])
    # 既带大小写又忽略大小写的码位（修饰字母这类）判定时被跳过，按行为落在「忽略大小写」一边，所以金样的 cased 是
    # 官方 Cased 去掉 Case_Ignorable
    not_ignorable_cased = dcp[py_version]["Cased"] - dcp[py_version]["Case_Ignorable"]
    ok &= report(expand(classes["cased"]) == not_ignorable_cased, "E 金样 lower_classes.cased == 官方 Cased 去掉 Case_Ignorable",
                 f"金样 {len(expand(classes['cased']))} 个 / 官方 {len(not_ignorable_cased)} 个")
    ok &= report(expand(classes["ignorable"]) == dcp[py_version]["Case_Ignorable"],
                 "E 金样 lower_classes.ignorable == 官方 Case_Ignorable",
                 f"金样 {len(expand(classes['ignorable']))} 个 / 官方 {len(dcp[py_version]['Case_Ignorable'])} 个")
    mapped = {int(item.partition(">")[0], 16) for item in golden["lower_map"]}
    official_map = {c for c, (_cat, low) in ud[py_version].items() if low}
    ok &= report(mapped == official_map, "E 金样 lower_map 的码位 == 官方有简单小写映射的码位",
                 f"金样 {len(mapped)} 个 / 官方 {len(official_map)} 个；"
                 f"只在金样 {len(mapped - official_map)}、只在官方 {len(official_map - mapped)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
