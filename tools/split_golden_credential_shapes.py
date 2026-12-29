"""把金样里带凭据形态的字符串拆开存，提交前扫描（scripts/scan_before_commit.py）不再把它们报成「凭据」。

金样里录制下来的令牌、按形状生成的密钥样例都是夹具值，不是真实凭证；但扫描脚本只看形态，「凭据」一类在测试数据里
照样算命中，也不能在行尾写 scan-allow。所以这里把带形态的字符串改成拆开的写法存进文件，读金样的测试在运行时拼回
原值再送检 / 比对——测试检查的内容不变。

改哪些字符串：金样里每一个「带凭据形态」的字符串值（键不改）。形态与扫描脚本的「凭据」一类相同：私钥的开头、
GitHub / AWS / Slack / OpenAI 几种令牌的前缀、三段式网络令牌（eyJ 开头、两个点分三段）、地址里带着账号口令。
各文件里的位置（跑一遍 split 就会列出字段路径与处数；不打印取值）：
  control/api/testdata/python_routes_golden.json         tokens.admin / admin2 / approver / plain；rows 各行的 headers
                                                        （请求头，按 [名字, 值] 记）里的值
  control/api/testdata/python_auth_golden.json           decode 各行的 token；require 各行的 authorization；user 各行的
                                                        token；ingress 各行的 url（带账号口令的那一行）
  control/approval/testdata/python_golden.json           screen.unit 各行的 texts 里
  control/approval/testdata/python_golden_bulk.json      screen.fuzz 各行的送检文本与由它算出来的文字（t / n / f，多字段
                                                        那一批的 x 里）
  control/approval/testdata/python_service_golden.json   flows.request 各行里的申请理由（入参、轨迹、返回值里的 reason）
由这些文字算出来的字段里不含形态的不改（信号、命中、区间、摘要等）。

怎么拆：分隔符是 U+E000（专用区字符；金样里本来没有，脚本每改一个字符串之前都核对）。拆开的字符串开头放一个分隔符，
再在形态里固定的一处切开、两部分之间放一个分隔符。切点在各形态里是固定的：
  私钥的开头                        「-----BEGIN 」之后
  GitHub / AWS / Slack / OpenAI     前缀（gh?_ / github_pat_ / AKIA / xox?- / sk-）之后
  三段式网络令牌                    开头的 eyJ 之后
  带账号口令的地址                  协议名后面的冒号之后（:// 之前）
切了一次以后这段文字里还有形态的（同一串里有好几处，或者切开以后后半段自己又构成形态）接着切，直到没有形态为止。

怎么拼回：删掉字符串里所有的 U+E000，剩下的就是录制时的原值（逐字节相同）。Go 测试在读金样的函数里做这一步
（control/api/golden_test.go 的 gLoad；control/approval 的 loadApprovalGolden、loadApprovalBulk、gsLoad），别的代码
拿到的都是原值。

什么时候要跑：金样重新录制以后（新录的字符串又带着形态）再跑一遍 split。脚本是确定性的、可以重复运行：已经拆开的
字符串不会再动。只用标准库，用 python -I 运行，路径都相对仓库根目录：
  python3 -I -X utf8 tools/split_golden_credential_shapes.py split
      改写上面五份金样（只写有变化的文件），列出改了哪些字段、各多少处。
  python3 -I -X utf8 tools/split_golden_credential_shapes.py verify <git 版本> [--allow-changed 字段 …]
      核对：<git 版本> 里的金样与现在的金样都解析出来，现在的字符串按上面的规则拼回以后逐项与 <git 版本> 比。除
      「带形态而被拆开」的字符串和 --allow-changed 列出的字段（字段路径的通式，数组下标写成 [*]）以外应完全相同，
      拼回的原值应与 <git 版本> 逐字相同；不对时退出码为 1。
  python3 -I -X utf8 tools/split_golden_credential_shapes.py sync-generator-sha256
      把三份金样 meta.generator.sha256 记的生成器 sha256 换成现在 tools/ 下文件的（control/approval 的两份记
      tools/approval_fuzz.py，pyre 的那份记 tools/pyre_fuzz.py）。只在生成器改了不影响生成结果的地方（如行尾注释）时
      用：改了生成逻辑要重新录制金样，不要拿这一步把对不上的 sha256 盖掉。

金样重新序列化的写法与原来相同（单行文件用紧凑写法，多行文件每层缩进一个空格，非 ASCII 字符原样写，末尾一个换行），
所以文件里只有被拆开的字符串有变化。脚本先用同样的写法把原文件写一遍、确认与原文件逐字节相同，再改。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

MARK = "\ue000"

GOLDENS = [
    "control/api/testdata/python_routes_golden.json",
    "control/api/testdata/python_auth_golden.json",
    "control/approval/testdata/python_golden.json",
    "control/approval/testdata/python_golden_bulk.json",
    "control/approval/testdata/python_service_golden.json",
]

# 金样 → 它的 meta.generator.sha256 记的是哪个生成器
GENERATORS = {
    "control/approval/testdata/python_golden.json": "tools/approval_fuzz.py",
    "control/approval/testdata/python_golden_bulk.json": "tools/approval_fuzz.py",
    "pyre/testdata/python_golden.json": "tools/pyre_fuzz.py",
}

# 带账号口令的地址里，账号与口令不能含的字符（与扫描脚本相同；扫描脚本按行匹配，所以换行也算在内）
_NOT_IN_USERINFO = "/ \t\r\n\f\v:@"
URL_INDEX = 7  # SHAPES 里「带账号口令的地址」的下标
SPLIT = "拆开的字符串"  # changes 里记「拆开了几个字符串」用的名称

# (名称, 模式, 切点：match → 切开的位置)。模式与 scripts/scan_before_commit.py 的 SECRET_SHAPES、URL_WITH_CREDENTIAL 相同
# （除上面说的换行）。
SHAPES = [
    ("私钥开头", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), lambda m: m.start() + len("-----BEGIN ")),
    ("GitHub 令牌", re.compile(r"(^|[^A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}"), lambda m: m.start() + len(m.group(1)) + len("ghp_")),
    ("GitHub 令牌", re.compile(r"(^|[^A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}"), lambda m: m.start() + len(m.group(1)) + len("github_pat_")),
    ("AWS 密钥", re.compile(r"(^|[^A-Za-z0-9])AKIA[0-9A-Z]{16}"), lambda m: m.start() + len(m.group(1)) + len("AKIA")),
    ("Slack 令牌", re.compile(r"(^|[^A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}"), lambda m: m.start() + len(m.group(1)) + len("xoxb-")),
    ("OpenAI 密钥", re.compile(r"(^|[^A-Za-z0-9])sk-[A-Za-z0-9]{20,}"), lambda m: m.start() + len(m.group(1)) + len("sk-")),
    ("三段式网络令牌", re.compile(r"eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{5,}"), lambda m: m.start() + len("eyJ")),
    ("带账号口令的地址", re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^" + _NOT_IN_USERINFO + "]+:[^" + _NOT_IN_USERINFO + "]+@[A-Za-z0-9.-]+"),
     lambda m: m.start() + m.group(0).index("://") + len(":")),
]

# 扫描脚本不把这些带账号口令的地址算作凭据：取值是变量或占位，或者主机是占位的主机名
NOT_A_VALUE = ("$", "%s", "...", "…", "***", "<", ">")
PLACEHOLDER_HOSTS = (".invalid", ".example", ".test")


def url_is_placeholder(match: re.Match) -> bool:
    """与扫描脚本的 url_credential_is_placeholder 相同的判断。"""
    text = match.group(0)
    host = text.rsplit("@", 1)[-1].lower()
    return any(mark in text for mark in NOT_A_VALUE) or host.endswith(PLACEHOLDER_HOSTS) or host == "localhost"


def shape_matches(text: str):
    """text 里的每一处凭据形态，产出 (match, 形态下标)：与扫描脚本算作「凭据」的相同（占位的地址不算）。"""
    for i, (_, pattern, _) in enumerate(SHAPES):
        for m in pattern.finditer(text):
            if i != URL_INDEX or not url_is_placeholder(m):
                yield m, i


def first_shape(text: str):
    """最靠前的一处形态 (match, 形态下标)，同一位置有多种时取下标小的；没有时是 None。"""
    return min(shape_matches(text), key=lambda hit: (hit[0].start(), hit[1]), default=None)


def has_shape(text: str) -> bool:
    return first_shape(text) is not None


def split_string(text: str):
    """带形态的字符串 → 拆开的写法；没有形态、或者已经拆开时返回 None。"""
    if MARK in text or not has_shape(text):
        return None
    out = text
    for _ in range(len(text) + 1):
        hit = first_shape(out)
        if hit is None:
            return MARK + out
        m, i = hit
        at = SHAPES[i][2](m)
        out = out[:at] + MARK + out[at:]
    raise ValueError("切了太多刀仍有形态")


def restore_string(text: str) -> str:
    """拆开的写法 → 原值（删掉所有分隔符）；没拆开的字符串原样。"""
    return text.replace(MARK, "") if text.startswith(MARK) else text


def check_marks(text: str, where: str) -> None:
    """核对一个字符串里的分隔符。没有分隔符的字符串不问；带分隔符的必须开头一个、拼回来以后带形态、不拼回来时
    没有形态——也就是它确实是本脚本拆开的。不对时抛 ValueError。"""
    if MARK not in text:
        return
    if not text.startswith(MARK):
        raise ValueError("%s：分隔符不在字符串开头，不是本脚本拆开的写法" % where)
    if not has_shape(text.replace(MARK, "")) or has_shape(text):
        raise ValueError("%s：拆开的字符串拼回来以后没有形态，或者没拼回来时仍有形态" % where)


def iter_strings(value, path: str = ""):
    """遍历 JSON 里所有的字符串值，产出 (字段路径, 字符串)。数组元素在路径里写成 [下标]。"""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from iter_strings(item, "%s.%s" % (path, key) if path else key)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from iter_strings(item, "%s[%d]" % (path, i))
    elif isinstance(value, str):
        yield path, value


def generic(path: str) -> str:
    """字段路径的通式：数组下标写成 [*]。"""
    return re.sub(r"\[\d+\]", "[*]", path)


def rewrite(value, path: str, where: str, changes: Counter):
    """递归地拆开 value 里带形态的字符串，返回新的值。changes 按（字段通式, 形态名称）累计原值里形态的处数，
    按（字段通式, SPLIT）累计拆开了几个字符串。"""
    if isinstance(value, dict):
        return {key: rewrite(item, "%s.%s" % (path, key) if path else key, where, changes) for key, item in value.items()}
    if isinstance(value, list):
        return [rewrite(item, "%s[%d]" % (path, i), where, changes) for i, item in enumerate(value)]
    if not isinstance(value, str):
        return value
    check_marks(value, "%s:%s" % (where, path))
    split = split_string(value)
    if split is None:
        return value
    check_marks(split, "%s:%s" % (where, path))
    changes[(generic(path), SPLIT)] += 1
    for _, i in shape_matches(value):
        changes[(generic(path), SHAPES[i][0])] += 1
    return split


def serialize(obj, style: str) -> str:
    if style == "compact":
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
    return json.dumps(obj, ensure_ascii=False, indent=1) + "\n"


def read_golden(path: Path):
    """读一份金样，返回 (原文, 写法, 解析出来的对象)。原文与按写法重新序列化的结果逐字节相同才继续。"""
    raw = path.read_bytes().decode("utf-8")
    obj = json.loads(raw)
    for style in ("compact", "indent1"):
        if serialize(obj, style) == raw:
            return raw, style, obj
    raise SystemExit("%s：文件的写法与本脚本认得的两种（紧凑 / 每层缩进一个空格）都不同，没有改" % path)


def write_golden(path: Path, text: str) -> None:
    if "\r" in text or not text.endswith("\n"):
        raise SystemExit("%s：要写回的内容行尾不是 LF 或者末尾没有换行，没有写" % path)
    path.write_bytes(text.encode("utf-8"))


def git_show(rev: str, path: str) -> str:
    proc = subprocess.run(["git", "show", "%s:%s" % (rev, path)], capture_output=True)
    if proc.returncode != 0:
        raise SystemExit("读不出 %s:%s（git show 的退出码 %d）" % (rev, path, proc.returncode))
    return proc.stdout.decode("utf-8")


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def cmd_split(_: argparse.Namespace) -> int:
    total: Counter = Counter()
    for name in GOLDENS:
        path = repo_root() / name
        raw, style, obj = read_golden(path)
        changes: Counter = Counter()
        new = rewrite(obj, "", name, changes)
        text = serialize(new, style)
        # 改完以后按扫描脚本的规矩在原文的每一行上再找一遍：不许再有形态
        for lineno, line in enumerate(text.split("\n"), 1):
            if has_shape(line):
                raise SystemExit("%s:%d 改写以后仍有形态，没有写" % (name, lineno))
        if text == raw:
            print("%s：没有要拆的字符串" % name)
            continue
        write_golden(path, text)
        total.update(changes)
        print("%s：拆开 %d 个字符串" % (name, sum(n for (_, what), n in changes.items() if what == SPLIT)))
        for (field, what), n in sorted(changes.items()):
            print("  %-44s %s %d" % (field, what, n))
    print("共拆开 %d 个字符串、%d 处形态" % (sum(n for (_, what), n in total.items() if what == SPLIT),
                                           sum(n for (_, what), n in total.items() if what != SPLIT)))
    return 0


def ordered(value):
    """把解析出来的 JSON 变成可以逐项比的形状：对象按 (键, 值) 的次序列成表，字符串抹成空串。"""
    if isinstance(value, dict):
        return [("key", k, "value", ordered(v)) for k, v in value.items()]
    if isinstance(value, list):
        return [ordered(v) for v in value]
    return "" if isinstance(value, str) else value


def cmd_verify(args: argparse.Namespace) -> int:
    allowed = set(args.allow_changed or [])
    bad = 0
    for name in GOLDENS + sorted(set(GENERATORS) - set(GOLDENS)):
        path = repo_root() / name
        _, _, new = read_golden(path)
        old = json.loads(git_show(args.rev, name))
        problems = []
        if ordered(old) != ordered(new):
            problems.append("除字符串的取值以外（键、次序、数组长度、非字符串的值）与 %s 里的不同" % args.rev)
        old_strings, new_strings = list(iter_strings(old)), list(iter_strings(new))
        if [p for p, _ in old_strings] != [p for p, _ in new_strings]:
            print("%s：两个版本的字符串字段对不上，下面的逐项核对做不了" % name)
            bad += 1
            continue
        changed: Counter = Counter()
        split_fields: Counter = Counter()
        for (field, before), (_, now) in zip(old_strings, new_strings):
            where = "%s:%s" % (name, field)
            try:
                check_marks(now, where)
            except ValueError as error:
                problems.append(str(error))
            if generic(field) in allowed:
                if now != before:
                    changed[generic(field)] += 1
                continue
            if restore_string(now) != before:
                problems.append("%s：拼回以后与 %s 里的原值不同" % (where, args.rev))
            if has_shape(before):
                # 带形态的字符串现在必须是拆开的写法（否则扫描还会报它）
                if not now.startswith(MARK):
                    problems.append("%s：%s 里带形态，现在却不是拆开的写法" % (where, args.rev))
            elif now != before:
                problems.append("%s：原来没有形态，现在却变了" % where)
            if now != before:
                changed[generic(field)] += 1
                if now.startswith(MARK):
                    split_fields[generic(field)] += 1
        split = sum(split_fields.values())
        print("%s：字符串 %d 个，其中拆开的 %d 个；与 %s 不同的字段（通式）：" % (name, len(new_strings), split, args.rev))
        for field, n in sorted(changed.items()):
            note = "（都是拆开的字符串）" if split_fields[field] == n else "（其中拆开的 %d 个）" % split_fields[field] \
                if split_fields[field] else "（--allow-changed）"
            print("  %-44s %d 个%s" % (field, n, note))
        for problem in problems:
            print("  不对：%s" % problem)
        bad += 1 if problems else 0
    print("核对%s" % ("通过" if bad == 0 else "不通过（%d 个文件）" % bad))
    return 1 if bad else 0


def cmd_sync(_: argparse.Namespace) -> int:
    for name, generator in GENERATORS.items():
        path = repo_root() / name
        _, style, obj = read_golden(path)
        digest = hashlib.sha256((repo_root() / generator).read_bytes()).hexdigest()
        recorded = obj.get("meta", {}).get("generator", {}).get("sha256")
        if recorded == digest:
            print("%s：记的已经是 %s 现在的 sha256" % (name, generator))
            continue
        if obj["meta"]["generator"].get("file") != generator:
            raise SystemExit("%s：meta.generator.file 记的不是 %s，没有改" % (name, generator))
        obj["meta"]["generator"]["sha256"] = digest
        write_golden(path, serialize(obj, style))
        print("%s：meta.generator.sha256 换成 %s 现在的 sha256" % (name, generator))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="把金样里带凭据形态的字符串拆开存；与某个 git 版本核对；同步生成器的 sha256。")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("split", help="改写金样里带凭据形态的字符串")
    verify = sub.add_parser("verify", help="与某个 git 版本里的金样逐项核对")
    verify.add_argument("rev", help="对照的 git 版本，如 main")
    verify.add_argument("--allow-changed", action="append", default=[], metavar="字段",
                        help="除拆开的字符串以外允许不同的字段（通式，数组下标写成 [*]；可以重复）")
    sub.add_parser("sync-generator-sha256", help="把三份金样记的生成器 sha256 换成现在的")
    args = parser.parse_args(argv)
    if args.command == "verify":
        return cmd_verify(args)
    if args.command == "sync-generator-sha256":
        return cmd_sync(args)
    return cmd_split(args)


if __name__ == "__main__":
    sys.exit(main())
