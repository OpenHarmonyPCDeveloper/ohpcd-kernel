# -*- coding: utf-8 -*-
"""推送之前的扫描：查凭据、内网地址、个人路径和不该入库的文件名。只报位置（路径:行号 [类型]），不报内容。

用法：
    python scripts/scan_before_commit.py                在 git 仓库里：扫全部被跟踪的文件
    python scripts/scan_before_commit.py -- <路径>…     只扫这些路径（文件或目录）下的被跟踪文件
    python scripts/scan_before_commit.py <目录或文件>…   不在 git 仓库里：扫这些路径下的全部文件

有命中时退出码是 1：这时不要推送，先看命中的位置，确认是误报还是真的写进了不该入库的内容。
退出码 0 表示没有命中（「只列出、不算命中」的几类可以有）。不在 git 仓库里、又没有给路径时退出码是 2。

在 git 仓库里给了路径时，只在这些路径下的被跟踪文件里找，别的被跟踪文件不读；没给路径时查整个暂存区。
匹配用 git grep 做：本机的 git 带 PCRE 时用 -P，仓库里有单行很大的文件（录下来的 JSON 等）时也很快扫完；
git 不带 PCRE 时退回 -E，这时这种文件会让不带参数的扫描慢到跑不完，可以带上路径只扫一部分（脚本会提示）。

查什么（在 git 仓库里查暂存区的版本，也就是将要提交的内容；不在 git 仓库里查磁盘上的文件）：
  凭据              私钥的开头、常见令牌的形态、JSON 网络令牌的形态、地址里带着账号口令
  令牌或密钥赋值      给令牌或密钥赋了一个具体的取值：带引号的取值要在 16 个字符以上；
                    不带引号的写法（TOKEN=…）只在配置类的文件里算
  口令或密码赋值      写着口令或密码的赋值：带引号的取值要在 6 个字符以上；不带引号的写法只在配置类的文件里算
  文档里的口令        文档里用反引号括起来的口令
  内部地址            私有网段（10/8、172.16/12、192.168/16）、链路本地地址（169.254/16）、
                    运营商级内网段（100.64/10）、IPv6 的唯一本地地址（fc00::/7）和链路本地地址（fe80::/10）
  个人路径            带着具体用户名的主目录（C:\\Users\\<用户名>、/c/Users/<用户名>、/home/<用户名>）
  不该入库的文件名    私钥、证书库、带取值的环境文件、密钥文件、压缩包、数据库文件、日志

只列出、不算命中（给人看一眼）：
  测试文件里的示例    测试文件里的两类赋值、内部地址和个人路径。测试里常用假的令牌、口令和示例地址；
                    「凭据」和「文档里的口令」在测试文件里照样算命中
  其他地址            其余的 IPv4 地址（回环地址、任意地址和文档专用的示例网段不报也不列）
  邮箱

同一行里写着 scan-allow 的，两类「赋值」、文档里的口令、内部地址和个人路径的命中跳过：代码注释或工具里
作为例子出现的地址可以这样标明。「凭据」和「不该入库的文件名」不能用它跳过。

不在 git 仓库里扫描时，跳过 .git、bin、node_modules、__pycache__ 这些目录；二进制文件和 git 一样不查。
输出里只有路径和行号，任何一行的内容都不会打印出来。
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile

MARKER = "scan-allow"

# 扩展正则，给 git grep -E 用；在 Python 里用时先经 python_pattern 换一下写法。
# 令牌的形态前面加一个「不是字母数字」的字符，免得长单词的结尾碰巧对上
SECRET_SHAPES = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"(^|[^A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}",
    r"(^|[^A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}",
    r"(^|[^A-Za-z0-9])AKIA[0-9A-Z]{16}",
    r"(^|[^A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}",
    r"(^|[^A-Za-z0-9])sk-[A-Za-z0-9]{20,}",
    r"eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{5,}",
]
# 地址里带着账号口令（连主机一起取出来，好判断取值是不是变量或占位）
URL_WITH_CREDENTIAL = [r"[A-Za-z][A-Za-z0-9+.-]*://[^/[:space:]:@]+:[^/[:space:]@]+@[A-Za-z0-9.-]+"]

SECRET_NAMES = r"(token|secret|api[_-]?key|apikey|app[_-]?key|client[_-]?secret)"
PASSWORD_NAMES = r"(密码|口令|password|passwd)"
VALUE = r"[A-Za-z0-9!@#$%^&*._-]"


def quoted(names, minimum):
    """给名字赋一个带引号的取值：token: "…"、PASSWORD='…'。"""
    return [r"%s[\"'`]?[[:space:]]*[:=：][[:space:]]*[\"'`]%s{%d,}[\"'`]" % (names, VALUE, minimum)]


def unquoted(names, minimum):
    """给名字赋一个不带引号的取值：PASSWORD=…、password: …。"""
    return [r"%s[[:space:]]*[:=：][[:space:]]*%s{%d,}" % (names, VALUE, minimum)]


PASSWORD_IN_DOC = [r"(密码|口令) `[^`]{1,80}`"]
IPV4 = [r"([0-9]{1,3}\.){3}[0-9]{1,3}"]
IPV6_LOCAL = [r"(^|[^0-9A-Za-z:])[fF][cCdD][0-9A-Fa-f]{2}:[0-9A-Fa-f:]*[0-9A-Fa-f]",
              r"(^|[^0-9A-Za-z:])[fF][eE][89AaBb][0-9A-Fa-f]:[0-9A-Fa-f:]*[0-9A-Fa-f]"]
PERSONAL_PATH = [r"Users[\\/]+[A-Za-z0-9_.-]+[\\/]", r"(^|[^A-Za-z0-9_.-])/home/[A-Za-z0-9_.-]+/"]
EMAIL = [r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+"]

# 两类赋值：名称、带引号的取值至少几个字符、不带引号的取值至少几个字符
ASSIGNMENTS = [
    ("令牌或密钥赋值", SECRET_NAMES, 16, 16),
    ("口令或密码赋值", PASSWORD_NAMES, 6, 6),
]
# 其余几类：名称、正则、能不能用 scan-allow 跳过、在测试文件里算不算命中
OTHERS = [
    ("文档里的口令", PASSWORD_IN_DOC, True, False),
    ("个人路径", PERSONAL_PATH, True, True),
]
ORDER = ["凭据", "令牌或密钥赋值", "口令或密码赋值", "文档里的口令", "内部地址", "个人路径", "不该入库的文件名"]
INFO_ORDER = ["测试文件里的示例", "其他地址", "邮箱"]

# 不带引号的赋值只在配置类的文件里算
CONFIG_FILES = (".env", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml", ".properties")
# 测试文件：按文件名或所在的目录判断
TEST_FILE = re.compile(
    r"(^|/)(tests?|__tests__|testdata|fixtures|e2e)/"
    r"|(^|/)(test_[^/]*\.py|[^/]*_test\.py|conftest\.py|[^/]*_test\.go|[^/]*\.test\.[cm]?[jt]sx?|"
    r"[^/]*\.spec\.[jt]sx?|[^/]*\.e2e\.[cm]?[jt]sx?)$", re.I)

# 不该入库的文件名。只有占位写法的模板（.env.example 等）不算
BAD_FILE_EXACT = {".env", "secrets.env"}
BAD_FILE_SUFFIX = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".tar.gz", ".tgz", ".zip", ".7z",
                   ".db", ".sqlite", ".sqlite3", ".log")
BAD_FILE_PREFIX = ("id_rsa", "id_ed25519", "id_ecdsa")
ENV_TEMPLATES = (".example", ".sample", ".template")

# 主目录里不算个人路径的写法
COMMON_DIR = re.compile(r"^(public|default|default user|all users|example|sample|placeholder|currentuser|runner)$", re.I)
# 地址里带着账号口令时，这些写法表示取值是变量或占位，不算
NOT_A_VALUE = ("$", "%s", "...", "…", "***", "<", ">")
PLACEHOLDER_HOSTS = (".invalid", ".example", ".test")

# 不在 git 仓库里扫描时跳过的目录：版本库自己的目录、编译产物和依赖，它们本来就不会被跟踪
SKIP_DIRS = (".git", "bin", "node_modules", "__pycache__")


def python_pattern(pattern):
    """把给 git grep 用的扩展正则换成 Python 的写法。两者的差别只有空白字符类 [[:space:]]。"""
    return pattern.replace("[:space:]", " \t\r\f\v")


def repo_root():
    """当前目录所在的 git 仓库的根目录；不在 git 仓库里（或者没有 git）时返回 None。"""
    try:
        proc = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace").strip()


def git(repo, args):
    """在仓库里运行 git，返回标准输出；退出码不是 0 时返回 None（git grep 没有命中时退出码是 1）。"""
    proc = subprocess.run(["git", "-c", "core.quotepath=false"] + args, cwd=repo, capture_output=True)
    if proc.returncode == 0:
        return proc.stdout.decode("utf-8", "replace")
    if proc.returncode == 1:
        return None
    sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
    raise SystemExit(2)


# git grep 用哪一种正则：-P（要 git 带 PCRE）或 -E。第一次用到时探测一次，结果记在这里
REGEX_FLAG = None


def regex_flag(repo):
    """git grep 的正则开关：git 带 PCRE 时用 -P，否则用 -E。
    -E 在单行很长的文件上（录下来的 JSON 等）慢到跑不完，内核和持续集成功能包两个仓库都因此扫不完；-P 不受影响。"""
    global REGEX_FLAG
    if REGEX_FLAG is None:
        try:
            proc = subprocess.run(["git", "grep", "--cached", "-q", "-P", "-e", "scan-regex-probe"],
                                  cwd=repo, capture_output=True)
            supported = proc.returncode in (0, 1)    # 没有命中时 git grep 的退出码是 1；不支持 -P 时是别的值
        except OSError:
            supported = False
        REGEX_FLAG = "-P" if supported else "-E"
        if not supported:
            sys.stderr.write("本机的 git 不带 PCRE，扫描改用 -E：仓库里有单行很大的文件时，不带路径的扫描会很慢，"
                             "可以带上路径只扫一部分。\n")
    return REGEX_FLAG


def unreadable(error):
    sys.stderr.write("读不了 %s：%s\n" % (error.filename, error.strerror))
    raise SystemExit(2)


def shown(path):
    """把路径写成相对当前目录的写法，用斜杠分隔。"""
    try:
        path = os.path.relpath(path)
    except ValueError:    # Windows 上跨盘符时算不出相对路径
        path = os.path.abspath(path)
    return path.replace(os.sep, "/")


def repo_relative(path, repo):
    """把给定的路径写成相对仓库根目录的写法，也就是 git 输出路径的写法。"""
    return os.path.relpath(os.path.abspath(path), repo).replace(os.sep, "/")


def read_lines(path):
    """读一个文件的各行。开头有 NUL 字节的算二进制文件，当作空的（和 git 的判断一样）。"""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as error:
        unreadable(error)
    if b"\0" in data[:8000]:
        return []
    return data.decode("utf-8", "replace").split("\n")


class GitFiles:
    """git 仓库里被跟踪的文件：内容取自暂存区，也就是将要提交的版本。路径都相对于仓库根目录。
    给了 paths 时只在这些路径（文件或目录，相对仓库根目录）下找；没给时查全部被跟踪的文件。"""

    def __init__(self, repo, run=git, paths=None):
        self.repo = repo
        self.run = run    # 运行 git 的函数；测试时可以换成一个假的
        self.paths = list(paths) if paths else []    # 只在这些路径下找；空表示不限
        self.cache = {}

    def grep(self, patterns, keep=None, with_text=False, insensitive=False):
        """查一组写法，返回 [(路径, 行号)] 或 [(路径, 行号, 匹配到的文字)]。

        keep 为一个函数时，只有它返回真的路径才留下。匹配到的文字只在脚本内部用来归类，不打印。
        """
        fd, name = tempfile.mkstemp(prefix="scan-patterns-", suffix=".txt")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(patterns) + "\n")
            args = ["grep", "--cached", "-n", "-I", "-o", regex_flag(self.repo), "-f", name]
            if insensitive:
                args.append("-i")
            if self.paths:
                # 给了路径就只在这些路径下找。「--」以后的参数都当路径，以 - 开头的也不会被当成选项；
                # :(literal) 让 *、?、[ 按字面匹配，目录按前缀匹配——与 path_filter 的规则相同。
                args += ["--"] + [":(literal)" + p for p in self.paths]
            out = self.run(self.repo, args)
        finally:
            os.unlink(name)
        rows = []
        for line in (out or "").split("\n"):
            m = re.match(r"^(.*?):(\d+):(.*)$", line)
            if not m or (keep and not keep(m.group(1))):
                continue
            rows.append((m.group(1), int(m.group(2)), m.group(3)) if with_text else (m.group(1), int(m.group(2))))
        return rows

    def line(self, path, number):
        if path not in self.cache:
            out = self.run(self.repo, ["show", ":%s" % path])
            self.cache[path] = out.split("\n") if out is not None else []
        lines = self.cache[path]
        return lines[number - 1] if 0 < number <= len(lines) else ""

    def names(self):
        return [n for n in (self.run(self.repo, ["ls-files", "-z"]) or "").split("\0") if n]


class DirectoryFiles:
    """不在 git 仓库里：按给定的目录或文件，读磁盘上的内容。路径写成相对当前目录的写法。"""

    def __init__(self, roots):
        self.cache = {}
        self.paths = {}
        for root in roots:
            if os.path.isdir(root):
                for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable):
                    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                    for name in sorted(filenames):
                        self.add(os.path.join(dirpath, name))
            elif os.path.lexists(root):
                self.add(root)
            else:
                sys.stderr.write("找不到：%s\n" % root)
                raise SystemExit(2)

    def add(self, path):
        self.paths[shown(path)] = path

    def lines(self, path):
        if path not in self.cache:
            self.cache[path] = read_lines(self.paths[path])
        return self.cache[path]

    def grep(self, patterns, keep=None, with_text=False, insensitive=False):
        """含义同 GitFiles.grep。"""
        flags = re.IGNORECASE if insensitive else 0
        regexes = [re.compile(python_pattern(p), flags) for p in patterns]
        found = set()
        for path in sorted(self.paths):
            if keep and not keep(path):
                continue
            for number, line in enumerate(self.lines(path), 1):
                for regex in regexes:
                    for m in regex.finditer(line):
                        found.add((path, number, m.group(0)))
        return [(p, n, t) if with_text else (p, n) for p, n, t in sorted(found)]

    def line(self, path, number):
        lines = self.lines(path)
        return lines[number - 1] if 0 < number <= len(lines) else ""

    def names(self):
        return sorted(self.paths)


def classify_ipv4(text):
    """把一处 IPv4 写法归类：None 表示不用报（回环、任意地址、文档专用的示例网段）。"""
    parts = text.strip().split(".")
    if len(parts) != 4:
        return None
    try:
        o = [int(p) for p in parts]
    except ValueError:
        return None
    if any(x > 255 for x in o):
        return None
    if o[0] == 127 or o in ([0, 0, 0, 0], [255, 255, 255, 255]):
        return None
    # 文档专用的示例网段（RFC 5737）
    if o[:3] in ([192, 0, 2], [198, 51, 100], [203, 0, 113]):
        return None
    if o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168):
        return "internal"
    if (o[0], o[1]) == (169, 254) or (o[0] == 100 and 64 <= o[1] <= 127):
        return "internal"
    return "other"


def bad_file(name):
    low = os.path.basename(name.replace("\\", "/")).lower()
    if low in BAD_FILE_EXACT or low.endswith(BAD_FILE_SUFFIX) or low.startswith(BAD_FILE_PREFIX):
        return True
    return low.startswith(".env.") and not low.endswith(ENV_TEMPLATES)


def config_file(path):
    base = path.lower().rsplit("/", 1)[-1]
    return base == ".env" or base.endswith(".env") or base.endswith(CONFIG_FILES)


def url_credential_is_placeholder(text):
    host = text.rsplit("@", 1)[-1].lower()
    return any(mark in text for mark in NOT_A_VALUE) or host.endswith(PLACEHOLDER_HOSTS) or host == "localhost"


def email_is_noise(line, text):
    """邮箱的形态碰巧对上的写法：代码仓库的克隆地址（后面跟着冒号）、版本号的写法（最后一段不是字母）。"""
    at = line.find(text)
    if at >= 0 and line[at + len(text):at + len(text) + 1] == ":":
        return True
    return not text.rsplit(".", 1)[-1].isalpha()


def values_are_names(line):
    """带引号的取值是全大写、用下划线分开的名字（CODE = "AUTH_INVALID_TOKEN"）：这是名字，不是取值。"""
    values = re.findall(r"[\"'`]([A-Za-z0-9._-]+)[\"'`]", line)
    return bool(values) and all(re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", v) for v in values)


def common_dir(line):
    """个人路径的命中是不是公共目录或系统账号的目录。"""
    m = re.search(r"Users[\\/]+([A-Za-z0-9_.-]+)[\\/]", line) or re.search(r"/home/([A-Za-z0-9_.-]+)/", line)
    return bool(m and COMMON_DIR.match(m.group(1)))


def scan(files, keep):
    """keep 为 None 时看全部文件；否则是一个函数，只有它返回真的路径才留下。返回 (命中, 只列出的)。"""
    hits, info = [], []
    config_only = (lambda p: config_file(p)) if keep is None else (lambda p: keep(p) and config_file(p))

    def add(path, number, title, in_tests):
        """in_tests：在测试文件里只列出、不算命中。"""
        if in_tests and TEST_FILE.search(path):
            info.append((path, number, "测试文件里的示例"))
        else:
            hits.append((path, number, title))

    for path, number, text in files.grep(SECRET_SHAPES + URL_WITH_CREDENTIAL, keep=keep, with_text=True):
        if "://" in text and url_credential_is_placeholder(text):
            continue
        add(path, number, "凭据", False)

    for title, names, q_min, u_min in ASSIGNMENTS:
        rows = files.grep(quoted(names, q_min), keep=keep, insensitive=True)
        rows += files.grep(unquoted(names, u_min), keep=config_only, insensitive=True)
        for path, number in sorted(set(rows)):
            line = files.line(path, number)
            if MARKER not in line and not values_are_names(line):
                add(path, number, title, True)

    for title, patterns, can_skip, in_tests in OTHERS:
        for path, number in files.grep(patterns, keep=keep):
            line = files.line(path, number)
            if can_skip and MARKER in line:
                continue
            if title == "个人路径" and common_dir(line):
                continue
            add(path, number, title, in_tests)

    for path, number, text in files.grep(IPV4, keep=keep, with_text=True):
        kind = classify_ipv4(text)
        if kind == "internal" and MARKER not in files.line(path, number):
            add(path, number, "内部地址", True)
        elif kind == "other":
            info.append((path, number, "其他地址"))
    for path, number in files.grep(IPV6_LOCAL, keep=keep):
        if MARKER not in files.line(path, number):
            add(path, number, "内部地址", True)

    info += [(p, n, "邮箱") for p, n, t in files.grep(EMAIL, keep=keep, with_text=True)
             if not email_is_noise(files.line(p, n), t)]

    hits += [(n, 0, "不该入库的文件名") for n in files.names() if (keep is None or keep(n)) and bad_file(n)]
    return hits, info


def report(title, rows, limit):
    print("【%s】%d 处，分布在 %d 个文件" % (title, len(rows), len({p for p, _, _ in rows})))
    for p, n, t in sorted(rows)[:limit]:
        print("  %s:%d [%s]" % (p, n, t))
    if len(rows) > limit:
        print("  ……其余 %d 处没有列出（加 --limit 可以多列）" % (len(rows) - limit))


def search_paths(wanted, missing):
    """给了路径时交给 git grep 的路径：对上了被跟踪文件的那些，也就是给定的路径减去没对上的。
    一个都对不上时返回 None——调用方照旧提示、以退出码 2 结束，不把空清单交给 git grep。"""
    left = sorted({w.rstrip("/") for w in wanted} - set(missing))
    return left or None


def path_filter(wanted, tracked):
    """只保留给定路径下的被跟踪文件：给定的路径是文件本身，或者是文件所在的目录。
    返回（判断函数，其中没有被跟踪文件的路径）；没有一个路径对上被跟踪的文件时，判断函数是 None。"""
    wanted = {w.rstrip("/") for w in wanted}
    under = lambda p, w: p == w or p.startswith(w + "/")
    matched = set(p for p in tracked if any(under(p, w) for w in wanted))
    if not matched:
        return None, sorted(wanted)
    missing = sorted(w for w in wanted if not any(under(p, w) for p in matched))
    return (lambda p: p in matched), missing


def main(argv):
    parser = argparse.ArgumentParser(description="推送之前的扫描：只报位置，不报内容。")
    parser.add_argument("--limit", type=int, default=50, help="每一类最多列出多少处（缺省 50）")
    parser.add_argument("paths", nargs="*",
                        help="不在 git 仓库里：要扫的目录或文件；在 git 仓库里：只扫这些路径（文件或目录）下的被跟踪文件"
                             "（以 - 开头的要写在 -- 之后）")
    args = parser.parse_args(argv[1:])

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    repo = repo_root()
    if repo is not None:
        tracked = GitFiles(repo).names()
        paths = None
        if args.paths:
            wanted = {repo_relative(p, repo) for p in args.paths}
            keep, missing = path_filter(wanted, tracked)
            if missing:
                # 给了的路径下没有被跟踪的文件：说出来，免得「命中 0 处」被当成扫描过了
                sys.stderr.write("这些路径下没有被跟踪的文件，没有扫描：%s\n" % "、".join(missing))
            if keep is None:
                return 2
            # 只把对上了被跟踪文件的路径交给 git grep：仓库外面的路径会让它直接报错退出
            paths = search_paths(wanted, missing)
            scope = "其中 %d 个路径下的被跟踪文件" % (len(args.paths) - len(missing))
        else:
            keep, scope = None, "全部被跟踪的文件"
        files = GitFiles(repo, paths=paths)
    elif args.paths:
        files, keep, scope = DirectoryFiles(args.paths), None, "%d 个路径下的全部文件" % len(args.paths)
    else:
        sys.stderr.write("这里不是 git 仓库：把要扫的目录或文件作为参数传入\n")
        return 2

    hits, info = scan(files, keep)
    print("扫描范围：%s" % scope)
    for title in ORDER:
        rows = [r for r in hits if r[2] == title]
        if rows:
            report(title, rows, args.limit)
    for title in INFO_ORDER:
        rows = [r for r in info if r[2] == title]
        if rows:
            report(title + "（只列出，不算命中）", rows, args.limit)
    print("命中 %d 处" % len(hits))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
