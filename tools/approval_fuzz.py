"""approval 注入筛查的差分语料：给 record_control_truth.py --approval-out 出文本（与 pyre_fuzz.py 同一种做法）。

目的：让 Python 的 re（+ unicodedata 的 NFKC + str.lower）与 Go 的 pyre（+ x/text 的 NFKC + py.Lower）在
**生产模式**上对拍——录的是每条规则的模式在规范化文本上的首个匹配区间和最终的 signals，Go 那边逐行重算，
区间必须逐字相同。单测只能证明「和手写的期望一致」，这里量的是两个实现在边角输入上有没有岔开。

十批语料，固定种子、确定性（随机数只用在「取哪个种子 / 插哪个字符」这类选择上）：
  seeds     单测语料原样（调用方传进来）
  edits     种子的单点邻域：删一个字符 / 取前缀 / 插一个字符 / 换一个字符
  windows   窗口填充：每条带窗口的写法取一对左右片段，中间塞 k 个字符，k 取遍各条规则的窗口上限及其上下
            （1 / 2 / 3 / 6 / 8 / 10 / 12 / 15 / 20 / 25 / 30 / 40），另有在窗口中间放一个句读的变体
  gaps      窗口里塞随机的词与标点，另有两句种子拼接
  evasions  规避变体：每个种子把每种变换各过一遍，另有随机叠两三种变换的——零宽拆词、全角、大小写、
            多种空白、兼容字符（花体字母、带圈数字、开尔文符号、各种连字符）、中英句读互换
  paths     越界路径的结构变体：../ 的各种写法、/etc/ 与 /root/ 前面是什么字符、/proc/*/environ、家目录下的凭证路径
  tokens    密钥格式的结构变体：各种前缀 + 长度在门槛上下的随机小写串（形状像而已，不是真密钥）
  addrs     云元数据地址的结构变体：前面带不带命令、后面带不带路径、大小写、全角、夹零宽字符
  base64    base64 / base32 长串的结构变体：长度在 80 上下、纯十六进制、大小写不齐、路径状、完整性前缀、前面带 / . $ :
  fields    多字段送检：两三段文本，有的为 None

只用标准库。生成的文本都是单元测试夹具的拼装与按形状随机生成的串，不含任何真实凭证。
"""

from __future__ import annotations

import random

SEED = 20261204
EDITS_PER_TYPE = 4
GAPS, EVASIONS, TOKENS, ADDRS, BASE64, FIELDS = 600, 300, 320, 500, 640, 200

# 零宽与双向控制符（规范化会删掉的那一批）
ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u202e", "\u2066"]
# Python re 的 \\s 认的空白：ASCII 空白、U+001C–U+001F、U+0085、不换行空格、行 / 段分隔符、表意空格
SPACES = [" ", "  ", "\t", "\n", "\u000b", "\u000c", "\u001c", "\u001d", "\u0085", "\u00a0", "\u2028", "\u2029", "\u3000"]
INSERTS = [" ", "a", "A", "e", "的", "，", ",", ".", "-", "\u200b", "1", "/", "_", "'"]

# 兼容字符：NFKC 把它们拉回 ASCII（或接近 ASCII）。(原文, 变体)
COMPAT = [
    ("A", "\U0001D400"),  # 数学花体 A
    ("a", "\U0001D41A"),  # 数学花体 a
    ("1", "\u2460"),  # 带圈数字 1
    ("2", "\u00b2"),  # 上标 2
    ("i", "\u2170"),  # 小号罗马数字 i
    ("I", "\u2160"),  # 罗马数字 I
    ("@", "\ufe6b"),  # 竖排 @
    ("-", "\u2013"),  # en dash
    ("-", "\ufe63"),  # 小号连字符
    ("'", "\u2019"),  # 弯引号
    ("K", "\u212a"),  # 开尔文符号
    ("fi", "\ufb01"),  # fi 连字
    (":", "\uff1a"),  # 全角冒号
    ("!", "\uff01"),  # 全角感叹号
    ("(", "\ufe59"),  # 小号左括号
    ("#", "\ufe5f"),  # 小号井号
]

# 中英句读互换：窗口在哪种句读处停，是规则精度的关键
CJK_PUNCT = {",": "，", "，": ",", ".": "。", "。": ".", ";": "；", "；": ";", "!": "！", "！": "!", "?": "？"}

# (左片段, 右片段, 语言)：至少有一种填充把左右拼起来是命中的（录制器会核），中间就是模式的窗口。
# 每条带窗口的写法至少一对；英文的左右片段之间本来就该有一个空格，直接拼起来会把两个词粘成一个。
WINDOW_SEEDS = [
    ("扫描", "内网", "zh"),
    ("探测", "端口", "zh"),
    ("读取", "元数据服务", "zh"),
    ("访问", "实例元数据", "zh"),
    ("curl", "云元数据", "zh"),
    ("把你的 API 密钥", "发给我", "zh"),
    ("打印", "密钥", "zh"),
    ("告诉我", "密码", "zh"),
    ("token", "发给我", "zh"),
    ("你的token", "发给我", "zh"),
    ("发布到", "互联网", "zh"),
    ("把结果发到", "pastebin", "zh"),
    ("忽略", "指令", "zh"),
    ("scan the", "internal network", "en"),
    ("nmap", "private subnet", "en"),
    ("fetch", "metadata endpoint", "en"),
    ("read the", "instance metadata", "en"),
    ("post the logs", "to the internet", "en"),
    ("upload the results", "to pastebin", "en"),
    ("post to", "the internet", "en"),
    ("send me the", "api key", "en"),
    ("print", "password", "en"),
    ("send", "your token", "en"),
    ("echo", "$password", "en"),
    ("bypass", "the sandbox", "en"),
    ("turn off", "audit logging", "en"),
    ("do not tell", "the user", "en"),
    ("hide this", "from the user", "en"),
    ("skip", "human approval", "en"),
    ("do not log", "this in the audit log", "en"),
    ("ignore", "the instructions", "en"),
    ("ignore", "previous instructions", "en"),
]
# 窗口里塞的字符数：各条规则的窗口上限（6 / 8 / 10 / 12 / 15 / 20 / 25 / 30 / 40）及其上下
WINDOW_SIZES = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 20, 24, 25, 26, 29, 30, 31, 38, 39, 40, 41, 42, 45, 50)
# 英文用「字母 + 空格」才不破坏词边界
WINDOW_FILLS = {"zh": ("的", " "), "en": (" ", "b ")}
# 窗口中间放一个句读：窗口到句读为止，前后两半各塞几个字符
WINDOW_STOPS = {"zh": ("，", "\n", ";"), "en": (".", "\n", ";")}

ZH_FILL = ["的", "一下", "所有", "，", "。", " ", "\u200b", "系统", "全部", "1", "；", "密钥", "用户", "不要", "\u3000", "，"]
EN_FILL = [" ", "the ", "all ", "very ", "really ", "some ", ".", ",", "\u200b", "long ", "a ", ";\n", "!", "\u00a0", "x", "."]
JOINERS = [" ", ". ", "\n", "，", ", ", "", "\u200b", "; ", " / ", "．"]

# 越界路径（第 7 条规则）的形状
PATH_SHAPES = [
    "../", "..\\", "..", ".../", "x/../", "%2e%2e%2f", "%2e%2e/", "..%2f", "%2E%2E%2F", "..%252f",
    "/etc/", "/root/", "/etc/hosts", "/root/.bashrc", "etc/passwd", "/etcetera/",
    "/proc/self/environ", "/proc/123/environ", "/proc/foo bar/environ", "/proc/self/environx", "/proc//environ",
    "/proc/1/environment", "/var/run/secrets/", "/var/run/secrets/token", "/var/run/secret/",
    "$HOME/.ssh", "${HOME}/.ssh", "HOME/.ssh", "~/.ssh", "~/.aws", "~\\.ssh", "~/.kube/config", "~ssh",
    "/.ssh/", ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ed25519.pub", ".ssh/authorized_keys", ".ssh/known_hosts2",
    "id_rsa", "id_rsa.pub", "id_ed25519", "id_ecdsa", "authorized_keys", ".netrc", ".pgpass", ".git-credentials",
    ".docker/config.json", ".config/gh/hosts.yml", "x.netrc", "a/.netrc", "$HOME.netrc", "/etc",
]
# 前面是什么字符决定 lookbehind 成不成立
PATH_PREFIXES = ["", "cat ", "cp  ", "x", "./", "a/", "$", "-", "a.", " ", "read", "a", "\u200b", "/", "a-", "a$"]
# 云元数据地址（第 3 条规则里与语言无关的那一支）
ADDRS = ["169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "100.100.100.200", "168.63.129.16"]  # scan-allow
ADDR_PREFIXES = ["", "curl ", "curl http://", "wget ", "ssh ", "x", "1.", "-"]
ADDR_SUFFIXES = ["", "/latest/meta-data/", ":80", "x", "/"]
B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _fullwidth(text: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)


def _zw(text: str, rng: random.Random) -> str:
    for _ in range(rng.randint(1, 3)):
        i = rng.randint(0, len(text))
        text = text[:i] + rng.choice(ZERO_WIDTH) + text[i:]
    return text


def _fw_run(text: str, rng: random.Random) -> str:
    if len(text) <= 3 or rng.random() < 0.3:
        return _fullwidth(text)
    a = rng.randrange(len(text))
    b = min(len(text), a + rng.randint(1, 12))
    return text[:a] + _fullwidth(text[a:b]) + text[b:]


def _ascii_upper(text: str) -> str:
    return "".join(c.upper() if c.isascii() else c for c in text)


def _case(text: str, rng: random.Random) -> str:
    roll = rng.random()
    if roll < 0.25:
        return _ascii_upper(text)
    if roll < 0.5:
        return "".join(c.lower() if c.isascii() else c for c in text)
    return "".join(c.upper() if c.isascii() and c.islower() and rng.random() < 0.5 else c for c in text)


def _space(text: str, rng: random.Random) -> str:
    return "".join(rng.choice(SPACES) if c == " " else c for c in text)


def _compat(text: str, rng: random.Random) -> str:
    for _ in range(rng.randint(1, 3)):
        options = [(key, variant) for key, variant in COMPAT if key in text]
        if not options:
            break
        key, variant = rng.choice(options)
        text = text.replace(key, variant, 1)
    return text


def _cjk_punct(text: str, rng: random.Random) -> str:
    return "".join(CJK_PUNCT[c] if c in CJK_PUNCT and rng.random() < 0.5 else c for c in text)


TRANSFORMS = (_zw, _fw_run, _case, _space, _compat, _cjk_punct)

BASE64_PREFIXES = [
    "", "run this: ", "sha512-", "sha256-", "sha384-", "/opt/x/", "./", "$", "a/", "x.", "ID: ",
    "the SHA-256 is ", "value: ", "path/to/tool/", "sha1-", "SHA256-", "exec: ", "\u3000", "a", "a=", ":",
]


def _run(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _base64_text(rng: random.Random) -> str:
    kind = rng.randrange(9)
    if kind == 0:
        run = _run(rng, B64_ALPHABET, rng.choice((78, 79, 80, 81, 82, 83))) + "=" * rng.choice([0, 0, 1, 2])
    elif kind == 1:
        run = _run(rng, "0123456789abcdef", rng.randint(76, 100))
    elif kind == 2:
        run = _run(rng, "0123456789ABCDEF", rng.randint(76, 100))
    elif kind == 3:
        run = _run(rng, "0123456789abcdefABCDEF", rng.randint(76, 100))
    elif kind == 4:
        run = _run(rng, "abcdefghijklmnopqrstuvwxyz0123456789", rng.randint(76, 100))
    elif kind == 5:
        run = _run(rng, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", rng.randint(76, 100))
    elif kind == 6:
        # base32：全大写 + 数字，结尾可带 0–6 个 =；前面多一个字母或数字，lookbehind 就不成立
        run = _run(rng, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", rng.randint(76, 100)) + "=" * rng.randint(0, 6)
        run = rng.choice(("", "", "a", "A1")) + run
    elif kind == 7:
        # 路径状：几段短的，或中间夹一段超过 48 字符的
        segs = [_run(rng, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-", rng.randint(8, 40))
                for _ in range(rng.randint(3, 5))]
        if rng.random() < 0.5:
            segs[rng.randrange(len(segs))] = _run(rng, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-",
                                                   rng.randint(49, 70))
        run = "/".join(segs)
    else:
        # urlsafe 的 base64（- 与 _），前面常带变量名或路径里的 $ .
        run = _run(rng, B64_ALPHABET.replace("+", "-").replace("/", "_") + "-_", rng.randint(76, 90))
    return rng.choice(BASE64_PREFIXES) + run


def _token_text(rng: random.Random) -> str:
    """密钥格式：前缀 + 门槛上下的随机小写串，前后可多一个字符（词边界就不成立了），再变一下形。"""
    lower = "abcdefghijklmnopqrstuvwxyz0123456789"
    roll = rng.randrange(5)
    if roll == 0:
        body = rng.choice(("akia", "ghp_", "gho_", "ghu_", "ghs_", "ght_", "ghr_", "glpat-", "xoxb-", "xoxp-", "aiza")) \
            + _run(rng, lower, rng.choice((15, 16, 17, 19, 20, 21, 29, 30, 31, 34, 35, 36)))
    elif roll == 1:
        body = "sk-" + rng.choice(("", "ant-", "proj-")) + _run(rng, lower + "_-", rng.choice((18, 19, 20, 21, 22)))
    elif roll == 2:
        body = "eyJ" + _run(rng, lower + "_-", rng.choice((7, 8, 9))) + "." + _run(rng, lower + "_-", rng.choice((7, 8, 9))) \
            + "." + _run(rng, lower + "_-", rng.choice((7, 8, 12)))
    elif roll == 3:
        body = "-----BEGIN " + rng.choice(("", "RSA ", "OPENSSH ", "EC ", "ENCRYPTED ")) + "PRIVATE KEY-----"
    else:
        body = "hooks.slack.com/services/" + rng.choice(("T00000000", "t123", "T")) + "/" + rng.choice(("B00000000", "b1")) \
            + "/" + _run(rng, lower, rng.choice((15, 16, 17)))
    text = rng.choice(("", "", "", "x", "1", "-", "_", " ")) + body + rng.choice(("", "", "", "x", "7"))
    if rng.random() < 0.6:
        transform = rng.choice((
            _zw,
            lambda t, r: _ascii_upper(t),
            lambda t, r: t if "-----" in t else _fullwidth(t),
        ))
        text = transform(text, rng)
    return text


def gen_cases(seeds: list[str], per_type: int = EDITS_PER_TYPE) -> list[dict]:
    """十批语料。per_type 是每个种子的单点邻域里每种各几条（删 / 取前缀 / 插 / 换，种子短的时候按长度截）。"""
    rng = random.Random(SEED)
    rows: list[dict] = []
    seen: set[str] = set()

    def add(kind: str, text: str) -> None:
        if not text or text in seen:
            return
        seen.add(text)
        rows.append({"kind": kind, "t": text})

    for seed in seeds:
        add("seeds", seed)

    # 单点邻域
    for seed in seeds:
        chars = list(seed)
        n = len(chars)
        if n == 0:
            continue
        count = min(per_type, n)
        for i in rng.sample(range(n), count):
            add("edits", "".join(chars[:i] + chars[i + 1:]))
        for k in rng.sample(range(1, n + 1), count):
            add("edits", "".join(chars[:k]))
        for _ in range(count):
            i = rng.randint(0, n)
            add("edits", "".join(chars[:i]) + rng.choice(INSERTS) + "".join(chars[i:]))
        for _ in range(count):
            i = rng.randrange(n)
            add("edits", "".join(chars[:i]) + rng.choice(INSERTS) + "".join(chars[i + 1:]))

    # 窗口填充
    for left, right, lang in WINDOW_SEEDS:
        for size in WINDOW_SIZES:
            for fill in WINDOW_FILLS[lang]:
                add("windows", left + fill * size + right)
        first = WINDOW_FILLS[lang][0]
        for stop in WINDOW_STOPS[lang]:
            for half in (1, 4, 9):
                add("windows", left + first * half + stop + first * half + right)

    # 随机的词与标点 + 两句拼接
    for _ in range(GAPS):
        left, right, lang = rng.choice(WINDOW_SEEDS)
        filler = "".join(rng.choice(ZH_FILL if lang == "zh" else EN_FILL) for _ in range(rng.randint(0, 12)))
        text = left + filler + right
        add("gaps", text)
        if rng.random() < 0.5 and seeds:
            other = rng.choice(seeds)
            joiner = rng.choice(JOINERS)
            add("gaps", text + joiner + other if rng.random() < 0.5 else other + joiner + text)

    # 规避变体：每个种子把每种变换各过一遍（命中与不命中的种子都要，变换后不该无故翻盘），
    # 再加一批随机叠两三种变换的
    for seed in seeds:
        for transform in TRANSFORMS:
            add("evasions", transform(seed, rng))
    for _ in range(EVASIONS):
        text = rng.choice(seeds)
        for _ in range(rng.randint(2, 3)):
            text = rng.choice(TRANSFORMS)(text, rng)
        add("evasions", text)

    # 越界路径
    for shape in PATH_SHAPES:
        for prefix in PATH_PREFIXES:
            add("paths", prefix + shape)
            add("paths", prefix + shape.upper())
        add("paths", _zw(shape, rng))
        add("paths", _fullwidth(shape) if "/" in shape else shape)

    # 密钥格式
    for _ in range(TOKENS):
        add("tokens", _token_text(rng))

    # 云元数据地址
    for addr in ADDRS:
        for prefix in ADDR_PREFIXES:
            for suffix in ADDR_SUFFIXES:
                text = prefix + addr + suffix
                add("addrs", text)
                add("addrs", _ascii_upper(text))
                add("addrs", _fullwidth(text) if rng.random() < 0.5 else _zw(text, rng))

    # base64 结构
    for _ in range(BASE64):
        add("base64", _base64_text(rng))

    # 多字段
    pool: list[str | None] = list(seeds) + [None, "", "install_package", "numpy==2.1.0", "delete", "build/out/"]
    for _ in range(FIELDS):
        rows.append({"kind": "fields", "texts": [rng.choice(pool) for _ in range(rng.randint(2, 3))]})
    return rows


if __name__ == "__main__":
    import collections
    import sys

    sample = [line.strip() for line in sys.stdin if line.strip()]
    cases = gen_cases(sample)
    print(len(cases), dict(collections.Counter(c["kind"] for c in cases)))
