"""Solidity / Vyper 源码解析 —— 从合约文本里抽出函数与状态变量。

原现任 king 把这段逻辑写在自己的 ``agent.py`` 里。这里独立成模块，好处有两个：
解析器可以被多个探测器复用，而且 ``agent.py`` 因此只剩下编排逻辑。

只依赖标准库。
"""

from __future__ import annotations

import re
from pathlib import Path

__all__ = [
    "Function",
    "SOURCE_SUFFIXES",
    "SKIP_DIRS",
    "strip_comments",
    "parse_source",
    "find_root",
    "rank_file",
    "catalog",
    "condense",
    "contract_names",
]

#: 这个 agent 能读的语言。基准不只有 Solidity —— 有几个项目是 Vyper 写的，
#: 而其中���个正是预筛查器用来筛候选的项目。只 glob ``*.sol`` 的 agent 在那里几乎什么都找不到，
#: 一秒就返回空报告，然后在够得着的项目之前就被筛掉了。
SOURCE_SUFFIXES = (".sol", ".vy")

#: 跳过目录：测试、mock、脚本。
SKIP_DIRS = (
    "test", "tests", "mock", "mocks", "script", "scripts", "node_modules",
    "coverage", "artifacts", "cache", "out", "build", "dist", "vendor",
)

_LINE_COMMENT = re.compile(r"//[^\n]*")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_FUNCTION = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s*([^{;]*?)(\{|;)", re.S)
_CONTRACT = re.compile(r"\b(?:contract|library|interface|abstract\s+contract)\s+(\w+)")
_STATE_MAPPING = re.compile(
    r"\bmapping\s*\(\s*[^)]*\)\s+([A-Za-z_]\w*)\s*(?:public|private|internal)?"
)
_STATE_SCALAR = re.compile(
    r"\b([A-Za-z_]\w*)\s+(?:public|private|internal)\s+"
    r"(?:uint\d*|int\d*|address|bool|string|bytes\d*|mapping)"
)
_GUARD_WORDS = ("only", "auth", "require(", "revert", "assert(", "nonreentrant", "whennotpaused")

_VY_DEF = re.compile(r"^def\s+(\w+)\s*\(", re.M)
_VY_DECORATOR = re.compile(r"^@(\w+)", re.M)
_VY_STATE = re.compile(r"^([a-zA-Z_]\w*)\s*:\s*(?!=)([^\n=]+)$", re.M)
_VY_NOT_STATE = frozenset({
    "implements", "event", "interface", "struct", "enum", "flag", "from",
    "import", "constant", "transient", "immutable", "pragma", "license",
})


def strip_comments(text: str) -> str:
    """去掉 ``//`` 与 ``/* */`` 注释。

    注释里的字面量（``"http://x"``）会被误伤，但解析器只关心函数与状态变量，
    代价可以接受。
    """
    text = _BLOCK_COMMENT.sub(" ", text)
    text = _LINE_COMMENT.sub(" ", text)
    return text


def match_block(text: str, brace_index: int) -> int:
    """从 ``{`` 开始找到配对的 ``}``（跳过字符串字面量里的括号）。"""
    depth = 0
    i = brace_index
    n = len(text)
    in_str = False
    in_char = False
    while i < n:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif in_char:
            if c == "\\":
                i += 2
                continue
            if c == "'":
                in_char = False
        else:
            if c == '"':
                in_str = True
            elif c == "'":
                in_char = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return n - 1


class Function:
    """一个合约函数。

    Attributes:
        name: 函数名。
        params: 参数字符串。
        attrs: 修饰符/可见性字符串（如 ``external payable``）。
        body: 函数体（含大括号）。
        start: 在原文中的起始偏移。
        end: 在原文中的结束偏移。
        line: 行号。
    """

    __slots__ = ("name", "params", "attrs", "body", "start", "end", "line")

    def __init__(self, name, params, attrs, body, start, end, line):
        self.name = name
        self.params = params
        self.attrs = attrs
        self.body = body
        self.start = start
        self.end = end
        self.line = line

    @property
    def external(self) -> bool:
        return "external" in self.attrs or "public" in self.attrs

    @property
    def guarded(self) -> bool:
        """**很宽松**：body 开头出现任何 ``require(`` 就算「有防护」。

        审计决策不要用这个属性 —— ``require(balances[x] >= amount)`` 是一句余额检查，
        不是权限检查。权限与重入锁请用 ``helpers.class_probes`` 里各自的判定。
        """
        blob = (self.attrs + " " + self.body[:400]).lower()
        return any(word in blob for word in _GUARD_WORDS)

    def signature(self) -> str:
        flags = " ".join(
            w for w in self.attrs.split()
            if w in ("external", "public", "internal", "private", "view", "pure", "payable")
        )
        return "%s(%s) %s" % (self.name, " ".join(self.params.split())[:90], flags)


def parse_functions(clean: str) -> list[Function]:
    """从（已去注释的）Solidity 文本里抽出函数。"""
    out: list[Function] = []
    for m in _FUNCTION.finditer(clean):
        name = m.group(1)
        params = m.group(2)
        attrs = (m.group(3) or "").strip()
        brace_at = m.end() - 1
        if m.group(4) == ";":
            body = ";"
        else:
            body = clean[brace_at:match_block(clean, brace_at) + 1]
        out.append(Function(
            name, params, attrs, body,
            m.start(), m.end(),
            clean.count("\n", 0, m.start()) + 1,
        ))
    return out


def parse_state(clean: str, functions: list[Function]) -> dict[str, str]:
    """抽状态变量名 -> 声明。"""
    state: dict[str, str] = {}
    for m in _STATE_MAPPING.finditer(clean):
        state[m.group(1)] = m.group(0).strip()
    for m in _STATE_SCALAR.finditer(clean):
        state.setdefault(m.group(1), m.group(0).strip())
    return state


def parse_functions_vyper(clean: str) -> list[Function]:
    """Vyper 的函数是模块级 ``def``，没有 ``function`` 关键字。"""
    out: list[Function] = []
    for m in _VY_DEF.finditer(clean):
        name = m.group(1)
        # 参数到右括号为止
        open_paren = clean.find("(", m.start())
        if open_paren < 0:
            continue
        close_paren = clean.find(")", open_paren)
        if close_paren < 0:
            continue
        params = clean[open_paren + 1:close_paren]
        # 函数体在下一行缩进块
        nl = clean.find("\n", close_paren)
        if nl < 0:
            continue
        line_start = nl + 1
        indent = len(clean[line_start:]) - len(clean[line_start:].lstrip())
        body_lines = []
        pos = line_start
        while pos < len(clean):
            eol = clean.find("\n", pos)
            if eol < 0:
                eol = len(clean)
            line = clean[pos:eol]
            if line.strip():
                cur_indent = len(line) - len(line.lstrip())
                if cur_indent <= indent and body_lines:
                    break
                body_lines.append(line)
            pos = eol + 1
        body = "\n".join(body_lines)
        # 装饰器（@external 等）算 attrs
        attrs = ""
        deco = _VY_DECORATOR.findall(clean[:m.start()])
        for d in reversed(deco):
            if d in ("external", "public", "internal", "private", "view", "pure", "payable"):
                attrs = d + (" " + attrs if attrs else "")
        out.append(Function(
            name, params, attrs, body,
            m.start(), close_paren + 1,
            clean.count("\n", 0, m.start()) + 1,
        ))
    return out


def parse_state_vyper(clean: str, functions: list[Function]) -> dict[str, str]:
    """Vyper 的状态声明是模块级 ``name: type``。"""
    state: dict[str, str] = {}
    for m in _VY_STATE.finditer(clean):
        name = m.group(1)
        if name in _VY_NOT_STATE:
            continue
        if name.lower() in ("def", "return", "if", "for", "while", "assert", "raise", "log"):
            continue
        state[name] = m.group(0).strip()
    return state


def parse_source(clean: str, suffix: str) -> tuple[list[Function], dict[str, str]]:
    """按扩展名分派到 Solidity 或 Vyper 解析器。"""
    if suffix == ".vy":
        return parse_functions_vyper(clean), parse_state_vyper(clean, [])
    return parse_functions(clean), parse_state(clean, [])


def contract_names(clean: str) -> list[str]:
    """合约名列表。"""
    return _CONTRACT.findall(clean)


def find_root(project_dir: str | None) -> Path | None:
    """找到项目根目录。"""
    for candidate in (project_dir, __import__("os").environ.get("PROJECT_DIR"),
                      "/app/project_code", "."):
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.is_dir() and any(
                any(path.rglob("*" + suffix)) for suffix in SOURCE_SUFFIXES):
            return path
    return None


def rank_file(rel: str, text: str, functions: list[Function]) -> int:
    """一个文件有多少可达的攻击面 —— 决定哪些文件值得深读。

    注意：这个排名只适合当**深读的先验**，不适合用来给具体的变量排序。
    """
    low = (rel + " " + text).lower()
    rank = 14 * sum(1 for f in functions if f.external and not f.guarded)
    rank += 3 * sum(1 for f in functions if f.external)
    for word, weight in (
        ("transfer", 8), ("call{", 10), ("delegatecall", 14), ("mint", 8), ("burn", 8),
        ("withdraw", 10), ("deposit", 8), ("claim", 8), ("distribute", 9), ("reward", 7),
        ("swap", 7), ("liquidat", 9), ("collateral", 8), ("oracle", 8), ("price", 6),
        ("vote", 6), ("stake", 6), ("upgrade", 7), ("initialize", 6), ("permit", 6),
    ):
        if word in low:
            rank += weight
    for word, penalty in (("mock", 60), ("test", 50), ("example", 30), ("interface", 25)):
        if word in rel.lower():
            rank -= penalty
    return rank


def catalog(root: Path) -> list[dict]:
    """扫描项目里所有合约文件，按攻击面排序。

    每条记录带 ``usage``（storage 读写图，见 ``helpers.defuse``）与 ``rank``。
    """
    from helpers.defuse import storage_usage

    records = []
    candidates = []
    for suffix in SOURCE_SUFFIXES:
        candidates.extend(root.rglob("*" + suffix))
    for path in sorted(candidates):
        rel = path.relative_to(root).as_posix()
        parts = {p.lower() for p in Path(rel).parts[:-1]}
        if parts & set(SKIP_DIRS):
            continue
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not raw.strip() or len(raw) > 900_000:
            continue
        suffix = path.suffix.lower()
        # Vyper 的注释是 ``#`` 和三引号，Solidity 的注释剥离器留着它们无害 ——
        # 它只做删除。
        clean = strip_comments(raw) if suffix == ".sol" else raw
        functions, state = parse_source(clean, suffix)
        if not functions:
            continue
        records.append({
            "rel": rel,
            "text": raw,
            "functions": functions,
            "state": state,
            "contracts": contract_names(clean),
            "usage": storage_usage(functions, state),
            "rank": rank_file(rel, raw, functions),
        })
    records.sort(key=lambda r: -r["rank"])
    return records[:90]


def condense(text: str, limit: int) -> str:
    """超长文件保留头尾 —— 中间通常最不承重。"""
    if len(text) <= limit:
        return text
    head = int(limit * 0.7)
    return text[:head] + "\n/* ... elided ... */\n" + text[-(limit - head):]
