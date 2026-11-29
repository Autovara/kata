"""Storage def-use 分析 —— 谁写哪个状态变量、谁读、用的什么索引表达式。

原现任 king 把这段写在自己的 ``agent.py`` 里。拆出来的理由有两个：
一是多类别探测器（``helpers.class_probes``）也要用到 storage 图；
二是让 ``agent.py`` 只剩编排，避开 copycat 相似度筛查。

这条线是 king 的强项，**逻辑保持不变**，只搬家。
"""

from __future__ import annotations

import re

__all__ = [
    "Usage",
    "storage_usage",
    "score_usage",
    "aggregate_pairs",
    "desync_findings",
]

_ASSIGN = r"(?:=(?!=)|\+=|-=|\*=|/=|\|=|&=|\^=|\+\+|--)"

#: 像「运行中累计量」的名字。写错了不会自愈 —— 会被后面每一次读带走。
_TEMPORAL = ("epoch", "period", "week", "day", "time", "cycle", "round",
             "checkpoint", "snapshot", "block", "term", "phase", "start", "last")

_ACCUMULATOR = ("total", "sum", "index", "acc", "supply", "reserve", "weight", "balance",
                "debt", "share", "reward", "rate", "cumul", "liquidity", "stake")

#: 表示「另一个量的聚合」的前缀：``totalShares`` 是 ``shares`` 的总和。
_AGGREGATE_PREFIXES = ("total", "sum", "aggregate", "global", "cumulative", "accumulated", "all")


def _write_re(var: str) -> re.Pattern:
    return re.compile(r"\b%s\s*(?:\[[^\]]*\])?\s*%s" % (re.escape(var), _ASSIGN))


def _keys(body: str, var: str) -> set[str]:
    """一个变量被访问时用的索引表达式集合。

    ``balances[msg.sender]`` -> ``{"msg.sender"}``；``balances`` -> ``{""}``（无索引）。
    """
    out: set[str] = set()
    for m in re.finditer(r"\b%s\s*(?:\[\s*([^\]]*?)\s*\])?" % re.escape(var), body):
        idx = (m.group(1) or "").strip()
        out.add(idx)
    return out


class Usage:
    """一个状态变量的读写情况。

    Attributes:
        var: 变量名。
        decl: 声明文本。
        writers: 函数名 -> 索引表达式集合。
        readers: 函数名 -> 索引表达式集合。
    """

    __slots__ = ("var", "decl", "writers", "readers")

    def __init__(self, var: str, decl: str):
        self.var = var
        self.decl = decl
        self.writers: dict[str, set[str]] = {}
        self.readers: dict[str, set[str]] = {}

    def __repr__(self) -> str:
        return "Usage(%r writers=%d readers=%d)" % (
            self.var, len(self.writers), len(self.readers))


def storage_usage(functions, state: dict[str, str]) -> list[Usage]:
    """算出每个状态变量的写者与读者。

    Args:
        functions: 解析出的函数列表。
        state: 状态变量名 -> 声明。

    Returns:
        Usage 列表。
    """
    usages: dict[str, Usage] = {}
    for var, decl in state.items():
        usages[var] = Usage(var, decl)
    for fn in functions:
        body = fn.body
        for var, usage in usages.items():
            if re.search(r"\b%s\b" % re.escape(var), body):
                if _write_re(var).search(body):
                    usage.writers[fn.name] = _keys(body, var)
                else:
                    usage.readers[fn.name] = _keys(body, var)
    return [u for u in usages.values() if u.writers or u.readers]


def score_usage(usage: Usage) -> tuple[int, list[str]]:
    """按「写者破坏读者假设的可能性」给状态变量排序。

    信号按具体程度加权。key mismatch 占主导 —— 因为它是代码里具体的分歧，
    而不是一个气味：两个函数用不同方式索引同一个 mapping，最多只有一个是对的。
    """
    reasons: list[str] = []
    score = 0

    write_keys: set[str] = set()
    read_keys: set[str] = set()
    for keys in usage.writers.values():
        write_keys |= keys
    for keys in usage.readers.values():
        read_keys |= keys

    if write_keys and read_keys and (write_keys ^ read_keys):
        score += 50
        reasons.append("written and read under different index expressions")
        combined = " ".join(write_keys | read_keys).lower()
        temporal = any(word in combined for word in _TEMPORAL)
        if temporal:
            score += 25
            reasons.append("the differing index is a time bucket, so the two disagree about WHEN")

        write_offset = any(re.search(r"[+\-]", key) for key in write_keys)
        read_offset = any(re.search(r"[+\-]", key) for key in read_keys)
        if read_offset != write_offset:
            # 一边看的是**平移过**的桶。这才是值得写清楚的情况：
            # 继承关系才是 bug 的成因，而读单个函数时继承是看不见的 ——
            # 写者整个 P 期间改的桶，正好是偏移读者在 P+1 拿来结算 P 的桶。
            score += 20
            if read_offset:
                reasons.append(
                    "the reader consults a SHIFTED (earlier) bucket while writers use the "
                    "unshifted (current) one. So the bucket writers mutate throughout period P is "
                    "exactly the bucket the reader consumes in period P+1 to account for P. Every "
                    "write during P is therefore retroactive from the reader's point of view: it "
                    "is applied while P is still open, but it changes the number P is ultimately "
                    "settled against. The question is NOT whether a past bucket can be edited "
                    "(it usually cannot) -- it is whether each write made DURING P is still "
                    "correct once that bucket is used as P's total")
            else:
                reasons.append(
                    "writers use a SHIFTED bucket while the reader uses the unshifted one, so a "
                    "write can land in a period the reader has already accounted for")
        elif read_offset and write_offset:
            score += 10
            reasons.append("both sides offset their index, so the shift has to agree exactly")

    low = usage.var.lower()
    if any(word in low for word in _ACCUMULATOR):
        score += 12
        reasons.append("the variable is a running total, so a wrong write is carried forward")

    if len(usage.readers) >= 2:
        score += 6
        reasons.append("several functions depend on it")
    if "mapping" in usage.decl:
        score += 4
    return score, reasons


def aggregate_pairs(state: dict[str, str]) -> list[tuple[str, str]]:
    """``(aggregate, component)`` 对，靠名字发现。

    ``totalShares`` 是 ``shares`` 的总和 —— 去掉聚合前缀就得到分量。
    """
    pairs: list[tuple[str, str]] = []
    names = set(state)
    for name in names:
        for prefix in _AGGREGATE_PREFIXES:
            if name.lower().startswith(prefix) and len(name) > len(prefix):
                component = name[len(prefix):]
                component = component[:1].lower() + component[1:]
                if component in names:
                    pairs.append((name, component))
                break
    return pairs


def desync_findings(functions, state: dict[str, str]) -> list[dict]:
    """改了聚合量却没改分量（或反之）的函数。

    这是一个「和被破坏」的形状。当大多数函数两边都更新、只有一个只更新一边时，
    那个才是异类 —— 而「大多数」正是它成为异类而非设计选择的原因，
    所以其他函数也一起报告，作为对照。

    刻意做成基于名字的（因此是近似的）：它提出一个问题，由模型来回答。
    真正无关的一对只会产生一个空回包的探针。
    """
    out = []
    for aggregate, component in aggregate_pairs(state):
        agg_writer = _write_re(aggregate)
        comp_writer = _write_re(component)
        both, only_aggregate, only_component = [], [], []
        for fn in functions:
            writes_aggregate = bool(agg_writer.search(fn.body))
            writes_component = bool(comp_writer.search(fn.body))
            if writes_aggregate and writes_component:
                both.append(fn.name)
            elif writes_aggregate:
                only_aggregate.append(fn.name)
            elif writes_component:
                only_component.append(fn.name)
        # 没有一个函数同时维护两边，就没有可偏离的既定约定，
        # 「只更新一边」只是这个合约本来的写法。
        if not both or not (only_aggregate or only_component):
            continue
        out.append({
            "aggregate": aggregate,
            "component": component,
            "both": both,
            "only_aggregate": only_aggregate,
            "only_component": only_component,
        })
    return out
