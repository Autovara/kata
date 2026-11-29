"""Prompt 构造 —— 把结构化线索变成模型能回答的问题。

三类 prompt：

* **probe**：一个具体的 storage 变量被写者/读者以不同索引访问 —— 这是 king 的强项。
* **desync**：聚合量与分量只更新一边。
* **class**：按漏洞类别提问（重入 / 权限 / 精度 / 外部调用 / 签名 / 初始化），
  由 ``helpers.class_probes`` 提供探测器与模板。

所有 prompt 共用同一套 finding 格式（``SHAPE``）与评分口径（``RUBRIC``），
这样不同 pass 的结果可以直接比较、互相去重。
"""

from __future__ import annotations

from typing import Callable, Optional

from helpers.defuse import score_usage

__all__ = [
    "SHAPE",
    "RUBRIC",
    "SYSTEM",
    "build_probes",
    "function_text",
    "probe_prompt",
    "desync_prompt",
    "state_decl",
    "survey_prompt",
    "focus_prompt",
    "PROBE_LIMIT",
]

#: finding 的形状，跨所有 pass 保持一致，结果才能直接比较与去重。
SHAPE = (
    '{"findings":[{"title":str,"severity":"high"|"critical","type":str,"file":str,'
    '"contract":str,"function":str,"description":str,"confidence":0.0-1.0}]}'
)

#: 评分口径：只报 HIGH / CRITICAL，每条必须说清位置、机制、为什么现有检查拦不住、后果。
RUBRIC = (
    "Report only HIGH or CRITICAL severity issues: a way to steal or lock funds, to corrupt "
    "accounting so balances or rewards come out wrong, to bypass authorization, or to brick a core "
    "flow. Ignore gas, style, naming, events, and unreachable or test-only code.\n"
    "Each description MUST state, concretely:\n"
    "  1. the file, by its .sol name, and the function it lives in, written as functionName();\n"
    "  2. the mechanism -- which state or value ends up wrong, and the exact code that makes it so;\n"
    "  3. why the checks already present do not prevent it;\n"
    "  4. the consequence, in terms of funds or accounting.\n"
    "Write EVERY function you mention as functionName(), with the parentheses -- including the "
    "other functions that participate in the issue, not only the one it is filed under. An issue "
    "that spans two functions is only reproducible if both are named, and the state variable "
    "involved should be named too.\n"
    "If a check already present stops the issue, do not report it."
)

SYSTEM = (
    "You are a senior smart-contract security auditor. You report only vulnerabilities you can "
    "justify from the code in front of you, and you name the exact file, contract and function "
    "where each one lives. You do not speculate and you do not pad."
)

#: 一次最多问多少个 storage 探针。
PROBE_LIMIT = 10


def build_probes(records: list[dict]) -> list[dict]:
    """跨文件的 storage 探针，强信号优先。"""
    probes = []
    for rec in records:
        for usage in rec["usage"]:
            score, reasons = score_usage(usage)
            if score < 20:
                continue
            # 文件排名只是**平局时的次序**，而且被硬性压低。它衡量的是整个文件的
            # 攻击面 —— 决定「读哪个文件更深」的先验是对的，但用来给具体变量排序是错的：
            # 又大又忙的合约会因为体量拿到高排名，从而把更精确的 def-use 信号埋掉。
            probes.append({
                "rel": rec["rel"],
                "usage": usage,
                "reasons": reasons,
                "rec": rec,
                "score": score + min(10, max(0, rec["rank"]) // 30),
            })
    probes.sort(key=lambda p: -p["score"])
    return probes[:PROBE_LIMIT]


def function_text(rec: dict, name: str, limit: int) -> str:
    """一个函数的正文（截断到 limit）。"""
    for fn in rec["functions"]:
        if fn.name == name:
            body = fn.body
            if len(body) > limit:
                body = body[:limit] + "\n/* ... truncated ... */"
            return "function %s(%s) %s %s" % (fn.name, fn.params, fn.attrs, body)
    return ""


def state_decl(rec: dict, name: str) -> str:
    """状态变量的声明文本。"""
    return rec["state"].get(name, name)


def probe_prompt(probe: dict) -> str:
    """storage 探针的 prompt：问「写者能不能让读者算出错误结果」。"""
    usage = probe["usage"]
    rec = probe["rec"]
    head = "".join([
        "A structural pass over this contract found one storage variable written by some functions "
        "and read by others, with the signals listed below. Decide whether any writer can leave "
        "that variable in a state which makes a reader compute a WRONG result.\n\n"
        "Work through it in this order, briefly:\n"
        "  1. For each reader, state the invariant it needs -- what must be true of this variable "
        "at the moment it reads, for its result to be correct.\n"
        "  2. Pick ONE concrete bucket and follow it through time. Call the period it belongs to "
        "P. List every write that lands in that bucket while P is open, and then say exactly what "
        "the reader computes from it afterwards.\n"
        "  3. Now the decisive question: is every one of those writes still correct once that "
        "bucket is used for what the reader uses it for? A write can be perfectly reasonable as a "
        "book-keeping update for the live period and still be wrong as part of the total that "
        "period is finally settled against -- especially a subtraction, which removes a "
        "contribution that was counted while entitlements for P were accruing.\n"
        "  4. Give a verdict.\n\n"
        "Do not spend your budget proving a bucket cannot be edited after its period ends; assume "
        "it cannot. The interesting case is the writes that happen while the period is still open. "
        "Once you have a verdict, stop and write the JSON.\n\n"
        "This is a CANDIDATE, not a known bug, and most candidates are fine. If every writer "
        'genuinely preserves what the readers need, return {"findings":[]}. Report only what you '
        "can trace in the code below.\n\n",
        "FILE: %s\n" % probe["rel"],
        "STORAGE: %s\n" % usage.decl,
        "SIGNALS: %s\n" % "; ".join(probe["reasons"]),
        "WRITERS: %s\n" % ", ".join(
            "%s() indexes [%s]" % (n, " | ".join(sorted(k)) if k else "no index")
            for n, k in usage.writers.items()),
        "READERS: %s\n" % ", ".join(
            "%s() indexes [%s]" % (n, " | ".join(sorted(k)) if k else "no index")
            for n, k in usage.readers.items()),
        "\n" + RUBRIC + "\nReturn strict JSON only: " + SHAPE + "\n",
    ])

    room = 30000 - len(head)
    names = list(usage.writers) + list(usage.readers)
    share = max(600, room // max(1, len(names)))
    blocks = []
    for name in names:
        text = function_text(rec, name, share)
        if not text:
            continue
        role = "WRITER" if name in usage.writers else "READER"
        block = "\n===== %s: %s() =====\n%s\n" % (role, name, text)
        if len(block) > room:
            break
        blocks.append(block)
        room -= len(block)
    return head + "".join(blocks)


def desync_prompt(rec: dict, desync: dict) -> str:
    """聚合量/分量失配的 prompt。"""
    aggregate, component = desync["aggregate"], desync["component"]
    head = (
        "This contract keeps a running total and the per-key parts it is supposed to be the sum of. "
        "Some functions update both and keep them consistent. At least one updates only ONE side.\n\n"
        "Decide whether that asymmetry breaks the invariant `%s == sum of %s`, and if it does, what "
        "goes wrong for the code that later reads either value.\n\n"
        "Check specifically:\n"
        "  1. Does the odd function leave the total disagreeing with the parts? Follow the actual "
        "arithmetic -- a subtraction from the total that does not clear the corresponding part "
        "leaves that part still counted by anyone who iterates the parts.\n"
        "  2. Is there an inverse operation elsewhere (a revive, a re-enable, an undo) that "
        "restores one side but not the other? An asymmetric pair is a common way this breaks.\n"
        "  3. Who consumes these values afterwards -- especially anything that DIVIDES by the "
        "total or pays out per part. If the total is smaller than the sum of the parts, a payout "
        "computed per part against a rate derived from the total pays out more in aggregate than "
        "was ever provided.\n\n"
        'If the asymmetry is harmless, say so and return {"findings":[]}. Reach a verdict; do not '
        "keep enumerating scenarios.\n\n"
        "FILE: %s\n"
        "AGGREGATE: %s\nCOMPONENT: %s\n"
        "functions updating BOTH (the intended convention): %s\n"
        "functions updating ONLY the aggregate: %s\n"
        "functions updating ONLY the component: %s\n\n"
        % (aggregate, component, rec["rel"], state_decl(rec, aggregate), state_decl(rec, component),
           ", ".join("%s()" % n for n in desync["both"]) or "none",
           ", ".join("%s()" % n for n in desync["only_aggregate"]) or "none",
           ", ".join("%s()" % n for n in desync["only_component"]) or "none")
        + RUBRIC + "\nReturn strict JSON only: " + SHAPE + "\n"
    )
    names = desync["only_aggregate"] + desync["only_component"] + desync["both"]
    # 任何读这两边之一的函数都是潜在受害者 —— 按份/按比例付钱的地方通常就是其中之一，
    # 没有它，模型看不出失衡的代价。
    readers = [f.name for f in rec["functions"]
               if f.name not in names
               and (desync["aggregate"] in f.body or desync["component"] in f.body)]
    room = 30000 - len(head)
    ordered = names + readers[:3]
    share = max(600, room // max(1, len(ordered)))
    blocks = []
    for name in ordered:
        text = function_text(rec, name, share)
        if not text:
            continue
        block = "\n===== %s() =====\n%s\n" % (name, text)
        if len(block) > room:
            break
        blocks.append(block)
        room -= len(block)
    return head + "".join(blocks)


def survey_prompt(records: list[dict]) -> str:
    """全局概览 prompt：项目里有什么、形状是什么。"""
    lines = []
    for rec in records:
        fns = [f.name for f in rec["functions"] if f.external][:14]
        lines.append("- %s (%s): %s" % (
            rec["rel"],
            ", ".join(rec["contracts"][:3]) or "contract",
            ", ".join("%s()" % n for n in fns) or "no external functions",
        ))
    body = "\n".join(lines)
    head = (
        "You are looking at a smart-contract codebase for the first time. Produce a map of it: "
        "which contracts exist, which functions move value or change privileged state, and where "
        "the money flows.\n\n"
        "For each contract, say in one or two lines what it does and which of its functions are "
        "the ones a user would call to deposit, withdraw, stake, claim, or administer. Name them "
        "as functionName(). If you see an entry point that stands out as unusual -- one that "
        "takes an arbitrary target, one that only a specific role can call, one that runs a "
        "callback -- say so.\n\n"
        "Do not report findings yet. This pass only maps the terrain.\n\n"
        "PROJECTS IN SCOPE:\n%s\n\n" % body
    )
    return head + RUBRIC + "\nReturn strict JSON only: " + SHAPE + "\n"


def focus_prompt(rec: dict) -> str:
    """单文件深读 prompt。"""
    text = rec["text"]
    if len(text) > 46000:
        text = text[:32200] + "\n/* ... elided ... */\n" + text[-13800:]
    head = (
        "Audit this contract thoroughly. It is one of the files with the largest reachable "
        "attack surface in the project.\n\n"
        "Read it as a whole, then go after the value-moving paths:\n"
        "  1. Which functions move value or change balances, shares, debt, ownership, or "
        "approvals? Name them as functionName().\n"
        "  2. For each, what is the precondition, and what is written afterwards?\n"
        "  3. Which functions can be reached without any authorization at all, and do any of them "
        "end up touching state that a privileged function also touches?\n"
        "  4. Is there a path where the same economic effect is achieved by two functions that do "
        "not check each other -- one updates a counter and another reads it, one mints and another "
        "burns, one sets a price and another pays against it?\n\n"
        "Report what you can trace. If a check is already present, do not report the issue.\n\n"
        "FILE: %s\n\n" % rec["rel"]
    )
    return head + text + "\n\n" + RUBRIC + "\nReturn strict JSON only: " + SHAPE + "\n"
