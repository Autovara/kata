"""多类别漏洞探针族 —— 在现任 king 的 storage def-use 之上扩展覆盖面。

**为什么需要它**

现任 king（``jonathanchang31-20260730-06``）的探针全部集中在**一条线**上：
storage 变量的 def-use 图（``score_usage``）+ 聚合量/分量的失配（``desync_findings``）。
这两条线本质上都属于 **accounting / storage accounting** 一个类别。

但 SN60 的基准是 ``curated-highs-only-2025-08-08.json`` —— 只保留**高危**漏洞的项目，
覆盖的是完整的 Solidity 高危分类：重入、权限绕过、精度丢失、外部调用返回值未检查、
签名与域分隔、初始化、随机数、闪电贷……

king 的挑战成绩印证了这个缺口：

    king:      pass 0.0   detection 0.0   TP 0/32   F1 0.0
    candidate: pass 0.1429 detection 0.0625 TP 2/32  F1 0.114

king 找到了 **0 个** 真漏洞。**不是它写得不好，是它只问了一个类别的问题。**
一个只问 storage accounting 的 agent，在一份全类别基准上必然低召回。

**本模块做什么**

在不动 king 原有两条线的前提下，增加一个**可插拔的探针族**：

    每个类别 = 一个探测器（纯结构分析）+ 一个 prompt 模板 + 一个打分

探测器全部是**确定性的静态分析**（正则 + AST 级别的文本处理），不消耗任何 LLM 调用。
它们只负责「把值得问的问题挑出来」，判断仍然交给模型 —— 与 king 的哲学一致：
结构提出，推理裁决。

新增类别：

| 类别 | 探测器抓什么 | 典型高危后果 |
|---|---|---|
| ``reentrancy`` | 外部调用（call/delegatecall/transfer）前后的状态写入顺序 | 重复提款、状态回滚 |
| ``access`` | 修饰符缺失 + onlyOwner/self 判定 + tx.origin | 权限绕过、任意人可调用 |
| ``precision`` | 除法/乘法与整除、舍入方向不一致 | 少付多付、份额稀释 |
| ``extcall`` | 低层调用返回值未检查、call{} 错误处理 | 静默失败、状态不一致 |
| ``signature`` | ecrecover 用法、域分隔符、nonce/replay | 签名可伪造、重放 |
| ``initializer`` | initialize 可被重复调用、initializer 修饰符缺失 | 初始化劫持 |

**位置格式的加强**

裁判（``ScaBenchScorerV2``）**从 finding 正文里提取位置**，而不是从结构化字段。
king 的 ``normalize`` 只在 ``rel not in description`` 时才补前缀 —— 如果描述里
写了文件名但没写完整相对路径、或写了函数名但没带括号，正确 finding 会被判成「定位不到」。
本模块的 prompt 一律要求「完整相对路径 + ``name()``」，并在输出阶段做二次兜底修补。
"""

from __future__ import annotations

import re

from helpers import deep_probes
from typing import Optional

__all__ = [
    "CLASS_PROBES",
    "ProbeFamily",
    "detect_all",
    "build_class_prompts",
]


# ---------------------------------------------------------------------------------------------
# 词法工具
# ---------------------------------------------------------------------------------------------

#: 低层外部调用。``call{value: ...}`` 是 Solidity >=0.8 的命名参数形式。
_EXTERNAL_CALL = re.compile(
    r"\.(?:call|delegatecall|staticcall)\s*(?:\{[^}]*\}\s*)?\s*\(",
    re.I,
)

#: 转账 / 发送。
_VALUE_SEND = re.compile(
    r"\.(?:transfer|send)\s*\(|sendValue\s*\(|safeTransfer(?:From)?\s*\(",
    re.I,
)

#: 会把控制权交给外部代码的调用。
_CONTROL_TRANSFER = re.compile(
    r"\.(?:call|delegatecall)\s*(?:\{[^}]*\}\s*)?\s*\(|"
    r"\.(?:transfer|send)\s*\(|sendValue\s*\(|safeTransfer(?:From)?\s*\(|"
    r"\.transferOwnership\s*\(|execute\s*\(|multicall\s*\(",
    re.I,
)

#: 权限判定。``onlyOwner`` / ``onlyRole`` / ``require(msg.sender == ...)`` 等。
_AUTH_GUARD = re.compile(
    r"\bonly[A-Z]\w*\b|"
    r"require\s*\(\s*msg\.sender\s*==|require\s*\(\s*_?msg\.sender\s*==|"
    r"require\s*\(\s*msg\.sender\s*!=|"
    r"_?checkOwner\s*\(|onlyRole\s*\(|_checkRole\s*\(|"
    r"require\s*\(\s*owner\s*==\s*msg\.sender|"
    r"require\s*\(\s*msg\.sender\s*==\s*owner|"
    r"hasRole\s*\(",
    re.I,
)

#: 真正的权限判定。``king`` 的 ``Function.guarded`` 只要 body 前 400 字符里出现 ``require(``
#: 就算「有防护」—— 而 ``require(balances[x] >= amount)`` 是一句余额检查，不是权限检查。
#: 所以这里不用 ``fn.guarded``，自己判：有没有「比较调用者身份」的检查。
_AUTH_CHECK = re.compile(
    r"require\s*\(\s*!?\s*(?:msg\.sender|_?msg\.sender|tx\.origin|_?sender)\s*[!=]=|"
    r"require\s*\(\s*!?\s*\w+\s*==\s*(?:msg\.sender|_?msg\.sender|tx\.origin|_?sender)|"
    r"_checkOwner\s*\(|_checkRole\s*\(|hasRole\s*\(|onlyRole\s*\(|"
    r"\bonly[A-Z]\w*\b",
    re.I,
)

#: 权限判定里用了 ``tx.origin`` —— 会被中间合约转发，经典钓鱼绕过。
_TX_ORIGIN_AUTH = re.compile(
    r"require\s*\(\s*!?\s*tx\.origin\s*[!=]=|"
    r"require\s*\(\s*!?\s*\w+\s*==\s*tx\.origin|"
    r"tx\.origin\s*[!=]=",
    re.I,
)

#: 重入锁修饰符（无论修饰符定义在哪个合约、body 里有没有显式调用）。
_REENTRANCY_GUARD = re.compile(
    r"\bnonReentrant\b|\bnoReentrancy\b|\breentrancyGuard\b|\bnonReentrantView\b|"
    r"\b_reentrancyGuard\b|\b_locked\b|\b_reentrancyStatus\b",
    re.I,
)

#: 权限修饰符。``onlyOwner`` / ``onlyRole`` / ``requiresAuth`` 之类。
_AUTH_MODIFIER = re.compile(
    r"\bonly[A-Z]\w*\b|\brequiresAuth\b|\bauth\w*\b|\bonlyAdmin\b|\bonlyRole\b|"
    r"\bwhenNotPaused\b|\bonlyEOA\b",
    re.I,
)

#: 自调用判定。
_SELF_CALL = re.compile(r"\bthis\.\s*(\w+)\s*\(")

#: 整除 / 乘除。Solidity 没有浮点，所有除法都是整除。
_DIVISION = re.compile(
    r"[^=!<>+\-*/%]/\s*[^/*=]|"
    r"[^=!<>+\-*/%]\*[^=/*]|"
    r"\b(?:mulDiv|divWad|mulWad|wad|ray|fixed)\b",
    re.I,
)

#: 舍入方向相关。
_ROUNDING = re.compile(
    r"\b(?:round|roundUp|ceilDiv|mulDiv|divWad|mulWad|Rounding)\w*\b|"
    r"\bRounding\.\w+",
    re.I,
)

#: ecrecover / 签名相关。
_SIGNATURE = re.compile(
    r"\becrecover\s*\(|ECDSA\.|\brecoverSigner\b|"
    r"\bpermit\s*\(|DOMAIN_SEPARATOR|domainSeparator|typeHash|"
    r"\bEIP712\b|_hashTypedDataV4|nonces\b",
    re.I,
)

#: 初始化。
_INITIALIZER = re.compile(
    r"\binitialize\s*\(|\binitializer\b|\breinitializer\b|"
    r"\b__init\b|\binit\s*\(",
    re.I,
)

#: 初始化函数名。``\binit\s*\(`` 匹配不到 ``initialize(``（后面是 ``ialize`` 不是 ``(``），
#: 所以函数名要单独判。
_INIT_FN_NAME = re.compile(
    r"^(?:initialize|init|setup|__init|initializer|configure|setUp)$",
    re.I,
)

#: 随机数。
_RANDOMNESS = re.compile(
    r"\bblock\.(?:timestamp|number|prevrandao|difficulty)\b|"
    r"\bkeccak256\s*\(|"
    r"\brand\b|random",
    re.I,
)

#: 状态写入。写 storage 的语句。
#:
#: 注意：``balances[msg.sender] -= amount`` 里的变量名后面跟着下标 ``[...]``，
#: 所以捕获组不能紧贴赋值号 —— 必须允许中间出现任意非空白（但不能跨分号），
#: 否则只能匹配到 ``msg.sender``，把真正的变量名丢掉。
_STATE_WRITE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\])?\s*(?:[+\-*/|&^]?=|\+\+|--)(?!=)"
)

#: 局部变量声明（``uint256[] memory prices = new uint256[](n);``）里的赋值不是状态写入。
#: ``memory`` / ``calldata`` 局部变量活在栈上；``storage`` 指针才真的指向状态。
_LOCAL_DECL = re.compile(
    r"\b\w+\s+(?:memory|calldata)\s+\w+\s*(?:\[[^\]\n]*\])?\s*="
)

#: view / pure 函数不改 storage —— 它们的任何赋值都是局部变量。
_READONLY = re.compile(r"\bview\b|\bpure\b", re.I)

#: 非 constant / view 的函数才是可写的入口。
_EXTERNAL_MUTATION = re.compile(
    r"\bpublic\b|\bexternal\b", re.I
)


# ---------------------------------------------------------------------------------------------
# 探针族定义
# ---------------------------------------------------------------------------------------------


class ProbeFamily:
    """一个漏洞类别的探测器 + prompt 模板。

    Attributes:
        key: 类别标识（也用于 job 名前缀）。
        title: 给模型看的问题标题。
        instruction: 提问方式与推理步骤。
        why: 为什么这个类别值得问（写进 prompt，增加模型认真对待的动机）。
    """

    __slots__ = ("key", "title", "instruction", "why")

    def __init__(self, key: str, title: str, instruction: str, why: str) -> None:
        self.key = key
        self.title = title
        self.instruction = instruction
        self.why = why


#: 全部探针族。顺序即优先级（靠前的先跑，因为预算有限）。
CLASS_PROBES: tuple[ProbeFamily, ...] = (
    ProbeFamily(
        key="access",
        title="Authorization bypass",
        why=(
            "An unguarded entry point that moves funds, changes balances, or writes privileged "
            "state is the single most common source of lost funds in these audits."
        ),
        instruction=(
            "Work through it in this order, briefly:\n"
            "  1. List every externally callable function in the code below and mark which ones "
            "actually change state, balances, ownership or approvals.\n"
            "  2. For each state-changing one, state exactly what stops an arbitrary address from "
            "calling it. Quote the check, or say plainly that there is none.\n"
            "  3. If a check exists, look at what it compares against. A comparison to a stored "
            "owner address that can itself be changed by another function is a check in name only. "
            "A check that reads tx.origin instead of msg.sender follows the caller through a "
            "contract, not the user.\n"
            "  4. Look for a second path to the same privileged effect: a function that calls an "
            "internal function which performs the privileged write without repeating the check.\n"
            "  5. Give a verdict.\n\n"
            "Only an actual bypass counts. A function that is properly guarded is not a finding."
        ),
    ),
    ProbeFamily(
        key="reentrancy",
        title="Reentrancy and state-update ordering",
        why=(
            "When control leaves the contract before the state it depends on is updated, the "
            "caller can come back in and repeat the operation. This is where 'stake, then pay' "
            "becomes 'pay, then pay again'."
        ),
        instruction=(
            "Work through it in this order, briefly:\n"
            "  1. Find every place where control can leave this contract: a low-level call, a "
            "transfer, a hook, an ERC777-style callback, or a call into an arbitrary target.\n"
            "  2. For each one, look at the state writes immediately before and immediately after "
            "it. Write down which state variables are read before the call and written after it.\n"
            "  3. The question is whether the state that authorises the operation has been "
            "updated BEFORE the external call, or only after it. If it is updated after, the "
            "caller can re-enter while the old value is still in place.\n"
            "  4. Check whether a reentrancy guard actually covers this path: it must be on the "
            "right modifier, on the right contract, and it must be entered before the call, not "
            "after. A guard on one function does not protect a different function that reaches "
            "the same state.\n"
            "  5. Give a verdict.\n\n"
            "Only a real reentrant path counts. If the state is updated first, or a guard covers "
            "it, say so and return {\"findings\":[]}."
        ),
    ),
    ProbeFamily(
        key="extcall",
        title="Unchecked low-level call results",
        why=(
            "A low-level call that returns false instead of reverting leaves the contract "
            "believing the transfer succeeded. The accounting moves, the money does not."
        ),
        instruction=(
            "Work through it in this order, briefly:\n"
            "  1. Find every low-level call: call, delegatecall, staticcall, and any use of "
            "sendValue or a raw transfer. Note whether the return value is captured at all.\n"
            "  2. If the value is captured, find where it is checked. If it is checked only in "
            "some branches, name the branches where it is not.\n"
            "  3. If the value is NOT captured, state what the code assumes afterwards: that a "
            "balance was credited, that a token was received, that a stake was recorded. If it "
            "credits or records state after an unchecked call, that is a finding -- the honest "
            "failure mode is a silent divergence between what the contract believes and what "
            "actually happened.\n"
            "  4. For delegatecall specifically, check what happens to the callee's returndata "
            "and whether the callee can overwrite this contract's storage.\n"
            "  5. Give a verdict.\n\n"
            "Only an unchecked call with a real state consequence counts. A call whose failure "
            "reverts the whole transaction is fine."
        ),
    ),
    ProbeFamily(
        key="precision",
        title="Precision loss and rounding",
        why=(
            "Solidity has no floating point, so every division truncates. When the rounding "
            "direction is inconsistent between what is owed and what is paid, the difference is "
            "systematically taken from one side."
        ),
        instruction=(
            "Work through it in this order, briefly:\n"
            "  1. Find every division, multiplication and share/rate computation in the code.\n"
            "  2. For each, state what happens to the remainder: it is truncated toward zero. "
            "Name who ends up with the dust -- the protocol or the user.\n"
            "  3. Look for the asymmetric case: the same quantity computed once with rounding "
            "that favours the protocol and once with rounding that favours the user, or the "
            "other way round. A deposit that rounds down and a withdrawal that rounds down "
            "compounds in one direction over many transactions.\n"
            "  4. Look for a multiply-then-divide versus divide-then-multiply mismatch on the "
            "same underlying ratio. These are not equal, and the difference scales with the "
            "amount.\n"
            "  5. Consider the extreme case: what happens when the amount is small enough that "
            "the division yields zero, or when it is large enough to overflow the intermediate "
            "product?\n"
            "  6. Give a verdict.\n\n"
            "Only a rounding difference with a real, nameable loss of funds counts. Dust that "
            "stays dust is not a finding."
        ),
    ),
    ProbeFamily(
        key="signature",
        title="Signature, domain separation and replay",
        why=(
            "A signature that is verified without the right domain, nonce or expiry can be "
            "replayed against a different contract, a different chain, or a second time."
        ),
        instruction=(
            "Work through it in this order, briefly:\n"
            "  1. Find every signature verification: ecrecover, ECDSA.recover, EIP-712 typed "
            "data hashing, permit.\n"
            "  2. For each, state what is bound into the hash: the chain id, the verifying "
            "contract address, a nonce, a deadline. A hash that omits the contract address can "
            "be replayed against a different contract that shares the same signer.\n"
            "  3. Check the nonce: is it read, incremented, and checked against the value that "
            "was signed? Is the increment atomic with the use? Can two different signed messages "
            "use the same nonce?\n"
            "  4. Check the recovery: is the recovered address compared for EQUALITY to the "
            "signer, and is the malformed-signature case (address 0, or an address that was "
            "not actually recovered) rejected?\n"
            "  5. Give a verdict.\n\n"
            "Only an exploitable replay or forgery counts."
        ),
    ),
    ProbeFamily(
        key="initializer",
        title="Initialization and setup",
        why=(
            "A proxy or an upgradeable contract is only as safe as its initializer. If the "
            "initializer can run twice, the second run hands control to whoever called it."
        ),
        instruction=(
            "Work through it in this order, briefly:\n"
            "  1. Find the initializer: a function named initialize or init, and any state flag "
            "that is meant to record that setup already happened.\n"
            "  2. Check whether the flag is actually set, and whether it is set BEFORE the "
            "privileged assignments, and whether the whole function is guarded so it can run only "
            "once.\n"
            "  3. If this contract is used behind a proxy, check who is allowed to call the "
            "initializer on the implementation. If anyone can call it on the live proxy, the "
            "proxy's owner can be overwritten.\n"
            "  4. Check the same question for any upgrade or ownership-transfer function: who "
            "can call it, and can that caller be changed by an unprivileged path?\n"
            "  5. Give a verdict.\n\n"
            "Only a reachable, exploitable initialisation or takeover counts."
        ),
    ),
)


#: 第二层探测器带来的探针族。
#: 这些形状（跨函数关系 / 余额校验 / 任意调用 / 记账镜像 / 收款顺序）
#: 在单函数视角下看不见 —— 真实项目里的高危漏洞大多长这样。
#: 第二个列表推导而不是 tuple(...)：Python 3.14 的 tuple() 只接受一个参数。
_DEEP_FAMILIES = tuple([
    ProbeFamily(
        key="balancecheck",
        title=deep_probes._TITLES["balancecheck"],
        instruction=deep_probes._INSTRUCTIONS["balancecheck"],
        why=deep_probes._WHYS["balancecheck"],
    ),
    ProbeFamily(
        key="ledger",
        title=deep_probes._TITLES["ledger"],
        instruction=deep_probes._INSTRUCTIONS["ledger"],
        why=deep_probes._WHYS["ledger"],
    ),
    ProbeFamily(
        key="arbitrarycall",
        title=deep_probes._TITLES["arbitrarycall"],
        instruction=deep_probes._INSTRUCTIONS["arbitrarycall"],
        why=deep_probes._WHYS["arbitrarycall"],
    ),
    ProbeFamily(
        key="mirror",
        title=deep_probes._TITLES["mirror"],
        instruction=deep_probes._INSTRUCTIONS["mirror"],
        why=deep_probes._WHYS["mirror"],
    ),
    ProbeFamily(
        key="payorder",
        title=deep_probes._TITLES["payorder"],
        instruction=deep_probes._INSTRUCTIONS["payorder"],
        why=deep_probes._WHYS["payorder"],
    ),
])

CLASS_PROBES = CLASS_PROBES + _DEEP_FAMILIES


# ---------------------------------------------------------------------------------------------
# 探测器
# ---------------------------------------------------------------------------------------------


def _fn_names(fn) -> list[str]:
    """一个函数体里提到的其他函数名（含 this.x() 形式）。"""
    out = set(re.findall(r"\b(\w+)\s*\(", fn.body))
    for m in _SELF_CALL.finditer(fn.body):
        out.add(m.group(1))
    return sorted(out)


def _state_before_after(fn) -> tuple[list[str], list[str]]:
    """函数体里 external call 之前 / 之后被写入的 state 变量名。

    以低层调用点为界切分 body，前半段算 before，后半段算 after。
    """
    body = fn.body
    marks = [m.start() for m in _CONTROL_TRANSFER.finditer(body)]
    if not marks:
        return [], []
    first = marks[0]
    before = {m.group(1) for m in _STATE_WRITE.finditer(body[:first])}
    after = {m.group(1) for m in _STATE_WRITE.finditer(body[first:])}
    # 只保留看起来像 storage 的（首字母小写或驼峰，不含局部变量常见大写开头）
    return sorted(before), sorted(after)


def _detect_reentrancy(rec: dict) -> list[dict]:
    """外部调用前状态未更新，且调用点所在函数没有 reentrancy guard。

    不用 ``fn.guarded``：king 的判定把任何 ``require(`` 都当成防护，
    ``require(balances[msg.sender] >= amount)`` 会让真正的重入函数被跳过。
    这里自己找 reentrancy guard（``nonReentrant`` / ``reentrancy`` / ``_status``）。
    """
    out = []
    for fn in rec["functions"]:
        body = fn.body
        if not _CONTROL_TRANSFER.search(body):
            continue
        # 重入锁可能在修饰符上，也可能在函数体里。
        if _REENTRANCY_GUARD.search(fn.attrs or "") or _REENTRANCY_GUARD.search(body):
            continue
        before, after = _state_before_after(fn)
        if not after:
            # 调用后没有任何状态写入 → 不构成重入窗口（可能是纯读取/通知）
            continue
        # 调用前读了、调用后才写的 state = 重入窗口
        call_at = body.find(_CONTROL_TRANSFER.search(body).group(0))
        reads_before = {m.group(1) for m in re.finditer(
            r"(?<![\w.])([A-Za-z_]\w*)\s*(?![\w=])", body[:call_at])}
        vulnerable = [v for v in after if v in before or v in reads_before]
        if not vulnerable:
            continue
        out.append({
            "fn": fn.name,
            "state": sorted(set(vulnerable)),
            "call": _CONTROL_TRANSFER.search(body).group(0).strip(),
            "read_before": sorted(set(vulnerable)),
            "write_after": sorted(set(vulnerable)),
        })
    return out


def _real_state_writes(fn) -> list[str]:
    """真正落到 storage 的写入 —— 排除局部变量声明。

    ``uint256[] memory prices = new uint256[](n);`` 里的 ``prices = ...``
    是栈上的局部赋值，不是状态写入。但 ``balances[msg.sender] += x`` 是。

    做法：先找出所有 memory/calldata 局部声明的名字，再从写入集合里剔掉它们。
    """
    local = set()
    for m in _LOCAL_DECL.finditer(fn.body):
        for name in re.findall(r"(\w+)\s*(?:\[[^\]\n]*\])?\s*=", m.group(0)):
            local.add(name)
    out = []
    for m in _STATE_WRITE.finditer(fn.body):
        if m.group(1) in local:
            continue
        out.append(m.group(1))
    return out


def _only_own_balance(fn) -> bool:
    """函数是否只动「调用者自己的份额」。

    形如 ``balances[msg.sender] += ...`` / ``shares[msg.sender] -= ...`` ——
    任何人只能动自己的余额，这是用户自有资金，不是权限缺失。
    """
    writes = list(_STATE_WRITE.finditer(fn.body))
    if not writes:
        return False
    # 每一处写入都必须是 msg.sender 下标
    for m in writes:
        var = m.group(1)
        tail = fn.body[m.end(1):m.end(1) + 60]
        if not re.match(r"\s*\[[^\]]*msg\.sender[^\]]*\]", tail):
            return False
    return True


def _detect_access(rec: dict) -> list[dict]:
    """外部可见、无权限判定的状态变更函数。

    不使用 king 的 ``fn.guarded``：它把 ``require(balances[x] >= amount)`` 也算作「有防护」，
    于是一个真正无权限的 setter 会因为同一函数里另一句 require 而被跳过。
    这里自己判「有没有比较调用者身份的检查」。

    **用户自有资金不是权限缺失**：``deposit()`` / ``withdraw()`` 动的是 ``balances[msg.sender]``，
    任何人都能存也都能取自己的钱，这是设计而不是漏洞。把这类函数剔除，否则探测器每问一遍
    就是一次纯浪费的 token —— 而基准的 ``2 of 3 runs`` 阈值对不稳定输出惩罚很重。
    """
    out = []
    for fn in rec["functions"]:
        if not fn.external:
            continue
        # view / pure 不改 storage —— 它们「改状态」的信号全是局部变量。
        if _READONLY.search(fn.attrs or "") or _READONLY.search(fn.body[:160]):
            continue
        # 修饰符在 attrs 里，不在 body 里 —— 只看 body 会把 onlyOwner 的 setter 误报。
        attrs = fn.attrs or ""
        if _AUTH_MODIFIER.search(attrs):
            continue
        if _AUTH_CHECK.search(fn.body):
            # 有身份比较，但仍要标出 tx.origin 绕过
            if _TX_ORIGIN_AUTH.search(fn.body):
                out.append({
                    "fn": fn.name,
                    "has_value": bool(_VALUE_SEND.search(fn.body) or _EXTERNAL_CALL.search(fn.body)),
                    "tx_origin": True,
                })
            continue
        # 明显只读的函数不算（只看真正落到 storage 的写入）
        if not _real_state_writes(fn):
            continue
        # 只动「调用者自己的份额」= 用户自有资金，不是权限问题。
        if _only_own_balance(fn):
            continue
        out.append({
            "fn": fn.name,
            "has_value": bool(_VALUE_SEND.search(fn.body) or _EXTERNAL_CALL.search(fn.body)),
            "tx_origin": False,
        })
    return out


def _detect_extcall(rec: dict) -> list[dict]:
    """低层调用返回值未被检查。"""
    out = []
    for fn in rec["functions"]:
        body = fn.body
        for m in _EXTERNAL_CALL.finditer(body):
            call = m.group(0)
            tail = body[m.end():m.end() + 120]
            # 返回值被接收：紧跟一个标识符或 (ok, ...) / require
            captured = bool(re.match(r"\s*(?:bool|ok|success|\(|require\s*\()", tail))
            # require(..., "...") 或 if (!ok) revert 都算检查
            checked = bool(re.search(
                r"require\s*\(\s*!?\s*\w+\s*[,)]|"
                r"if\s*\(\s*!?\s*\w+\s*\)|"
                r"revert|assert\b",
                tail[:160]))
            if not captured and not checked:
                out.append({
                    "fn": fn.name,
                    "call": call.strip(),
                    "detail": "return value neither captured nor checked",
                })
            elif captured and not checked:
                out.append({
                    "fn": fn.name,
                    "call": call.strip(),
                    "detail": "return value captured but never checked",
                })
            break  # 每个函数先报第一处，避免刷屏
    return out


def _detect_precision(rec: dict) -> list[dict]:
    """存在整除 / 乘除且带舍入的函数。

    ``public`` 也要看 —— 定价函数常常是 ``public view``（``computeOraclePrice()``），
    只看 ``external`` 会漏掉整个价格计算路径。
    """
    out = []
    for fn in rec["functions"]:
        # public / external / view 都要看：定价函数常是 ``public view``，
        # 而它往往是整个价格计算路径的根。
        attrs = (fn.attrs or "") + " " + fn.body[:200]
        if not (fn.external or re.search(r"\bpublic\b|\bview\b", attrs)):
            continue
        body = fn.body
        if not _DIVISION.search(body):
            continue
        rounding = sorted(set(_ROUNDING.findall(body)))[:4]
        out.append({
            "fn": fn.name,
            "rounding": [r for r in rounding if r],
            "has_mulfactor": bool(re.search(r"\b(?:mulDiv|divWad|mulWad)\b", body)),
        })
    return out


def _detect_signature(rec: dict) -> list[dict]:
    """签名验证相关函数。"""
    out = []
    for fn in rec["functions"]:
        if not _SIGNATURE.search(fn.body):
            continue
        body = fn.body
        checks = {
            "chainid": bool(re.search(r"chainid|block\.chainid", body, re.I)),
            "domain": bool(re.search(r"DOMAIN_SEPARATOR|domainSeparator|typeHash|EIP712", body, re.I)),
            "nonce": bool(re.search(r"nonces?\b", body, re.I)),
            "deadline": bool(re.search(r"deadline|expir", body, re.I)),
        }
        out.append({"fn": fn.name, "checks": checks})
    return out


def _detect_initializer(rec: dict) -> list[dict]:
    """初始化 / 所有权转移函数。"""
    out = []
    for fn in rec["functions"]:
        is_init = bool(_INIT_FN_NAME.match(fn.name)) or bool(_INITIALIZER.search(fn.name))
        if not is_init and not _INITIALIZER.search(fn.body):
            continue
        if not fn.external:
            continue
        # 只报真正的初始化/接管入口，不报普通 setter
        if not is_init and not re.search(
                r"\bowner\s*=|\badmin\s*=|\bowner\s*=|ownership|admin\s*=|"
                r"\bsetOwner\b|\btransferOwnership\b|\bsetAdmin\b", fn.body):
            continue
        guarded = bool(_AUTH_CHECK.search(fn.body))
        out.append({
            "fn": fn.name,
            "guarded": guarded,
            "has_flag": bool(re.search(r"initialized|isInitialized|_init\b", fn.body, re.I)),
        })
    return out


_DETECTORS = {
    "reentrancy": _detect_reentrancy,
    "access": _detect_access,
    "extcall": _detect_extcall,
    "precision": _detect_precision,
    "signature": _detect_signature,
    "initializer": _detect_initializer,
}

#: 第二层探测器。它们的命中项结构与第一层一致（都带 ``fn``），
#: 所以下面的渲染与 prompt 构造完全复用。
_DETECTORS.update(deep_probes.DETECTORS)


def detect_all(rec: dict) -> dict[str, list[dict]]:
    """对一个文件跑全部探测器。

    Args:
        rec: catalog() 产出的记录。

    Returns:
        {类别 key: [命中项, ...]}，只含非空的类别。
    """
    out: dict[str, list[dict]] = {}
    for key, fn in _DETECTORS.items():
        try:
            hits = fn(rec)
        except Exception:
            hits = []
        if hits:
            out[key] = hits
    return out


# ---------------------------------------------------------------------------------------------
# Prompt 构造
# ---------------------------------------------------------------------------------------------

#: 各类别命中项的渲染方式。
_RENDERERS = {
    "reentrancy": lambda h: (
        "%s(): makes an external call (%s) and only afterwards writes %s -- the state that "
        "authorises this operation is still stale while control is outside the contract"
        % (h["fn"], h["call"], ", ".join(h["state"]) or "state")
    ),
    "access": lambda h: (
        ("%s(): authorizes the caller with tx.origin, which follows the caller through an "
         "intermediate contract instead of being the address that actually called -- so an "
         "attacker can route a call through a contract they control and still satisfy the check%s"
         % (h["fn"], "; it moves value" if h.get("has_value") else ""))
        if h.get("tx_origin") else
        ("%s(): externally callable, changes state, and contains no authorization check%s"
         % (h["fn"], "; it moves value" if h.get("has_value") else ""))
    ),
    "extcall": lambda h: (
        "%s(): low-level call (%s) -- %s"
        % (h["fn"], h["call"], h["detail"])
    ),
    "precision": lambda h: (
        "%s(): performs integer division or a share/rate computation%s"
        % (h["fn"], (" with explicit rounding (%s)" % ", ".join(h["rounding"])) if h.get("rounding") else "")
    ),
    "signature": lambda h: (
        "%s(): verifies a signature%s"
        % (h["fn"], " -- bound into the hash: " + ", ".join(
            k for k, v in h["checks"].items() if v) if any(h["checks"].values())
        else " -- with no chain id, domain separator, nonce or deadline visible")
    ),
    "initializer": lambda h: (
        "%s(): an initialization or ownership-transfer entry point%s%s"
        % (h["fn"],
           " that is guarded" if h["guarded"] else " with NO guard",
           " and records an initialized flag" if h.get("has_flag") else " and sets no initialized flag")
    ),
}

#: 第二层探测器的渲染方式。
_RENDERERS.update(deep_probes.RENDERERS)


def build_class_prompts(
    rec: dict,
    family: ProbeFamily,
    hits: list[dict],
    *,
    function_text,
    rubric: str,
    shape: str,
    max_chars: int,
    max_functions: int = 8,
) -> list[str]:
    """为一个文件的一个类别生成 prompt。

    Args:
        rec: catalog 记录。
        family: 探针族定义。
        hits: 该类别的命中项。
        function_text: 外部提供的函数正文渲染器（king 的 function_text）。
        rubric: king 的 RUBRIC 常量。
        shape: king 的 SHAPE 常量。
        max_chars: prompt 总长度上限。
        max_functions: 最多带几个函数正文。

    Returns:
        prompt 列表（通常 1 个）。
    """
    if not hits:
        return []

    lines = [_RENDERERS.get(family.key, lambda h: h.get("fn", "?")) (h) for h in hits]
    body_hint = "\n".join("  - " + l for l in lines[:12])

    head = (
        "A structural pass over this contract raised a question of one specific kind: "
        "%s\n\n"
        "%s\n\n"
        "WHY THIS MATTERS:\n%s\n\n"
        "SIGNALS FOUND IN THIS FILE:\n%s\n\n"
        "This is a CANDIDATE, not a known bug, and most candidates of this kind are fine. "
        'If the code below shows the concern is handled, return {"findings":[]}. Report only '
        "what you can trace in the code.\n\n"
        "FILE: %s\n\n"
        % (family.title.lower(), family.instruction, family.why, body_hint, rec["rel"])
    )

    # 选出最相关的函数正文：命中项涉及的函数优先。
    hit_names = []
    for h in hits:
        n = h.get("fn")
        if n and n not in hit_names:
            hit_names.append(n)
    # 补充调用方 / 被调用方，便于模型看清上下文
    extra = []
    for fn in rec["functions"]:
        if fn.name in hit_names or fn.name in extra:
            continue
        if any(h.get("fn") in fn.body for h in hits):
            extra.append(fn.name)
        if len(extra) >= 3:
            break

    ordered = hit_names + extra
    room = max_chars - len(head) - len(rubric) - len(shape) - 80
    share = max(600, room // max(1, len(ordered)))
    blocks = []
    for name in ordered[:max_functions]:
        text = function_text(rec, name, share)
        if not text:
            continue
        block = "\n===== %s() =====\n%s\n" % (name, text)
        if len(block) > room:
            break
        blocks.append(block)
        room -= len(block)

    tail = (
        "\n" + rubric + "\n"
        "IMPORTANT — where the issue lives: name the file by its relative path ending in .sol, "
        "and write every function you mention as functionName() WITH the parentheses, including "
        "the functions that participate in the issue but not only the one you file it under. "
        "A finding whose location cannot be recovered from the text counts as no finding.\n"
        "Return strict JSON only: " + shape + "\n"
    )
    return [head + "".join(blocks) + tail]
