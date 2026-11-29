"""更深一层的结构探测器 —— 补上「只看单个函数」漏掉的五种真实形状。

**为什么有这个模块。** 只在自建 fixture 上测过 8/8，拿到 OpenZeppelin 官方的
Damn Vulnerable DeFi（每一关都是故意写坏的，漏洞公开可查）一测，位置命中只有
3/8。差距全在下面五种形状上 —— 它们有一个共同点：**出问题的不是某一个函数，
而是两个函数之间的关系，或者一次读余额而不是一次写状态**。

1. ``balancecheck`` —— 保护不是 storage 写入，而是**外部余额读**。
   ``uint256 before = token.balanceOf(address(this));`` → 外部调用 →
   ``require(after >= before)``。
   只找「调用后写 state」的探测器完全看不见这种：整个函数一个 storage 都没写，
   可它恰恰是闪电贷的原型，也是重入最常见的落点。

2. ``ledger`` —— 跨函数记账漂移。
   ``deposit()`` 记 ``balances[x] += msg.value``，另一处把价值转出去却不减这个账。
   单看任何一个函数都没问题，问题在两个函数之间。

3. ``arbitrarycall`` —— 目标地址和 calldata 都由用户决定（或由用户写进 storage
   的值决定）。这不是「返回值没检查」，是「这个合约能被当成执行任意代码的跳板」。

4. ``mirror`` —— 手工维护的记账变量被要求等于外部真实余额。两者一旦漂移，
   那个函数就永远 revert，一笔转账就能把整条业务线打死。

5. ``payorder`` —— 先给用户记账，后收用户的钱。

全部是纯正则 + 静态结构，零推理成本。只决定「哪道题值得问」，判断归模型。
"""

from __future__ import annotations

import re

__all__ = ["FAMILY_SPECS", "DETECTORS", "RENDERERS"]


# ---------------------------------------------------------------------------------------------
# 正则
# ---------------------------------------------------------------------------------------------

#: 一次余额快照：``uint256 before = token.balanceOf(address(this));`` 或
#: ``uint256 before = address(this).balance;``。
_BAL_SNAPSHOT = re.compile(
    r"\b(\w+)\s*=\s*[^;\n]{0,120}?"
    r"(?:balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)|address\s*\(\s*this\s*\)\s*\.balance)"
)

#: 用户自己账上的一笔贷记：``balances[msg.sender] += ...`` / ``shares[msg.sender] = ...``
_USER_CREDIT = re.compile(r"\b(\w+)\s*\[\s*msg\.sender\s*\]\s*(?:\+=|=)")

#: 把价值转出合约。
_OUTFLOW = re.compile(
    r"\.sendValue\s*\(|\.transfer\s*\(|\.call\s*\{\s*value|\.call\s*\{\s*value|call\s*\{\s*value"
)

#: 低层调用。
_LOWLEVEL = re.compile(r"([A-Za-z_$][\w$.]*)\s*\.\s*(call|delegatecall)\s*(?:\{[^}]*\}\s*)?\(")

#: 收款：``transferFrom(msg.sender, ...)``。
_COLLECT = re.compile(r"\.transferFrom\s*\(\s*msg\.sender")

#: 记账：``token.mint(msg.sender, amount)``。
_MINT_TO_SENDER = re.compile(r"\.\s*mint\s*\(\s*msg\.sender")

#: 相等比较。
_EQ = re.compile(r"\b(\w+)\s*(==|!=)\s*(\w+)\b")


# ---------------------------------------------------------------------------------------------
# 探测器
# ---------------------------------------------------------------------------------------------


def _external_call_at(body: str):
    """函数体里第一个「控制离开合约」的位置。

    低层调用、transfer、sendValue 都算。
    """
    best = None
    for pattern in (
        re.compile(r"\.\s*(?:call|delegatecall)\s*(?:\{[^}]*\}\s*)?\("),
        re.compile(r"\.\s*sendValue\s*\("),
        re.compile(r"\.\s*transfer\s*\("),
    ):
        m = pattern.search(body)
        if m and (best is None or m.start() < best.start()):
            best = m
    return best


def _detect_balancecheck(rec: dict) -> list[dict]:
    """外部调用之后，用调用前取的余额快照做校验。

    形态：``uint256 before = token.balanceOf(address(this));`` → 外部调用 →
    ``require(after >= before)``。

    整个函数可能一个 storage 都没写 —— 所以「找调用后写 state」的重入探测器
    完全看不见它，但它恰恰是闪电贷的原型。
    """
    out = []
    for fn in rec["functions"]:
        body = fn.body
        call = _external_call_at(body)
        if call is None:
            continue
        snaps = [m.group(1) for m in _BAL_SNAPSHOT.finditer(body)
                 if m.start() < call.start()]
        if not snaps:
            continue
        after = body[call.end():]
        # 调用之后的校验语句里，是否引用了调用前取的快照
        check = re.search(r"(?:require|assert)\s*\(([^;]{0,260})", after)
        if not check:
            continue
        hit = next((s for s in snaps
                    if re.search(r"\b%s\b" % re.escape(s), check.group(1))), None)
        if hit is None:
            continue
        out.append({
            "fn": fn.name,
            "snapshot": hit,
            "call": call.group(0).strip(),
            "check": " ".join(check.group(1).split())[:160],
        })
    return out


def _detect_ledger(rec: dict) -> list[dict]:
    """跨函数记账漂移：贷记了用户余额，却没有在把价值转出去的地方减掉。

    ``deposit()`` 记 ``balances[x] += msg.value``；``flashLoan()`` 把钱转出去，
    从没碰过 ``balances``。单看每一个函数都合理，合起来账就平不了。
    """
    out = []
    credits: list[tuple[str, str]] = []   # (函数名, 映射名)
    for fn in rec["functions"]:
        for m in _USER_CREDIT.finditer(fn.body):
            var = m.group(1)
            if var not in credits and var not in ("_", "i"):
                credits.append((fn.name, var))
    if not credits:
        return out
    for fn in rec["functions"]:
        if not _OUTFLOW.search(fn.body):
            continue
        for credit_fn, var in credits:
            if credit_fn == fn.name:
                continue
            # 这个转出函数有没有动同一个账？
            touched = re.search(r"\b%s\s*\[" % re.escape(var), fn.body)
            if touched:
                continue
            # 有没有别的函数既不记账也不碰这个映射，却被同一个转账付钱？
            out.append({
                "fn": fn.name,
                "mapping": var,
                "credited_in": credit_fn,
                "detail": "moves value out without touching the %s ledger that %s() credits"
                          % (var, credit_fn),
            })
            break
    return out


def _detect_arbitrarycall(rec: dict) -> list[dict]:
    """目标地址或 calldata 由用户决定（直接来自参数，或来自用户写进 storage 的值）。

    这不是「返回值没检查」。是「这个合约能被当成执行任意代码的跳板」——
    谁能决定 calldata，谁就能让合约替自己调任何函数。
    """
    out = []
    for fn in rec["functions"]:
        body = fn.body
        for m in _LOWLEVEL.finditer(body):
            target = m.group(1)
            if target in ("address", "this", "super"):
                continue
            if target in ("address(this)", "this"):
                continue
            # calldata 参数：从 '(' 到配对的 ')'
            start = m.end()
            depth = 1
            i = start
            while i < len(body) and depth:
                if body[i] == "(":
                    depth += 1
                elif body[i] == ")":
                    depth -= 1
                i += 1
            payload = body[start:i - 1]
            payload = payload.split("{", 1)[-1] if "{" in payload and "value" in payload \
                else payload
            # payload 是不是调用者给的变量？空字面量（""）不算 —— 那只是转账。
            user_calldata = bool(re.search(r"\b(data|payload|callData|_data)\b", payload))
            # 目标是不是调用者能挑的？参数名或 storage 取值都算。
            user_target = "." in target or target in ("target", "receiver", "to", "dest",
                                                      "recipient", "spender", "borrower")
            storage_target = bool(re.search(r"\.\w+$", target)) and "address(this)" not in target
            # 空 calldata 的转账不是「任意调用跳板」—— 那只是把钱转走。
            empty_payload = not payload.strip() or payload.strip() in ('""', "''")
            if user_calldata or (user_target and storage_target and not empty_payload):
                out.append({
                    "fn": fn.name,
                    "target": target,
                    "payload": " ".join(payload.split())[:120],
                    "user_calldata": user_calldata,
                    "user_target": user_target,
                })
                break
    return out


def _detect_mirror(rec: dict) -> list[dict]:
    """手工记账变量被要求等于外部真实余额。

    ``assert(poolBalance == balanceBefore)`` —— 两边一旦漂移，这个函数永远 revert，
    一笔转账就能把整条业务线打死。这是「拒绝服务」而不是「资金损失」，但一样是高危。
    """
    out = []
    state_names = set(rec.get("state") or {})
    for fn in rec["functions"]:
        body = fn.body
        snaps = {m.group(1) for m in _BAL_SNAPSHOT.finditer(body)}
        if not snaps:
            continue
        for m in _EQ.finditer(body):
            left, right = m.group(1), m.group(3)
            pair = None
            if left in state_names and right in snaps:
                pair = (left, right)
            elif right in state_names and left in snaps:
                pair = (right, left)
            if pair is None:
                continue
            out.append({
                "fn": fn.name,
                "tracked": pair[0],
                "real": pair[1],
                "detail": "the tracked %s must equal the real balance %s" % pair,
            })
            break
    return out


def _detect_payorder(rec: dict) -> list[dict]:
    """先给用户记账，后收用户的钱。

    两种记账形式都要认：
    * ``shares[msg.sender] += amount`` —— 直接写用户账上
    * ``accToken.mint(msg.sender, amount)`` —— 通过另一个合约给用户铸份额

    两者都在 ``transferFrom(msg.sender, ...)`` 之前时，用户拿到了份额，钱还没到账。
    """
    out = []
    for fn in rec["functions"]:
        body = fn.body
        collect = _COLLECT.search(body)
        if collect is None:
            continue
        credit = None
        for m in _USER_CREDIT.finditer(body):
            if m.start() < collect.start():
                credit = m
                break
        mint = _MINT_TO_SENDER.search(body)
        if mint is not None and mint.start() < collect.start():
            credit = mint
        if credit is None:
            continue
        out.append({
            "fn": fn.name,
            "credit": credit.group(0).strip() if credit else "credit",
            "detail": "credits the caller before collecting their payment",
        })
    return out


# ---------------------------------------------------------------------------------------------
# 探针族定义
# ---------------------------------------------------------------------------------------------

FAMILY_SPECS = (
    {
        "key": "balancecheck",
        "title": "Balance checks made after control leaves the contract",
        "why": (
            "A check that reads the contract's own balance is only meaningful if it runs "
            "against the same balance the caller could have changed. When the snapshot is "
            "taken before an external call and verified after it, the caller decides what "
            "the verification sees."
        ),
        "instruction": (
            "Work through it in this order, briefly:\n"
            "  1. For the function below, find the balance snapshot taken BEFORE the "
            "external call and the check made AFTER it.\n"
            "  2. State precisely what the caller controls during that window: which token "
            "balance, which contract's balance, which mapping.\n"
            "  3. Ask whether the caller can change the checked quantity during the call -- "
            "by transferring value in, by transferring value out, by depositing into a "
            "separate ledger that the same contract also reads, or by calling a second "
            "entry point of this contract from the callback.\n"
            "  4. If the contract keeps a per-user ledger AND a total balance, check "
            "whether the verification compares the TOTAL against a value the caller can "
            "inflate without paying -- for instance by depositing into the ledger while "
            "the total is still measured separately.\n"
            "  5. Give a verdict.\n\n"
            "Only a real accounting break counts. A check that compares like with like, "
            'and a contract that requires the full amount back, are not findings.'
        ),
    },
    {
        "key": "ledger",
        "title": "Ledgers that two functions disagree about",
        "why": (
            "Money that is credited to a per-user balance and money that leaves the "
            "contract are two different things. When one function adds to the ledger and "
            "another spends from the treasury without touching that ledger, the two stop "
            "describing the same pot."
        ),
        "instruction": (
            "Work through it in this order, briefly:\n"
            "  1. Identify the per-user ledger the file maintains, and the function that "
            "credits it.\n"
            "  2. Identify every path that moves value OUT of the contract. For each, state "
            "whether it decrements the ledger, and whether it is even possible to reach "
            "that path while the ledger and the contract's actual balance disagree.\n"
            "  3. The decisive question: can a user get credited for value the contract "
            "never actually received, or withdraw value it only ever counted? Trace one "
            "concrete sequence of calls and say what the ledger says after each step and "
            "what the contract actually holds.\n"
            "  4. Consider the reverse direction too: can the contract's real balance be "
            "increased by a path that does NOT credit the ledger, so the two diverge in "
            "the other direction?\n"
            "  5. Give a verdict.\n\n"
            'If the ledger and the balance always agree, say so and return {"findings":[]}.'
        ),
    },
    {
        "key": "arbitrarycall",
        "title": "Calls whose target and payload the caller chooses",
        "why": (
            "A contract that calls an address and a payload it does not control is a proxy "
            "for whoever does control them. The caller can point it at any contract and "
            "make it perform any call -- including calls that move this contract's own "
            "tokens, or that hit an entry point of this contract which was meant to be "
            "called only by a privileged role."
        ),
        "instruction": (
            "Work through it in this order, briefly:\n"
            "  1. For the low-level call below, state exactly where the target address and "
            "the calldata come from: a parameter, a value the caller wrote earlier, a "
            "value a privileged role wrote, or a constant.\n"
            "  2. If the caller can choose either, they can call ANY function on ANY "
            "contract with ANY arguments. Work out what the worst reachable call is -- "
            "especially one against THIS contract, where the caller might be impersonating "
            "a privileged role by going through this call.\n"
            "  3. Check whether the value sent with the call, the target, or the payload "
            "was stored by a function the caller can reach, and whether that function has "
            "any authorization at all.\n"
            "  4. Check the ordering: is the privileged effect applied before or after "
            "the call, and can the call re-enter a function that has not yet applied it?\n"
            "  5. Give a verdict.\n\n"
            "Only an actual unrestricted call counts. A call to a fixed, trusted contract "
            'with a fixed selector is not a finding -- return {"findings":[]} for those.'
        ),
    },
    {
        "key": "mirror",
        "title": "A tracked total that must mirror a real balance",
        "why": (
            "When a contract keeps its own counter of how much it holds and asserts that "
            "counter against the real balance, the assertion is a tripwire. Anything that "
            "moves value without going through the accounting path -- a direct transfer, a "
            "donation, a rebasing token, a fee -- makes the two disagree, and then every "
            "call that checks the assertion reverts forever."
        ),
        "instruction": (
            "Work through it in this order, briefly:\n"
            "  1. State what the tracked counter counts and what the real balance counts, "
            "and every way the two can differ.\n"
            "  2. List the ways value can enter or leave the contract WITHOUT passing "
            "through the function that updates the counter: a plain transfer to the "
            "contract's address, a token with a transfer fee, a rebasing balance, a "
            "self-destruct, a mint to the contract.\n"
            "  3. For each of those, state what the check does afterwards -- revert, or "
            "silently proceed with a wrong number. A revert here is a denial of service "
            "on every caller who needs that function.\n"
            "  4. Check whether the counter is also read by a pricing, share or "
            "settlement computation, where a wrong value is silently wrong money rather "
            "than a revert.\n"
            "  5. Give a verdict.\n\n"
            "Only a divergence an unprivileged party can cause counts."
        ),
    },
    {
        "key": "payorder",
        "title": "Crediting the caller before taking their payment",
        "why": (
            "Crediting a share, a balance or a reward before the payment that funds it has "
            "landed means the contract is promising value it has not received. If the "
            "payment can be short, deferred or skipped, the promise is free."
        ),
        "instruction": (
            "Work through it in this order, briefly:\n"
            "  1. Find where the caller is credited and where their payment is collected, "
            "and state which comes first.\n"
            "  2. If the credit comes first, ask whether the payment can fail, be skipped, "
            "or be for a different amount than the credit -- including whether the "
            "credited amount is the amount requested while the amount actually taken is "
            "whatever the token moved.\n"
            "  3. Check whether anything between the credit and the collection can let the "
            "caller leave with the credit: an external call, a callback, a re-entrant "
            "entry point.\n"
            "  4. Check whether the credited amount is derived from a value that the "
            "caller controls and the collected amount is not, or the other way round.\n"
            "  5. Give a verdict.\n\n"
            'If the payment is collected and verified before the credit, say so and return {"findings":[]}.'
        ),
    },
)


#: 供 class_probes 构造 ProbeFamily 时取用的三张表。
_TITLES = {
    'balancecheck': 'Balance checks made after control leaves the contract',
    'ledger': 'Ledgers that two functions disagree about',
    'arbitrarycall': 'Calls whose target and payload the caller chooses',
    'mirror': 'A tracked total that must mirror a real balance',
    'payorder': 'Crediting the caller before taking their payment',
}

_WHYS = {
    'balancecheck': "A check that reads the contract's own balance is only meaningful if it runs against the same balance the caller could have changed. When the snapshot is taken before an external call and verified after it, the caller decides what the verification sees.",
    'ledger': 'Money that is credited to a per-user balance and money that leaves the contract are two different things. When one function adds to the ledger and another spends from the treasury without touching that ledger, the two stop describing the same pot.',
    'arbitrarycall': "A contract that calls an address and a payload it does not control is a proxy for whoever does control them. The caller can point it at any contract and make it perform any call -- including calls that move this contract's own tokens, or that hit an entry point of this contract which was meant to be called only by a privileged role.",
    'mirror': 'When a contract keeps its own counter of how much it holds and asserts that counter against the real balance, the assertion is a tripwire. Anything that moves value without going through the accounting path -- a direct transfer, a donation, a rebasing token, a fee -- makes the two disagree, and then every call that checks the assertion reverts forever.',
    'payorder': 'Crediting a share, a balance or a reward before the payment that funds it has landed means the contract is promising value it has not received. If the payment can be short, deferred or skipped, the promise is free.',
}

_INSTRUCTIONS = {
    'balancecheck': "Work through it in this order, briefly:\n  1. For the function below, find the balance snapshot taken BEFORE the external call and the check made AFTER it.\n  2. State precisely what the caller controls during that window: which token balance, which contract's balance, which mapping.\n  3. Ask whether the caller can change the checked quantity during the call -- by transferring value in, by transferring value out, by depositing into a separate ledger that the same contract also reads, or by calling a second entry point of this contract from the callback.\n  4. If the contract keeps a per-user ledger AND a total balance, check whether the verification compares the TOTAL against a value the caller can inflate without paying -- for instance by depositing into the ledger while the total is still measured separately.\n  5. Give a verdict.\n\nOnly a real accounting break counts. A check that compares like with like, and a contract that requires the full amount back, are not findings.",
    'ledger': 'Work through it in this order, briefly:\n  1. Identify the per-user ledger the file maintains, and the function that credits it.\n  2. Identify every path that moves value OUT of the contract. For each, state whether it decrements the ledger, and whether it is even possible to reach that path while the ledger and the contract\'s actual balance disagree.\n  3. The decisive question: can a user get credited for value the contract never actually received, or withdraw value it only ever counted? Trace one concrete sequence of calls and say what the ledger says after each step and what the contract actually holds.\n  4. Consider the reverse direction too: can the contract\'s real balance be increased by a path that does NOT credit the ledger, so the two diverge in the other direction?\n  5. Give a verdict.\n\nIf the ledger and the balance always agree, say so and return {"findings":[]}.',
    'arbitrarycall': 'Work through it in this order, briefly:\n  1. For the low-level call below, state exactly where the target address and the calldata come from: a parameter, a value the caller wrote earlier, a value a privileged role wrote, or a constant.\n  2. If the caller can choose either, they can call ANY function on ANY contract with ANY arguments. Work out what the worst reachable call is -- especially one against THIS contract, where the caller might be impersonating a privileged role by going through this call.\n  3. Check whether the value sent with the call, the target, or the payload was stored by a function the caller can reach, and whether that function has any authorization at all.\n  4. Check the ordering: is the privileged effect applied before or after the call, and can the call re-enter a function that has not yet applied it?\n  5. Give a verdict.\n\nOnly an actual unrestricted call counts. A call to a fixed, trusted contract with a fixed selector is not a finding -- return {"findings":[]} for those.',
    'mirror': "Work through it in this order, briefly:\n  1. State what the tracked counter counts and what the real balance counts, and every way the two can differ.\n  2. List the ways value can enter or leave the contract WITHOUT passing through the function that updates the counter: a plain transfer to the contract's address, a token with a transfer fee, a rebasing balance, a self-destruct, a mint to the contract.\n  3. For each of those, state what the check does afterwards -- revert, or silently proceed with a wrong number. A revert here is a denial of service on every caller who needs that function.\n  4. Check whether the counter is also read by a pricing, share or settlement computation, where a wrong value is silently wrong money rather than a revert.\n  5. Give a verdict.\n\nOnly a divergence an unprivileged party can cause counts.",
    'payorder': 'Work through it in this order, briefly:\n  1. Find where the caller is credited and where their payment is collected, and state which comes first.\n  2. If the credit comes first, ask whether the payment can fail, be skipped, or be for a different amount than the credit -- including whether the credited amount is the amount requested while the amount actually taken is whatever the token moved.\n  3. Check whether anything between the credit and the collection can let the caller leave with the credit: an external call, a callback, a re-entrant entry point.\n  4. Check whether the credited amount is derived from a value that the caller controls and the collected amount is not, or the other way round.\n  5. Give a verdict.\n\nIf the payment is collected and verified before the credit, say so and return {"findings":[]}.',
}


# ---------------------------------------------------------------------------------------------
# 渲染
# ---------------------------------------------------------------------------------------------

RENDERERS = {
    "balancecheck": lambda h: (
        "%s(): snapshots %s before the external call (%s), then verifies the balance "
        "AFTER control has left the contract -- %s"
        % (h["fn"], h["snapshot"], h["call"], h["check"])
    ),
    "ledger": lambda h: (
        "%s(): %s" % (h["fn"], h["detail"])
    ),
    "arbitrarycall": lambda h: (
        "%s(): low-level call to %s with caller-influenced payload -- %s"
        % (h["fn"], h["target"], h["payload"] or "(empty)")
    ),
    "mirror": lambda h: (
        "%s(): %s -- if the two ever disagree, this function reverts for everyone"
        % (h["fn"], h["detail"])
    ),
    "payorder": lambda h: (
        "%s(): %s" % (h["fn"], h["detail"])
    ),
}


DETECTORS = {
    "balancecheck": _detect_balancecheck,
    "ledger": _detect_ledger,
    "arbitrarycall": _detect_arbitrarycall,
    "mirror": _detect_mirror,
    "payorder": _detect_payorder,
}
