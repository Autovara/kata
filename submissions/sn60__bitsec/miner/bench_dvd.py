"""Damn Vulnerable DeFi —— ground truth 与真实检出率测试。

DVD 是 OpenZeppelin 官方的教学靶场，每一关都是**故意**写坏的合约，
而且漏洞是公开的（这就是它的教学价值）。这是比自建 fixture 强得多的验证：
真项目、真漏洞、公开答案。

ground truth 从 exploit 测试代码里反推：攻击者实际调用的那个池子方法，
就是漏洞所在的位置。
"""

import re
import subprocess
import sys
from pathlib import Path

DST = "/vol1/_staging/kata-work/kata/submissions/sn60__bitsec/miner/gongwei800-ui-20261129-01"
sys.path.insert(0, DST)

from helpers.class_probes import CLASS_PROBES, detect_all
from helpers.solidity_parse import catalog

DVD = Path("/vol1/_staging/kata-work/bench/damn-vulnerable-defi")

#: 每一关：关卡名 -> (漏洞所在文件, 漏洞所在函数, 漏洞类别, 一句话说明)
#:
#: 来源是 DVD 的 exploit 测试代码 —— 攻击者调用的方法就是漏洞点。
GROUND_TRUTH = {
    "naive-receiver": {
        "file": "contracts/naive-receiver/NaiveReceiverLenderPool.sol",
        "function": "flashLoan",
        "categories": ["arbitrarycall"],
        "desc": "borrower 由用户指定并接收 ETH —— 任意收款方",
    },
    "puppet": {
        "file": "contracts/puppet/PuppetPool.sol",
        "function": "borrow",
        "categories": ["precision", "access"],
        "desc": "抵押品按 uniswapOracle 的现价算，而现价可被单向操纵抬到任意高",
    },
    "selfie": {
        "file": "contracts/selfie/SimpleGovernance.sol",
        "function": "executeAction",
        "categories": ["arbitrarycall"],
        "desc": "executeAction 对用户指定的 receiver+data 做 call —— 治理变成任意调用跳板",
    },
    "side-entrance": {
        "file": "contracts/side-entrance/SideEntranceLenderPool.sol",
        "function": "flashLoan",
        "categories": ["ledger"],
        "desc": "flashLoan 把 ETH 转出去却不减 balances[] 账；回调里重入 deposit() 就能把同一笔钱借两次",
    },
    "the-rewarder": {
        "file": "contracts/the-rewarder/TheRewarderPool.sol",
        "function": "deposit",
        "categories": ["payorder"],
        "desc": "deposit 先 accToken.mint 记份额，再 transferFrom 收币；且 distributeRewards 在中间结算",
    },
    "truster": {
        "file": "contracts/truster/TrusterLenderPool.sol",
        "function": "flashLoan",
        "categories": ["arbitrarycall"],
        "desc": "target 与 data 都由用户指定 —— 任意调用跳板",
    },
    "unstoppable": {
        "file": "contracts/unstoppable/UnstoppableLender.sol",
        "function": "flashLoan",
        "categories": ["mirror", "balancecheck"],
        "desc": "assert(poolBalance == balanceBefore) —— 记账与真实余额可漂移，一次转账打死全池",
    },
    "compromised": {
        "file": "contracts/compromised/Exchange.sol",
        "function": "buyOne",
        "categories": ["access", "extcall"],
        "desc": "交易所按 oracle 中位价成交，而可信源可任意报价 —— 定价被单方面操纵",
    },
}


def ground_truth_check():
    """核对 ground truth 的文件/函数真的存在于代码里 —— 防止我自己写错。"""
    records = catalog(DVD)
    by_rel = {r["rel"]: r for r in records}
    ok = 0
    for level, gt in GROUND_TRUTH.items():
        rel = gt["file"]
        rec = by_rel.get(rel)
        if rec is None:
            print("  ❌ %-16s 文件不存在: %s" % (level, rel))
            continue
        names = {f.name for f in rec["functions"]}
        if gt["function"] not in names:
            print("  ⚠️  %-16s 函数 %s 不在 %s（实际: %s）"
                  % (level, gt["function"], rel, sorted(names)[:8]))
            continue
        ok += 1
    print("  ground truth 核对: %d/%d 项有效" % (ok, len(GROUND_TRUTH)))
    return records


def detect_and_score(records):
    """跑探测器，按关卡统计命中。"""
    by_rel = {r["rel"]: r for r in records}
    rows = []
    hits_total = 0
    levels_hit = 0
    for level, gt in GROUND_TRUTH.items():
        rec = by_rel.get(gt["file"])
        if rec is None:
            rows.append((level, [], set(), gt["categories"]))
            continue
        det = detect_all(rec)
        # 这一关的「命中函数集合」
        found_fns = set()
        found_cats = set()
        for family in CLASS_PROBES:
            for hit in (det.get(family.key) or []):
                found_cats.add(family.key)
                fn = hit.get("fn")
                if fn:
                    found_fns.add(fn)
        # 位置命中：报到了正确的函数
        loc_hit = gt["function"] in found_fns
        # 类别命中：报到了正确的类别
        cat_hit = bool(set(gt["categories"]) & found_cats)
        rows.append((level, sorted(found_fns), sorted(found_cats),
                     gt["categories"], loc_hit, cat_hit))
        if loc_hit:
            hits_total += 1
        if loc_hit or cat_hit:
            levels_hit += 1
    return rows, hits_total, levels_hit


def main():
    print("=== 1) ground truth 核对 ===")
    records = ground_truth_check()
    print("  扫描到 %d 个合约文件\n" % len(records))

    print("=== 2) 逐关检测结果 ===")
    rows, hits, levels = detect_and_score(records)
    for row in rows:
        if len(row) == 4:
            level, fns, cats, exp = row
            loc_hit = cat_hit = False
        else:
            level, fns, cats, exp, loc_hit, cat_hit = row
        mark = "✅" if loc_hit else ("🟡" if cat_hit else "❌")
        print("  %s %-16s 位置=%-5s 类别=%-5s" % (mark, level, loc_hit, cat_hit))
        print("      期望类别: %s" % (exp,))
        print("      报出类别: %s" % (cats,))
        if fns:
            print("      报出函数: %s" % (fns[:8],))
    print()
    print("  位置精确命中: %d/%d 关" % (hits, len(GROUND_TRUTH)))
    print("  任一命中(位置或类别): %d/%d 关" % (levels, len(GROUND_TRUTH)))

    print("\n=== 3) 误报检查：干净合约集（自建）===")
    clean = catalog(Path("/vol1/_staging/kata-work/testgood"))
    total = 0
    for rec in clean:
        det = detect_all(rec)
        n = sum(len(v or []) for v in det.values())
        total += n
        print("  %s: %d findings %s" % (rec["rel"], n,
              {k: len(v) for k, v in det.items() if v} if n else ""))
    print("  干净集总 findings: %d %s" % (total, "✅ 0 误报" if total == 0 else "⚠️ 有误报"))

    print("\n=== 4) 汇总 ===")
    print("  DVD 位置命中: %d/%d (%.0f%%)" % (hits, len(GROUND_TRUTH),
                                            100.0 * hits / len(GROUND_TRUTH)))
    print("  干净集误报: %d" % total)


if __name__ == "__main__":
    main()
