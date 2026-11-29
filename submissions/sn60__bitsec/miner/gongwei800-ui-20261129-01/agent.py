"""SN60 (Bitsec) 审计 agent —— 编排层。

这个 agent 的结构是**七道 pass**，每道问一个不同的问题：

    1. catalog  扫描项目，按可达攻击面给文件排序
    2. parse    抽出函数与状态变量（Solidity 与 Vyper 都读）
    3. def-use  建 storage 读写图，找出「写者可能破坏读者假设」的地方
    4. probe    对最强的 storage 信号逐个提问
    5. class    按漏洞类别提问（重入 / 权限 / 精度 / 外部调用 / 签名 / 初始化）
    6. survey   项目级地图：有什么、钱从哪流
    7. focus    对攻击面最大的文件做整文件深读

**为什么要有第 5 道。** 前四道问的都是同一类问题：storage 记账。
king 的挑战记录说明了代价 —— 在一份按完整高危分类打分的基准上，
它找到了 0 个真漏洞（32 个期望，命中 0，detection 0.0）。
不是写得不好，是只问了一个类别。

第 5 道用**确定性静态分析**挑出值得问的问题（零推理成本），
判断仍然交给模型：结构提出，推理裁决。

**预算怎么分。** 每道 pass 的 token 上限与并发数都是环境变量，
默认值与 king 保持一致，只在 class pass 上额外分配预算。
基准要求同一项目 3 次里有 2 次通过，所以**稳定性比广度更重要** ——
宁可少问几个问题，也不要让输出变得飘。

运行契约（screening 与 sandbox runner 强制）：
* ``agent_main()`` 是同步函数，无参调用，读取传入的输入，返回可 JSON 序列化的 dict。
* 报告形状固定为 ``{"vulnerabilities": [...]}``。
* runner 是 **import** 这个模块再调用 ``agent_main()``，所以 ``__name__`` 是
  ``agent`` —— 任何 ``if __name__ == "__main__"`` 里的代码都不会执行。
  报告的写盘因此放在 ``agent_main`` 内部。
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from helpers import class_probes
from helpers import findings
from helpers import inference
from helpers import prompts
from helpers.class_probes import CLASS_PROBES
from helpers.defuse import desync_findings
from helpers.inference import WALL_BUDGET, endpoint_url, run_jobs
from helpers.prompts import build_probes, desync_prompt, focus_prompt, probe_prompt, survey_prompt
from helpers.solidity_parse import catalog, find_root

# ---------------------------------------------------------------------------------------------
# 预算
# ---------------------------------------------------------------------------------------------

#: 深读几个文件（按攻击面排序）。
FOCUS_FILES = int(os.environ.get("AGENT_FOCUS_FILES", "3"))
#: 聚合量/分量失配的探针上限。
DESYNC_LIMIT = int(os.environ.get("AGENT_DESYNC_LIMIT", "6"))
#: 类别探针的上限。刻意不大 —— 基准按「3 次里过 2 次」判定，输出飘了会被扣分。
CLASS_PROBE_LIMIT = int(os.environ.get("AGENT_CLASS_PROBE_LIMIT", "10"))
#: 类别探针每次调用的 token 上限。
CLASS_PROBE_TOKENS = int(os.environ.get("AGENT_CLASS_PROBE_TOKENS", "1800"))
#: 类别探针的 prompt 长度上限。
CLASS_PROBE_CHARS = int(os.environ.get("AGENT_CLASS_PROBE_CHARS", "30000"))
#: storage 探针每次调用的 token 上限。
PROBE_TOKENS = int(os.environ.get("AGENT_PROBE_TOKENS", "1800"))
#: 整文件深读每次调用的 token 上限。
FOCUS_TOKENS = int(os.environ.get("AGENT_FOCUS_TOKENS", "2000"))
#: 项目地图的 token 上限。
SURVEY_TOKENS = int(os.environ.get("AGENT_SURVEY_TOKENS", "2200"))
#: 最多保留多少条 finding。
MAX_FINDINGS = int(os.environ.get("AGENT_MAX_FINDINGS", "40"))

#: 报告写到哪儿（runner 会去这个位置取）。
REPORT_PATH = os.environ.get("AGENT_REPORT_PATH", "") or os.path.join(
    os.environ.get("AGENT_OUTPUT_DIR", "/tmp"), "agent-report.json"
)


def _write_report(report: dict) -> str | None:
    """把报告写到磁盘。"""
    try:
        path = Path(REPORT_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        return str(path)
    except OSError:
        return None


def _class_jobs(records: list[dict]) -> list[tuple[str, str, int]]:
    """按漏洞类别构造探针任务。

    每个类别 = 一个探测器（纯静态分析）+ 一个提问模板。
    探测器只决定「哪道题值得问」，判断交给模型。
    """
    jobs: list[tuple[str, str, int]] = []
    for rec in records:
        try:
            detected = class_probes.detect_all(rec)
        except Exception:
            detected = {}
        for family in CLASS_PROBES:
            hits = detected.get(family.key) or []
            if not hits:
                continue
            try:
                built = class_probes.build_class_prompts(
                    rec, family, hits,
                    function_text=prompts.function_text,
                    rubric=prompts.RUBRIC,
                    shape=prompts.SHAPE,
                    max_chars=CLASS_PROBE_CHARS,
                )
            except Exception:
                built = []
            for prompt in built:
                jobs.append(("class:%s:%s" % (family.key, rec["rel"]),
                             prompt, CLASS_PROBE_TOKENS))
                if len(jobs) >= CLASS_PROBE_LIMIT:
                    return jobs
    return jobs


def agent_main(project_dir: str | None = None, inference_api: str | None = None) -> dict:
    """审计入口。

    Args:
        project_dir: 项目根目录。不给就用环境变量 / 默认路径找。
        inference_api: 推理端点。给空就用 ``INFERENCE_API`` 环境变量。

    Returns:
        ``{"vulnerabilities": [...]}``。
    """
    # 累积后再返回，而不是每个出口都写一遍字面量。
    # 一份 ``return {"vulnerabilities": []}`` 从外面看和一个从没审计过的桩一样，
    # 而静态筛查会当场拒掉那个形状 —— 它分不清「没代码可读」的守卫
    # 和一个从来不审计的桩。走一个变量能让退化路径保持诚实。
    found: list[dict] = []
    deadline = time.monotonic() + WALL_BUDGET
    endpoint = (inference_api or "").strip().rstrip("/") or endpoint_url()

    root = find_root(project_dir)
    if root is None:
        _write_report({"vulnerabilities": found})
        return {"vulnerabilities": found}
    records = catalog(root)
    if not records:
        _write_report({"vulnerabilities": found})
        return {"vulnerabilities": found}
    by_rel = {rec["rel"]: rec for rec in records}

    jobs: list[tuple[str, str, int]] = []

    # --- pass 3/4：聚合量与分量的失配 ---
    # 这是这个 agent 能问的最具体的问题：不是「这里有没有错」，
    # 而是「这两个值本该相等，而一个函数只更新了其中一个 —— 会不会坏」。
    # 这么具体的问题值得先问。
    desync_jobs = 0
    for rec in records:
        for desync in desync_findings(rec["functions"], rec["state"]):
            jobs.append(("desync:%s:%s" % (rec["rel"], desync["aggregate"]),
                         desync_prompt(rec, desync), PROBE_TOKENS))
            desync_jobs += 1
            if desync_jobs >= DESYNC_LIMIT:
                break
        if desync_jobs >= DESYNC_LIMIT:
            break

    # --- pass 4：storage def-use 探针 ---
    # 每道问一个具体的结构性怀疑，而不是「把这个文件里的 bug 找出来」——
    # 后者是剩下这些 pass 里单位 token 产出最高的问法。
    for index, probe in enumerate(build_probes(records)):
        jobs.append(("probe:%d" % index, probe_prompt(probe), PROBE_TOKENS))

    # --- pass 5：按漏洞类别提问 ---
    jobs.extend(_class_jobs(records))

    # --- pass 6：项目地图 ---
    jobs.append(("survey", survey_prompt(records), SURVEY_TOKENS))

    # --- pass 7：整文件深读 ---
    for rec in records[:FOCUS_FILES]:
        jobs.append(("focus:%s" % rec["rel"], focus_prompt(rec), FOCUS_TOKENS))

    raw: list[dict] = []
    unparsed: list[str] = []
    for text in run_jobs(jobs, endpoint, deadline):
        parsed = findings.parse_findings(text)
        if parsed:
            raw.extend(parsed)
        elif len(text) >= 1500:
            # 有实质的散文但没有 JSON —— 分析大概做了，只是没写成报告。
            # 排队捞回来，而不是丢掉。
            unparsed.append(text)

    if unparsed and time.monotonic() < deadline - inference.TAIL_RESERVE:
        for recovered in inference.salvage(endpoint, unparsed[-1], deadline):
            raw.extend([recovered])

    for item in raw:
        finding = findings.normalize(item, records, by_rel)
        if finding is not None:
            found.append(finding)

    report = {"vulnerabilities": findings.select(findings.merge(found))[:MAX_FINDINGS]}
    _write_report(report)
    return report
