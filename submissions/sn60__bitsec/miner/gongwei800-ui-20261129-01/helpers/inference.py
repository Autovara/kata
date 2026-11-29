"""推理调用 —— 怎么把 prompt 送出去、怎么把回答拿回来。

原现任 king 把这段写在自己的 ``agent.py`` 里。这里拆成独立模块，
让 ``agent.py`` 只剩编排。

关键行为（**不要改**）：

* ``response_format`` 用 ``json_object`` **约束**解码器，而不是只在 prompt 里请求 JSON。
  只靠指令不管用 —— 有强思维链习惯的模型会一路叙述到 token 上限，
  永远走不到那个收尾的右花括号，于是正确的分析以散文形式到达、什么也解析不出来。
* 参数被端点以 400 拒绝时，**不算一次尝试**（请求本身没问题），去掉该参数重试。
* 推理模型有时把 ``content`` 留空、正文放在 reasoning 字段里 —— 当成空回答会扔掉一次已经付过钱的调用。
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request

from helpers.prompts import SYSTEM

__all__ = [
    "MODEL",
    "WALL_BUDGET",
    "TAIL_RESERVE",
    "PER_CALL_TIMEOUT",
    "CALL_FLOOR",
    "CALL_RETRIES",
    "WORKERS",
    "DECODE_TEMP",
    "RETRYABLE",
    "endpoint_url",
    "ask",
    "run_jobs",
    "salvage",
]


def _num(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


MODEL = os.environ.get("AGENT_MODEL", "deepseek-ai/DeepSeek-V4-Flash").strip()
WALL_BUDGET = _num("AGENT_WALL_BUDGET", 420.0)
TAIL_RESERVE = _num("AGENT_TAIL_RESERVE", 30.0)
PER_CALL_TIMEOUT = _num("AGENT_CALL_TIMEOUT", 150.0)
CALL_FLOOR = _num("AGENT_CALL_FLOOR", 20.0)
CALL_RETRIES = _int("AGENT_CALL_RETRIES", 2)
WORKERS = max(1, _int("AGENT_WORKERS", 7))
DECODE_TEMP = _num("AGENT_TEMPERATURE", 0.15)
RETRYABLE = frozenset({408, 409, 425, 429, 500, 502, 503, 504})

_PARAM_LOCK = threading.Lock()
_EFFORT_OK = True
_TEMP_OK = True
_JSON_MODE_OK = True
_TOKEN_CEILING = 0


def endpoint_url() -> str:
    return (os.environ.get("INFERENCE_API") or "").strip().rstrip("/")


def _payload(prompt: str, max_tokens: int, effort: str | None, with_temp: bool,
             json_mode: bool) -> bytes:
    body: dict[str, object] = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": max_tokens,
    }
    if with_temp:
        body["temperature"] = DECODE_TEMP
    if effort:
        body["reasoning_effort"] = effort
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    return json.dumps(body).encode("utf-8")


def _message_text(payload: object) -> str:
    """从 chat completion 里取出 assistant 文本。"""
    if not isinstance(payload, dict):
        return ""
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return ""
    message = choices[0].get("message")
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
    if isinstance(content, str) and content.strip():
        return content
    for alternate in ("reasoning", "reasoning_content"):
        value = message.get(alternate)
        if isinstance(value, str) and value.strip():
            return value
    details = message.get("reasoning_details")
    if isinstance(details, list):
        joined = "".join(p.get("text", "") for p in details if isinstance(p, dict))
        if joined.strip():
            return joined
    return ""


def ask(endpoint: str, prompt: str, deadline: float, max_tokens: int,
        effort: str | None = "medium", json_mode: bool = True) -> str:
    """发一次推理请求，带退避重试。"""
    global _EFFORT_OK, _TEMP_OK, _JSON_MODE_OK, _TOKEN_CEILING
    if not endpoint:
        raise RuntimeError("no inference endpoint")
    headers = {
        "Content-Type": "application/json",
        "x-inference-api-key": os.environ.get("INFERENCE_API_KEY", ""),
    }
    last: object = None
    backoff = 2.0
    attempt = 0
    while attempt < CALL_RETRIES:
        remaining = deadline - time.monotonic() - TAIL_RESERVE
        timeout = min(PER_CALL_TIMEOUT, float(int(remaining)))
        if timeout < CALL_FLOOR:
            raise RuntimeError("time budget exhausted")
        use_effort = effort if _EFFORT_OK else None
        use_temp = _TEMP_OK
        use_json = json_mode and _JSON_MODE_OK
        want = min(max_tokens, _TOKEN_CEILING) if _TOKEN_CEILING else max_tokens
        request = urllib.request.Request(
            endpoint + "/inference",
            data=_payload(prompt, want, use_effort, use_temp, use_json),
            method="POST",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return _message_text(json.loads(response.read().decode("utf-8", "replace")))
        except urllib.error.HTTPError as exc:
            # 这里的 400 是端点在拒绝一个可选参数，不是请求本身有问题。
            # 去掉该参数重试，而且**不消耗一次尝试**。
            if exc.code == 400 and use_effort:
                with _PARAM_LOCK:
                    _EFFORT_OK = False
                continue
            if exc.code == 400 and use_temp:
                with _PARAM_LOCK:
                    _TEMP_OK = False
                continue
            if exc.code == 400 and use_json:
                with _PARAM_LOCK:
                    _JSON_MODE_OK = False
                continue
            if exc.code == 400 and want > 700:
                with _PARAM_LOCK:
                    _TOKEN_CEILING = max(700, want // 2)
                continue
            if exc.code not in RETRYABLE:
                raise RuntimeError("http %d" % exc.code) from exc
            last = exc
        except (socket.timeout, TimeoutError) as exc:
            raise RuntimeError("call timed out") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (socket.timeout, TimeoutError)):
                raise RuntimeError("call timed out") from exc
            last = exc
        except (OSError, ValueError) as exc:
            last = exc
        attempt += 1
        if attempt >= CALL_RETRIES:
            break
        if deadline - time.monotonic() <= backoff + TAIL_RESERVE + CALL_FLOOR:
            break
        time.sleep(backoff)
        backoff = min(backoff * 2.0, 8.0)
    raise RuntimeError(str(last) if last else "request failed")


def run_jobs(jobs: list[tuple[str, str, int]], endpoint: str, deadline: float) -> list[str]:
    """并发跑一批 ``(名字, prompt, max_tokens)``，返回按输入顺序排好的回答。"""
    if not jobs:
        return []
    results: list[str] = [""] * len(jobs)

    def one(index: int, prompt: str, max_tokens: int) -> None:
        try:
            results[index] = ask(endpoint, prompt, deadline, max_tokens)
        except Exception:
            results[index] = ""

    pending = list(range(len(jobs)))
    workers = max(1, min(WORKERS, len(pending)))
    # round-robin 而不是线程池：线程池的调度顺序不确定，而失败要按顺序对应回输入。
    while pending:
        if time.monotonic() >= deadline - TAIL_RESERVE:
            break
        batch = pending[:workers]
        pending = pending[workers:]
        threads = []
        for index in batch:
            name, prompt, max_tokens = jobs[index]
            thread = threading.Thread(target=one, args=(index, prompt, max_tokens))
            thread.daemon = True
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join(timeout=max(1.0, deadline - time.monotonic()))
    return results


SALVAGE_MIN_CHARS = _int("AGENT_SALVAGE_MIN_CHARS", 1500)

SALVAGE_HEAD = (
    "The analysis above appears to be sound, but the report was not delivered as JSON. "
    "Re-state the findings as strict JSON and nothing else.\n\n"
    "Deliver exactly this shape:\n"
    '{"findings":[{"title":str,"severity":"high"|"critical","type":str,"file":str,'
    '"contract":str,"function":str,"description":str,"confidence":0.0-1.0}]}\n\n'
    "Rules that matter for scoring:\n"
    "  - Only HIGH or CRITICAL findings. If there are none, return {\"findings\":[]}.\n"
    "  - In each description, name the file by its path ending in .sol, and write every "
    "function you mention as functionName() WITH the parentheses. A finding whose location "
    "cannot be recovered from the text counts as no finding.\n"
    "  - Do not add commentary, markdown fences, or any text outside the JSON.\n\n"
)


def salvage(endpoint: str, text: str, deadline: float) -> list[dict]:
    """把一段散文式的分析重新捞成 JSON。"""
    from helpers.findings import parse_findings

    try:
        recovered = ask(endpoint, SALVAGE_HEAD + text[-14000:], deadline, 1400)
    except Exception:
        return []
    return parse_findings(recovered)
