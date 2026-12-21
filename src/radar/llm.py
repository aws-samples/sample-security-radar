"""The ONLY exit for LLM calls in production (touchstone harness §2). Bedrock Converse, the radar's home Region.

Contract facts measured 2026-10-23 (M2-PLAN §5): `temperature` is rejected by Claude 5.5 models; responses
carry a reasoningContent block before the text block; reasoning spends output budget, so a too-small
maxTokens truncates the JSON (stopReason=max_tokens) — that is `incomplete`, never a usable answer."""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any

from radar import region

log = logging.getLogger()

# A Bedrock model id or inference-profile id ("global.anthropic.claude-haiku-5-5", "amazon.nova-pro-v1:0"); fullmatch, so a
# trailing newline or a path never passes (degradation-and-guards §3)
_MODEL_ID = re.compile(r"(?:[a-z]{2,6}\.)?[a-z0-9-]{1,64}\.[A-Za-z0-9._:-]{1,120}")


def _model(var: str, default: str) -> str:
    """The deployer chooses the model of each tier (cdk -c brief_model= / fast_model= → this env var); unset ⇒ the
    default. An id that is not a Bedrock model id stops the import — a typo must not become a silent default."""
    v = (os.environ.get(var) or "").strip() or default
    if not _MODEL_ID.fullmatch(v):
        raise ValueError(json.dumps({"error": "bad_model_id", "message": f"{var} is not a Bedrock model id",
                                     "actual": v[:200], "expected": _MODEL_ID.pattern}))
    return v


DEFAULT_BRIEF = "global.anthropic.claude-sonnet-5-5"
DEFAULT_FAST = "global.anthropic.claude-haiku-5-5"
MODEL_BRIEF = _model("RADAR_MODEL_BRIEF", DEFAULT_BRIEF)   # writing: analysis card, attack path, retitle, digest
MODEL_FAST = _model("RADAR_MODEL_FAST", DEFAULT_FAST)      # judging: cluster judge, send arbitration


@dataclass
class LlmResult:
    status: str                    # ok | incomplete | refused | error
    text: str
    usage: dict[str, Any] = field(default_factory=dict)
    model: str = ""
    latency_s: float = 0.0
    error: str | None = None


_client = None
# R5.6: installed by radar.handlers with the table — model id ⇒ may this call be made today? None (tests, scripts) ⇒ no gate
gate: Any = None


def daily_cap(model: str) -> int:
    """Calls a day for this model id. The counter is per model id (handlers._bedrock_gate), so a deployment that runs
    both tiers on one model gets both tiers' caps on that one counter — not the smaller one."""
    from radar.limits import Limits
    caps = [Limits.BEDROCK_CALLS_PER_DAY_FAST] * (model == MODEL_FAST) + [Limits.BEDROCK_CALLS_PER_DAY_BRIEF] * (model == MODEL_BRIEF)
    return sum(caps) or Limits.BEDROCK_CALLS_PER_DAY_BRIEF


def converse(prompt: str, model: str, max_tokens: int) -> LlmResult:
    global _client
    t = time.time()
    if gate is not None and not gate(model):
        res = LlmResult("error", "", {}, model, 0.0, f"daily_cap: {daily_cap(model)} calls of {model} today")
        log.info(json.dumps({"ledger": "llm", "model": model, "status": res.status, "usage": {}, "latency_s": 0,
                             "error": res.error}))
        return res
    import boto3  # Lambda runtime provides boto3
    from botocore.exceptions import BotoCoreError, ClientError
    if _client is None:
        _client = boto3.client("bedrock-runtime", region_name=region.name())   # the radar's home Region
    try:
        r = _client.converse(modelId=model, messages=[{"role": "user", "content": [{"text": prompt}]}],
                             inferenceConfig={"maxTokens": max_tokens})
    except (ClientError, BotoCoreError) as e:
        res = LlmResult("error", "", {}, model, time.time() - t, f"{type(e).__name__}: {str(e)[:200]}")
    else:
        stop = r.get("stopReason")
        text = next((b["text"] for b in r["output"]["message"]["content"] if "text" in b), "")
        status = {"end_turn": "ok", "max_tokens": "incomplete", "content_filtered": "refused",
                  "guardrail_intervened": "refused"}.get(stop, "error" if not text else "ok")
        res = LlmResult(status, text, r.get("usage", {}), model, time.time() - t, None if status == "ok" else f"stop={stop}")
    # ledger line: one per call (model, status, usage, latency) — replayable cost/latency accounting
    log.info(json.dumps({"ledger": "llm", "model": model, "status": res.status, "usage": res.usage,
                         "latency_s": round(res.latency_s, 2), "error": res.error}))
    return res


CHECK_PROMPT = 'Reply with exactly this JSON and nothing else: {"ok": true}'


def model_check(call: Any = None) -> dict[str, Any]:
    """One real call per tier, from where the station runs (12-14). Bedrock's control plane cannot answer "will this
    model work for us": it reported OpenAI models AVAILABLE / AUTHORIZED while every call from a Hong Kong caller
    was refused ("not allowed from unsupported countries, regions, or territories"), and access, quota and region
    gaps also show only on a call. So the deploy gate (scripts/verify.sh) asks the deployed analyze station this
    once: a tier whose model does not answer fails the deploy with the model id and Bedrock's own error, instead of
    every card failing later. Not ok = the call failed or the answer is not {"ok": true}; never a silent pass."""
    out = []
    for tier, model in (("brief", MODEL_BRIEF), ("fast", MODEL_FAST)):
        r = (call or converse)(CHECK_PROMPT, model, 200)
        m = re.search(r"\{.*\}", r.text or "", re.DOTALL)
        try:
            answered = bool(m) and json.loads(m.group(0)).get("ok") is True
        except (json.JSONDecodeError, AttributeError):
            answered = False
        ok = r.status == "ok" and answered
        out.append({"tier": tier, "model": model, "ok": ok, "status": r.status,
                    "error": None if ok else (r.error or f"unexpected answer: {(r.text or '')[:80]!r}")})
    return {"ok": all(t["ok"] for t in out), "tiers": out}
