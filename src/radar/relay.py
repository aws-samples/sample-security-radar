"""Egress relay: a Lambda deployed in another AWS Region that fetches one registered feed for the collector (fetch.relay_get).

Why (2026-11-30): some feeds cannot be reached from the radar's own egress in ap-northeast-1 — an egress probe from five
Regions found doonsec timing out from ap-northeast-1 and ap-southeast-1 and answering from ap-east-1, us-west-2 and
eu-west-1. The relay replaces the paid third-party scraping service the collector used before (Neo 2026-11-30: AWS
only). It is invoked through IAM only (no function URL, no API): the collector's role holds lambda:InvokeFunction on it.
It is deployed in several Regions, tried in order (infra/relay_names.py REGIONS): the 12-01 24 h probe found the Asian
Regions failing in stretches (Hong Kong 50 %, Tokyo 70 % with fast retry) while us-west-2 answered 98 % and
"Tokyo, then us-west-2" never missed a 10-minute slot.

Guard rails, decided in code:
  - only hosts of registered, enabled sources (radar.registry) — not an open proxy; anything else is refused;
  - the same SSRF guards as every direct fetch (fetch.http_get: redirects re-checked, internal addresses refused);
  - the body is capped below the 6 MB synchronous-invoke response limit (base64 inflates by 4/3);
  - the log line carries host, status and size only, never the body;
  - time: the fetch runs under one wall-time budget (Limits.RELAY_FETCH_BUDGET_S), and the handler answers
    relay_timeout itself before the Lambda timeout. Test stage 2026-11-30: HTTP_TIMEOUT_S bounds one socket call, not
    a fetch — doonsec held the relay past its 30 s and Lambda killed it (no log line, no error code for the collector).
"""
from __future__ import annotations

import base64
import json
import logging
import os
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from functools import lru_cache
from typing import Any

from radar import fetch
from radar.limits import Limits

log = logging.getLogger()
log.setLevel(logging.INFO)


@lru_cache(maxsize=1)
def allowed_hosts() -> frozenset[str]:
    from radar.registry import SOURCES
    return frozenset(h for s in SOURCES if s.enabled and (h := urllib.parse.urlsplit(s.url).hostname))


def fetch_one(url: str, budget_s: float | None = None) -> dict[str, Any]:
    """One registered feed. `budget_s`: what the caller has left (fetch.relay_get passes it, so a relay that is tried
    after another one never outlives the source's budget); capped at RELAY_FETCH_BUDGET_S. Retries are http_get's own
    (a stalled connect is tried once more on a fresh connection), the same code as a direct fetch."""
    host = urllib.parse.urlsplit(url or "").hostname or ""
    if urllib.parse.urlsplit(url or "").scheme != "https" or host not in allowed_hosts():
        return {"error": "relay_refused", "message": "host is not a registered source", "host": host[:80]}
    budget = Limits.RELAY_FETCH_BUDGET_S if budget_s is None else max(0.0, min(float(budget_s), Limits.RELAY_FETCH_BUDGET_S))
    try:
        with fetch.source_budget(budget):
            resp = fetch.http_get(url, retry_connect_timeout=Limits.HTTP_CONNECT_TIMEOUT_S)   # hand over fast
    except fetch.FetchError as e:
        return {"error": e.code, "message": str(e)[:200], "status": e.status}
    body = resp.body.encode("utf-8")
    if len(body) > Limits.RELAY_MAX_BYTES:
        return {"error": "too_large", "message": "feed exceeds the relay cap", "actual": len(body),
                "limit": Limits.RELAY_MAX_BYTES}
    return {"status": resp.status, "body_b64": base64.b64encode(body).decode()}


_POOL = ThreadPoolExecutor(2)     # one fetch per invoke; a timed-out one is left behind (frozen with the sandbox)


def _remaining_s(ctx: Any) -> float:
    return ctx.get_remaining_time_in_millis() / 1000 if ctx is not None else float(Limits.RELAY_FETCH_BUDGET_S + 5)


def handler(event: dict[str, Any], ctx: Any = None) -> dict[str, Any]:
    url = str((event or {}).get("url") or "")
    t0 = time.monotonic()
    wait = max(1.0, _remaining_s(ctx) - Limits.RELAY_ANSWER_MARGIN_S)
    try:
        out = _POOL.submit(fetch_one, url, (event or {}).get("budget_s")).result(timeout=wait)
    except FutureTimeout:
        out = {"error": "relay_timeout", "message": "the feed did not answer in time", "limit_s": round(wait, 1)}
    log.info(json.dumps({"station": "relay", "host": urllib.parse.urlsplit(url).hostname,
                         "status": out.get("status"), "error": out.get("error"),
                         "bytes": len(out.get("body_b64") or "") * 3 // 4, "region": os.environ.get("AWS_REGION"),
                         "ms": round((time.monotonic() - t0) * 1000)}))
    return out
