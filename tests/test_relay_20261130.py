"""The egress relay (radar.relay, 2026-11-30) replaces the third-party scraping service: an AWS Lambda in another Region
that fetches only hosts of registered sources, caps the body, and is reached only through IAM (fetch.relay_get)."""
from __future__ import annotations

import base64
import dataclasses
import json

import pytest

from radar import fetch, relay
from radar.limits import Limits
from radar.registry import BY_ID

# a registered, enabled feed's URL (doonsec, the relay's own feed, was retired 2026-12-21: the relay refuses it now)
FEED = BY_ID["anquanke"].url


def test_an_unregistered_host_is_refused_not_fetched(monkeypatch):
    called = []
    monkeypatch.setattr(fetch, "http_get", lambda url, **k: called.append(url))
    for url in ("https://example.org/x", "http://wechat.doonsec.com/rss.xml", "https://169.254.169.254/latest/meta-data/",
                "https://wechat.doonsec.com/rss.xml"):      # a retired source's host is no longer registered
        out = relay.fetch_one(url)
        assert out["error"] == "relay_refused" and "body_b64" not in out
    assert called == []


def test_a_registered_feed_comes_back_as_base64(monkeypatch):
    monkeypatch.setattr(fetch, "http_get", lambda url, **k: fetch.Response(200, "<rss>道</rss>"))
    out = relay.fetch_one(FEED)
    assert out["status"] == 200 and base64.b64decode(out["body_b64"]).decode() == "<rss>道</rss>"


def test_a_body_past_the_cap_is_refused(monkeypatch):
    monkeypatch.setattr(Limits, "RELAY_MAX_BYTES", 10)
    monkeypatch.setattr(fetch, "http_get", lambda url, **k: fetch.Response(200, "x" * 50))
    out = relay.fetch_one(FEED)
    assert out["error"] == "too_large" and out["actual"] == 50 and out["limit"] == 10


def test_the_relays_fetch_error_reaches_the_collector_as_a_fetch_error(monkeypatch):
    class P:
        def __init__(self, d): self.d = d
        def read(self): return json.dumps(self.d).encode()

    class FakeLambda:
        def invoke(self, **kw):
            assert json.loads(kw["Payload"])["url"] == FEED
            return {"Payload": P({"error": "network_error", "message": "timed out", "status": None})}
    import boto3
    monkeypatch.setattr(boto3, "client", lambda *a, **k: FakeLambda())
    monkeypatch.setenv("EGRESS_RELAY_ARNS", "arn:aws:lambda:ap-east-1:000000000000:function:relay")
    with pytest.raises(fetch.FetchError) as e:
        fetch.relay_get(FEED)
    assert e.value.code == "network_error"


def test_no_relay_configured_is_said(monkeypatch):
    monkeypatch.delenv("EGRESS_RELAY_ARNS", raising=False)
    with pytest.raises(fetch.FetchError) as e:
        fetch.relay_get(FEED)
    assert e.value.code == "no_relay"


def test_no_source_is_fetched_through_a_scraping_service():
    from radar.registry import SOURCES
    assert {s.via for s in SOURCES} <= {"direct", "relay"}
    assert not hasattr(fetch, "firecrawl_raw") and not hasattr(fetch, "firecrawl_x_profiles")


def test_x_pauses_and_says_so_when_twitterapi_has_no_credit(monkeypatch):
    """the X data source 402 (no credit): no paid fallback — the X source fails with a reason readers can act on."""
    from datetime import UTC, datetime

    from radar import collect

    def no_credit(*a, **k):
        raise fetch.FetchError("http_error", "Payment Required", 402, "https://api.the X data source/x")
    monkeypatch.setattr(fetch, "twitterapi_search", no_credit)
    raws, st = collect.collect(BY_ID["x_security"], {}, datetime(2026, 11, 30, 12, tzinfo=UTC))
    assert raws == [] and "x_paused" in st["last_error"] and "no fallback" in st["last_error"]


def test_a_relay_pinned_feed_never_tries_the_direct_path(monkeypatch):
    from datetime import UTC, datetime

    from radar import collect
    rss = ('<?xml version="1.0"?><rss><channel><item><title>漏洞预警：示例</title><link>https://wechat.doonsec.com/a/1</link>'
           '<pubDate>Sun, 30 Nov 2026 10:00:00 +0800</pubDate></item></channel></rss>')
    direct, relayed = [], []
    monkeypatch.setattr(fetch, "http_get", lambda url, **k: direct.append(url))
    monkeypatch.setattr(fetch, "relay_get", lambda url: relayed.append(url) or fetch.Response(200, rss))
    pinned = dataclasses.replace(BY_ID["anquanke"], via="relay", parser="feed_cst")   # a relay-pinned feed (registry)
    raws, _ = collect.collect(pinned, {}, datetime(2026, 11, 30, 12, tzinfo=UTC))
    assert direct == [] and relayed == [FEED] and len(raws) == 1


def test_a_working_x_source_clears_a_degraded_mark_left_by_the_old_fallback(monkeypatch):
    """State written before 2026-11-30 can still say "served by firecrawl"; the first good twitterapi run clears it."""
    from datetime import UTC, datetime

    from radar import collect
    monkeypatch.setattr(fetch, "twitterapi_search", lambda *a, **k: json.dumps({"tweets": []}))
    _, st = collect.collect(BY_ID["x_security"], {"degraded": "twitterapi 402; served by firecrawl"},
                            datetime(2026, 11, 30, 12, tzinfo=UTC))
    assert "degraded" not in st


def test_a_source_served_by_the_relay_fallback_reads_degraded_not_ok():
    from radar import publish
    st = {"last_run": "2026-11-30T12:00:00Z", "degraded": "direct network_error/None; served by the egress relay"}
    assert publish._status(st, True) == "degraded"
    assert publish._status({"last_run": "2026-11-30T12:00:00Z"}, True) == "ok"


def test_a_feed_that_holds_the_relay_is_answered_relay_timeout_before_lambda_kills_it(monkeypatch):
    """Test stage 2026-11-30: doonsec held the relay 30 s and Lambda killed it — no log line, no error code."""
    import threading
    gate = threading.Event()
    monkeypatch.setattr(relay, "fetch_one", lambda url, *a: gate.wait(5) or {"status": 200, "body_b64": ""})

    class Ctx:
        def get_remaining_time_in_millis(self):
            return int((Limits.RELAY_ANSWER_MARGIN_S + 0.3) * 1000)
    out = relay.handler({"url": "https://wechat.doonsec.com/rss.xml"}, Ctx())
    gate.set()
    assert out["error"] == "relay_timeout"