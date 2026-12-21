"""12-01 five-Region egress probe (24 h, doonsec): a failing connection stalls in TCP connect and never recovers, a good
one connects in < 1 s; the Asian Regions fail in stretches while us-west-2 answered 98 %. So (v1.6.22):
  · fetch: connect + TLS under HTTP_CONNECT_TIMEOUT_S, a connect-phase failure retried once with the full timeouts;
  · relays in several Regions, tried in order (fetch.relay_get), all inside the source's budget."""
from __future__ import annotations

import json
import socket
import sys
import urllib.error
from pathlib import Path

import pytest

from radar import collect, fetch, relay
from radar.limits import Limits
from radar.registry import BY_ID

ROOT = Path(__file__).resolve().parents[1]
DOONSEC = BY_ID["anquanke"].url   # an enabled feed (doonsec itself, the probe's feed, was retired 2026-12-21)


class _Resp:
    status = 200
    headers = type("H", (), {"get": staticmethod(lambda k, d=None: None), "get_content_charset": staticmethod(lambda: None)})()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return b"<rss/>"


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# ---------- fetch: connect timeout, then the read timeout ----------

def test_connect_and_handshake_get_the_short_timeout_and_the_reads_get_the_full_one(monkeypatch):
    seen = {}

    class Sock:
        def settimeout(self, t):
            seen.setdefault("sock", []).append(t)

        def setsockopt(self, *a):
            pass

    class Ctx:
        def wrap_socket(self, sock, server_hostname=None):
            seen["handshake_timeout"] = conn.timeout          # what the TLS handshake runs under
            return sock

    cls = fetch._conn_class(fetch._FastHTTPSConnection, 5)
    conn = cls("feed.example", timeout=25, context=Ctx())

    def create(addr, timeout, source_address=None):
        seen["connect_timeout"] = timeout
        return Sock()
    monkeypatch.setattr(conn, "_create_connection", create)
    conn.connect()
    assert seen["connect_timeout"] == 5 and seen["handshake_timeout"] == 5
    assert seen["sock"][-1] == 25 and conn.timeout == 25        # the body is read with the full timeout


def test_every_open_goes_through_the_fast_connect_handlers(monkeypatch):
    built = []

    class Opener:
        def __init__(self, *handlers):
            built.extend(handlers)

        def open(self, req, timeout):
            return _Resp()
    monkeypatch.setattr(fetch.urllib.request, "build_opener", Opener)
    fetch._open("https://feed.example/x", timeout=25, redirect=fetch._SafeRedirect(), connect_timeout=5)
    fast = [h for h in built if isinstance(h, (fetch._FastHTTPHandler, fetch._FastHTTPSHandler))]
    assert len(fast) == 2 and all(h._cls.connect_timeout == 5 for h in fast)


# ---------- fetch: a stalled connect is tried once more ----------

def _wire(monkeypatch, outcomes, spend=0.0):
    """fetch._open replaced: each call records its connect_timeout, spends `spend` s, then does the next outcome."""
    clock, calls = _Clock(), []
    monkeypatch.setattr(fetch.time, "monotonic", clock)

    def open_(req, timeout, redirect, connect_timeout=None):
        calls.append(connect_timeout)
        clock.t += spend
        o = outcomes[len(calls) - 1]
        if isinstance(o, Exception):
            raise o
        return o
    monkeypatch.setattr(fetch, "_open", open_)
    return clock, calls


def test_a_stalled_connect_is_retried_once_on_a_fresh_connection_with_the_full_timeouts(monkeypatch):
    _, calls = _wire(monkeypatch, [urllib.error.URLError(TimeoutError("timed out")), _Resp()], spend=5)
    assert fetch.http_get("https://feed.example/x").body == "<rss/>"
    assert calls == [Limits.HTTP_CONNECT_TIMEOUT_S, None]


def test_an_http_status_is_never_retried(monkeypatch):
    _, calls = _wire(monkeypatch, [urllib.error.HTTPError("https://feed.example/x", 503, "Unavailable", None, None)])
    with pytest.raises(fetch.FetchError) as e:
        fetch.http_get("https://feed.example/x")
    assert e.value.code == "http_error" and len(calls) == 1


def test_a_slow_answer_after_the_connect_window_is_not_retried(monkeypatch):
    """The host was reached and answered slowly (status line late): a second try would only wait again."""
    _, calls = _wire(monkeypatch, [urllib.error.URLError(TimeoutError("timed out")), _Resp()],
                     spend=Limits.HTTP_CONNECT_WINDOW_S + 1)
    with pytest.raises(fetch.FetchError) as e:
        fetch.http_get("https://feed.example/x")
    assert e.value.code == "network_error" and len(calls) == 1


def test_no_second_try_when_the_source_budget_is_spent(monkeypatch):
    _, calls = _wire(monkeypatch, [urllib.error.URLError(TimeoutError("timed out")), _Resp()], spend=4)
    with fetch.source_budget(6), pytest.raises(fetch.FetchError) as e:  # 2 s left < SOURCE_BUDGET_MIN_CALL_S
        fetch.http_get("https://feed.example/x")
    # the real reason, not "source_budget" (which means "not this source's fault, no miss counted")
    assert len(calls) == 1 and e.value.code == "network_error"


def test_a_refused_scheme_is_not_retried(monkeypatch):
    _, calls = _wire(monkeypatch, [urllib.error.URLError("refusing 'ftp' URL"), _Resp()])
    with pytest.raises(fetch.FetchError):
        fetch.http_get("https://feed.example/x")
    assert len(calls) == 1


# ---------- relays in several Regions, in order ----------

class _P:
    def __init__(self, d):
        self.d = d

    def read(self):
        return json.dumps(self.d).encode()


def _relays(monkeypatch, answers):
    """boto3 Lambda client per Region: `answers[region]` is the relay's JSON answer (or an Exception for the invoke)."""
    invoked = []

    class Client:
        def __init__(self, region):
            self.region = region

        def invoke(self, **kw):
            invoked.append((self.region, json.loads(kw["Payload"])))
            a = answers[self.region]
            if isinstance(a, Exception):
                raise a
            return {"Payload": _P(a)}
    import boto3
    monkeypatch.setattr(boto3, "client", lambda name, region_name=None, config=None: Client(region_name))
    monkeypatch.setenv("EGRESS_RELAY_ARNS", ",".join(f"arn:aws:lambda:{r}:000000000000:function:relay" for r in answers))
    return invoked


def test_a_relay_that_cannot_reach_the_site_hands_over_to_the_next_region(monkeypatch):
    import base64
    invoked = _relays(monkeypatch, {"us-west-2": {"error": "network_error", "message": "timed out"},
                                    "eu-west-1": {"status": 200, "body_b64": base64.b64encode(b"<rss/>").decode()},
                                    "ap-east-1": {"error": "network_error"}})
    r = fetch.relay_get(DOONSEC)
    assert r.body == "<rss/>" and r.via == "eu-west-1"
    assert [i[0] for i in invoked] == ["us-west-2", "eu-west-1"]
    assert all(0 < i[1]["budget_s"] <= Limits.RELAY_TIMEOUT_S for i in invoked)


def test_an_invoke_failure_also_hands_over(monkeypatch):
    import base64
    invoked = _relays(monkeypatch, {"us-west-2": RuntimeError("throttled"),
                                    "eu-west-1": {"status": 200, "body_b64": base64.b64encode(b"<rss/>").decode()}})
    assert fetch.relay_get(DOONSEC).via == "eu-west-1" and len(invoked) == 2


@pytest.mark.parametrize("answer", [{"error": "http_error", "status": 404, "message": "Not Found"},
                                    {"error": "relay_refused", "message": "host is not a registered source"},
                                    {"error": "too_large", "message": "cap"}])
def test_an_answer_every_region_would_give_stops_the_chain(monkeypatch, answer):
    invoked = _relays(monkeypatch, {"us-west-2": answer, "eu-west-1": {"status": 200, "body_b64": ""}})
    with pytest.raises(fetch.FetchError) as e:
        fetch.relay_get(DOONSEC)
    assert e.value.code == answer["error"] and len(invoked) == 1


def test_the_next_relay_is_not_tried_without_time_left(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(fetch.time, "monotonic", clock)
    invoked = _relays(monkeypatch, {"us-west-2": {"error": "network_error"}, "eu-west-1": {"status": 200, "body_b64": ""}})
    orig = fetch._relay_invoke

    def slow(arn, url, share=None):
        try:
            return orig(arn, url, share)
        finally:
            clock.t += 58                   # that relay used almost the whole source budget
    monkeypatch.setattr(fetch, "_relay_invoke", slow)
    with fetch.source_budget(Limits.SOURCE_BUDGET_S), pytest.raises(fetch.FetchError) as e:
        fetch.relay_get(DOONSEC)
    assert [i[0] for i in invoked] == ["us-west-2"] and e.value.code == "network_error"   # the relay's reason, not the budget's


def test_the_relay_fetch_is_cut_to_the_budget_the_caller_passed(monkeypatch):
    seen = {}

    def http_get(url, **k):
        seen["left"] = fetch._budget_left()
        return fetch.Response(200, "<rss/>")
    monkeypatch.setattr(fetch, "http_get", http_get)
    relay.fetch_one(DOONSEC, budget_s=7)
    assert seen["left"] <= 7
    relay.fetch_one(DOONSEC, budget_s=500)
    assert seen["left"] <= Limits.RELAY_FETCH_BUDGET_S


def test_a_feed_served_by_a_relay_says_which_region(monkeypatch):
    from datetime import UTC, datetime
    rss = '<?xml version="1.0"?><rss><channel><item><title>t</title><link>https://www.bleepingcomputer.com/a</link>' \
          '<pubDate>Tue, 02 Dec 2026 01:00:00 +0000</pubDate></item></channel></rss>'

    def direct(url, **k):
        raise fetch.FetchError("network_error", "timed out", None, url)
    monkeypatch.setattr(fetch, "http_get", direct)
    monkeypatch.setattr(fetch, "relay_get", lambda url: fetch.Response(200, rss, via="us-west-2"))
    _, st = collect.collect(BY_ID["bleepingcomputer"], {}, datetime(2026, 12, 2, 2, tzinfo=UTC))
    assert st["degraded"].endswith("(us-west-2)")


# ---------- the Regions: one definition ----------

def _names():
    sys.path.insert(0, str(ROOT / "infra"))
    import relay_names
    return relay_names


class _Node:
    def __init__(self, ctx):
        self.ctx = ctx

    def try_get_context(self, k):
        return self.ctx.get(k)


def test_the_relay_order_follows_the_probe_and_can_be_overridden():
    n = _names()
    assert n.regions(_Node({})) == ("us-west-2", "eu-west-1", "ap-east-1")
    assert n.regions(_Node({"relay_regions": "eu-west-1, us-west-2"})) == ("eu-west-1", "us-west-2")
    with pytest.raises(ValueError):
        n.regions(_Node({"relay_regions": "us-west-2,us-west-2"}))


def test_the_first_relay_keeps_its_stack_id_and_the_new_ones_name_their_region():
    n = _names()
    assert n.stack_id("ap-east-1", "") == "SecurityRadarRelay"            # deployed 11-30: renaming would replace it
    assert n.stack_id("us-west-2", "T1") == "SecurityRadarRelayUsWest2T1"
    assert n.function_arn("123456789012", "", "eu-west-1") == "arn:aws:lambda:eu-west-1:123456789012:function:security-radar-egress-relay"


def test_deploy_and_teardown_select_every_relay_stack():
    for script in ("scripts/deploy-all.sh", "scripts/destroy-stage.sh"):
        assert '"SecurityRadarRelay*$SUFFIX"' in (ROOT / script).read_text(), script


def test_the_relay_resolves_ipv4_like_every_lambda():
    """The relay imports radar.fetch, so it gets the same IPv4-first resolver (Lambda has no IPv6 egress)."""
    assert hasattr(socket, "getaddrinfo") and relay.fetch is fetch


def test_the_second_try_can_be_given_the_short_connect_timeout(monkeypatch):
    _, calls = _wire(monkeypatch, [urllib.error.URLError(TimeoutError("timed out")), _Resp()], spend=5)
    fetch.http_get("https://feed.example/x", retry_connect_timeout=Limits.HTTP_CONNECT_TIMEOUT_S)
    assert calls == [Limits.HTTP_CONNECT_TIMEOUT_S, Limits.HTTP_CONNECT_TIMEOUT_S]


def test_a_relay_hands_over_fast_both_tries_use_the_short_connect_timeout(monkeypatch):
    seen = {}
    monkeypatch.setattr(fetch, "http_get", lambda url, **k: seen.update(k) or fetch.Response(200, "<rss/>"))
    relay.fetch_one(DOONSEC)
    assert seen["retry_connect_timeout"] == Limits.HTTP_CONNECT_TIMEOUT_S


def test_the_source_budget_is_shared_out_so_every_region_gets_a_turn(monkeypatch):
    """12-02 test stage: three failing relays at ~24 s each outran the 60 s budget; the last Region never got a turn."""
    clock = _Clock()
    monkeypatch.setattr(fetch.time, "monotonic", clock)
    reads = []

    class Client:
        def __init__(self, region):
            self.region = region

        def invoke(self, **kw):
            reads.append(self.region)
            clock.t += _cfg[self.region]                         # each relay uses its whole slice, then fails
            return {"Payload": _P({"error": "network_error"})}
    _cfg = {}
    import boto3

    def client(name, region_name=None, config=None):
        _cfg[region_name] = config.connect_timeout + config.read_timeout    # what one relay can take, at most
        return Client(region_name)
    monkeypatch.setattr(boto3, "client", client)
    monkeypatch.setenv("EGRESS_RELAY_ARNS", ",".join(f"arn:aws:lambda:{r}:0:function:relay" for r in ("us-west-2", "eu-west-1", "ap-east-1")))
    with fetch.source_budget(Limits.SOURCE_BUDGET_S), pytest.raises(fetch.FetchError):
        fetch.relay_get(DOONSEC)
    assert reads == ["us-west-2", "eu-west-1", "ap-east-1"]          # the third Region got its turn
    assert abs(_cfg["us-west-2"] - Limits.SOURCE_BUDGET_S / 3) < 0.01
    assert clock.t - 1000.0 <= Limits.SOURCE_BUDGET_S + 0.01        # connect + read of all three fit the budget


def test_a_late_relay_still_gets_a_slice_long_enough_to_succeed(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(fetch.time, "monotonic", clock)
    got = {}

    class Client:
        def invoke(self, **kw):
            return {"Payload": _P({"status": 200, "body_b64": ""})}
    import boto3
    monkeypatch.setattr(boto3, "client", lambda name, region_name=None, config=None: got.update(read=config.connect_timeout + config.read_timeout) or Client())
    monkeypatch.setenv("EGRESS_RELAY_ARNS", ",".join(f"arn:aws:lambda:{r}:0:function:relay" for r in ("us-west-2", "eu-west-1", "ap-east-1")))
    with fetch.source_budget(12):                                    # 12 s left for 3 relays: not 4 s each
        fetch.relay_get(DOONSEC)
    assert got["read"] >= Limits.RELAY_MIN_SHARE_S
