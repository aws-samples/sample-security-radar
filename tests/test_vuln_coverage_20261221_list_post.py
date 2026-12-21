"""oss-security posts are read whole (decision 2026-12-21). seclists.org's RSS keeps ~485 characters of a post, cut
mid-sentence: CVE-2026-145930's affected distros, container → host and AWS images never reached rating. The collector
now reads each new entry's post page from seclists.org (https, that host only, redirects included — the follow-up rule),
≤ Limits.LIST_POST_FETCHES per run, and keeps its body (≤ Limits.ITEM_TEXT_MAX). A post that cannot be read degrades to
the snippet, said in the log, in the source's state and on the item. No network: urllib's urlopen is routed by URL."""
from __future__ import annotations

import email.message
import io
import logging
import urllib.error
import urllib.request
from datetime import UTC, datetime

import pytest

from radar import collect, fetch, parsers, pipeline, signals
from radar.limits import Limits
from radar.model import RawItem
from radar.registry import BY_ID

NOW = datetime(2026, 12, 16, 18, 0, tzinfo=UTC)
SRC = BY_ID["oss_security"]
POST = "https://seclists.org/oss-sec/2026/q4/{n}"
SNIPPET = ("I am writing to inform you about CVE-2026-145930, \"Dirty Wrap\", a vulnerability in kTLS (the Linux TLS module) "
           "that allows any unprivileged user to escalate privileges to root by overwriting the page cache of any file they "
           "can only read. The exploit linked below was confirmed effective in the 6 major distros with their default "
           "configuration unmodified. All supported stable branches are affected and a fix was shipped for each of them on "
           "2026-12-14. Impact ------ Unprivileged user -&gt; host root (6 confirmed distros, list linked below) Container")
BODY = (SNIPPET + " -&gt; host root at most, lateral movement between containers at\nleast "
        "(Ubuntu 22.04, 24.04, and SLES 16.1)\n\nAt least Ubuntu 22.04, 24.04 and SLES 16.1 on AWS load the module at\n"
        "boot or at login, making it reachable inside containers.\n\nMitigation\n----------\nBlacklist the tls module.")
# the MHonArc markup of a seclists.org post page (2026-12-21, read from the radar's runner): headers with addresses and
# the thread index around the body are not kept
PAGE = ("<html><head><title>oss-sec: Dirty Wrap</title></head><body><!--X-Body-Begin--><!--X-TopPNI-->"
        "<a href=\"/oss-sec/2026/q4/1213\">By Date</a><!--X-TopPNI-End--><!--X-MsgBody--><!--X-Head-of-Message-->"
        "<em>From</em>: someone &lt;x () example org&gt;<br><!--X-Head-of-Message-End--><!--X-Body-of-Message-->"
        f"<pre style=\"margin: 0em;\">Hello everyone,\n\n{BODY}\n</pre><!--X-Body-of-Message-End--><!--X-MsgBody-End-->"
        "<!--X-BotPNI--><a href=\"/oss-sec/2026/q4/1215\">Next by thread</a><!--X-BotPNI-End--></body></html>")


def _rss(ns: list[int]) -> str:
    items = "".join(f"<item><title>Dirty Wrap {n}</title><link>{POST.format(n=n)}</link><guid>{POST.format(n=n)}</guid>"
                    f"<description>{SNIPPET}</description><pubDate>Wed, 16 Dec 2026 17:22:28 GMT</pubDate></item>"
                    for n in ns)
    return f"<?xml version=\"1.0\"?><rss version=\"2.0\"><channel><title>oss-sec</title>{items}</channel></rss>"


class _Resp(io.BytesIO):
    def __init__(self, body: bytes) -> None:
        super().__init__(body)
        self.status = 200
        self.headers = email.message.Message()
        self.headers["Content-Type"] = "text/html; charset=utf-8"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _net(monkeypatch, bodies: dict[str, str]) -> list[str]:
    """fetch.urlopen routed by URL (the real http_get runs, its host guard included); unknown URL ⇒ 503."""
    calls: list[str] = []

    def urlopen(req, timeout, **k):
        url = req.full_url if isinstance(req, urllib.request.Request) else req
        calls.append(url)
        if url in bodies:
            return _Resp(bodies[url].encode())
        raise urllib.error.HTTPError(url, 503, "Service Unavailable", email.message.Message(), None)
    monkeypatch.setattr(fetch, "urlopen", urlopen)
    return calls


def _run(monkeypatch, ns, pages, source=SRC, known=lambda sid, guid: False):
    calls = _net(monkeypatch, {source.url: _rss(ns), **pages})
    seen: dict[str, str] = {}
    raws, st = collect.collect(source, {"last_success": "2026-12-16T17:00:00Z"}, NOW, known_item=known, seen=seen)
    return raws, st, seen, [c for c in calls if c != source.url]


def test_the_post_body_replaces_the_snippet(monkeypatch):
    raws, st, _, fetched = _run(monkeypatch, [1214], {POST.format(n=1214): PAGE})
    assert fetched == [POST.format(n=1214)]
    (r,) = raws
    assert "making it reachable inside containers" in r.text and "Blacklist the tls module" in r.text
    assert "x () example org" not in r.text and "Next by thread" not in r.text         # headers and navigation stay out
    assert "snippet_only" not in st and "text_source" not in r.extra


def test_the_whole_post_reaches_rating(monkeypatch):
    """What the snippet cut off: 「Container -> host root … on AWS」 is in the item the pipeline rates."""
    (r,), *_ = _run(monkeypatch, [1214], {POST.format(n=1214): PAGE})
    item = pipeline.normalize(r, SRC, NOW)
    assert "SLES 16.1 on AWS" in item.text and "SLES 16.1 on AWS" not in SNIPPET
    assert signals.root_escape_about(item.title, item.text, {"CVE-2026-145930"}, set())


def test_an_unreadable_post_degrades_to_the_snippet_and_says_so(monkeypatch, caplog):
    with caplog.at_level(logging.WARNING):
        (r,), st, _, fetched = _run(monkeypatch, [1214], {})
    assert fetched == [POST.format(n=1214)] and r.text.startswith("I am writing to inform you")
    assert st["snippet_only"] == 1 and r.extra["text_source"].startswith("feed snippet")
    assert "list_post_unavailable" in caplog.text
    assert "last_error" not in st                                       # the source itself succeeded


def test_a_page_without_the_body_markers_is_not_a_post(monkeypatch):
    with pytest.raises(ValueError):
        parsers.list_post("<html><body>Rate limited</body></html>", Limits.ITEM_TEXT_MAX)
    (r,), st, *_ = _run(monkeypatch, [1214], {POST.format(n=1214): "<html><body>Rate limited</body></html>"})
    assert st["snippet_only"] == 1 and r.text.startswith("I am writing")


def test_the_body_is_capped_at_the_item_text_limit():
    long = PAGE.replace("Blacklist the tls module.", "x " * Limits.ITEM_TEXT_MAX)
    assert len(parsers.list_post(long, Limits.ITEM_TEXT_MAX)) == Limits.ITEM_TEXT_MAX


def test_over_the_per_run_cap_posts_wait_for_the_next_run(monkeypatch):
    n = Limits.LIST_POST_FETCHES + 2
    pages = {POST.format(n=k): PAGE for k in range(n)}
    raws, st, seen, fetched = _run(monkeypatch, list(range(n)), pages)
    assert len(fetched) == Limits.LIST_POST_FETCHES and len(raws) == Limits.LIST_POST_FETCHES
    assert st["deferred"] == 2 and st["handed_over"] == Limits.LIST_POST_FETCHES
    assert len(seen) == Limits.LIST_POST_FETCHES                        # the two held back are unseen next run


def test_a_stored_post_is_not_read_again(monkeypatch):
    raws, _, _, fetched = _run(monkeypatch, [1214], {POST.format(n=1214): PAGE}, known=lambda sid, guid: True)
    assert fetched == [] and len(raws) == 1


def test_a_post_link_off_the_archive_host_is_never_opened(monkeypatch):
    """The feed decides the URL: an entry pointing elsewhere (169.254.169.254, another site) is refused by the host guard
    before any connection, and degrades to the snippet."""
    rss = _rss([1]).replace(POST.format(n=1), "https://169.254.169.254/latest/meta-data/")
    calls = _net(monkeypatch, {SRC.url: rss})
    raws, st = collect.collect(SRC, {"last_success": "2026-12-16T17:00:00Z"}, NOW, seen={})
    assert len(raws) == 1 and calls == [SRC.url] and st["snippet_only"] == 1


def test_only_the_registered_archive_reads_post_pages(monkeypatch):
    fd = BY_ID["fulldisclosure"]
    raws, _, _, fetched = _run(monkeypatch, [1], {}, source=fd)
    assert fetched == [] and len(raws) == 1


def test_the_snippet_count_is_per_run(monkeypatch):
    _net(monkeypatch, {SRC.url: _rss([1]), POST.format(n=1): PAGE})
    _, st = collect.collect(SRC, {"last_success": "2026-12-16T17:00:00Z", "snippet_only": 3}, NOW, seen={})
    assert "snippet_only" not in st


def test_the_raw_entry_kept_the_feed_shape():
    """The snippet path is the RSS description, unchanged (what the item kept before this)."""
    (r,) = parsers.feed(_rss([7]), "oss_security")
    assert isinstance(r, RawItem) and r.url == POST.format(n=7) and r.text.startswith("I am writing")
