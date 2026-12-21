"""The four feeds still dead after v1.6.75, decided on the 12-22 cloud probes (release runner; header sets: the radar's,
none, a feed reader's, a browser's):
- openzeppelin: blog.openzeppelin.com/rss.xml redirects to the HTML news page, which names its own feed
  (<link rel="alternate" type="application/rss+xml" href="https://www.openzeppelin.com/news/rss.xml">) — RSS 2 with dated
  items, read by the parser the source already has. A URL change, no new parser.
- netsec, ex_voox_exchange, horizon3: refused for every header set (Reddit 404 / 「Blocked」 / 429 and a login redirect;
  Cloudflare 1034; 403) — retired with the date and the evidence, like doonsec on 12-21."""
from __future__ import annotations

from radar import parsers, publish, relay
from radar.registry import BY_ID, RETIRED_FEEDS, SOURCES

# the head of the feed as the runner fetched it on 12-22 (two of its ten items)
OZ_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
<channel>
<title>News</title>
<link>https://www.openzeppelin.com/news</link>
<description>The latest from OpenZeppelin</description>
<language>en</language>
<atom:link href="https://www.openzeppelin.com/news/rss.xml" rel="self" type="application/rss+xml"/>
<lastBuildDate>Mon, 21 Dec 2026 12:11:56 GMT</lastBuildDate>
<item><title>ARDUA AARS Security Audit</title><link>https://www.openzeppelin.com/news/ardua-aars-audit</link><guid isPermaLink="true">https://www.openzeppelin.com/news/ardua-aars-audit</guid><description>OpenZeppelin&apos;s security audit of AARS, an Argentine peso payment stablecoin by ARDUA with ERC-7943-based freeze and wipe controls. 9 issues, 8 resolved.</description><category>Research</category><pubDate>Mon, 21 Dec 2026 12:11:56 GMT</pubDate></item>
<item><title>UMA Dispute Router Legacy Oracle Fallback Diff Security Audit</title><link>https://www.openzeppelin.com/news/uma-dispute-router-legacy-oracle-fallback-diff-audit</link><guid isPermaLink="true">https://www.openzeppelin.com/news/uma-dispute-router-legacy-oracle-fallback-diff-audit</guid><description>OpenZeppelin conducted a security audit of UMA DisputeRouter changes on Polygon.</description><category>Research</category><pubDate>Mon, 30 Nov 2026 11:08:09 GMT</pubDate></item>
</channel>
</rss>
"""


def test_openzeppelin_is_read_from_the_feed_its_news_page_names_with_the_parser_it_has():
    s = BY_ID["openzeppelin"]
    assert s.url == "https://www.openzeppelin.com/news/rss.xml" and s.enabled and s.parser == "feed"
    items = parsers.PARSERS[s.parser](OZ_RSS, s.source_id)
    assert [i.title for i in items] == ["ARDUA AARS Security Audit",
                                        "UMA Dispute Router Legacy Oracle Fallback Diff Security Audit"]
    assert items[0].url == "https://www.openzeppelin.com/news/ardua-aars-audit"
    assert items[0].published_at is not None and items[0].published_at.isoformat().startswith("2026-12-21T12:11:56")
    relay.allowed_hosts.cache_clear()
    assert "www.openzeppelin.com" in relay.allowed_hosts() and "blog.openzeppelin.com" not in relay.allowed_hosts()


def test_the_three_refused_feeds_are_retired_with_date_and_evidence_and_are_never_fetched():
    assert set(RETIRED_FEEDS) == {"doonsec", "netsec", "ex_voox_exchange", "horizon3"}
    relay.allowed_hosts.cache_clear()
    for sid in ("netsec", "ex_voox_exchange", "horizon3"):
        s = BY_ID[sid]
        assert not s.enabled and s.notes.startswith("retired 2026-12-22") and "every header set" in s.notes, sid
        assert relay.fetch_one(s.url)["error"] == "relay_refused"
        st = {"last_run": "2026-12-22T00:00:00Z", "last_success": "2026-11-20T14:54:27Z", "consecutive_failures": 130,
              "last_error": "http_error: Forbidden"}
        assert publish._status(st, s.enabled) == "disabled"          # shown as disabled, never as dead or failing
    # the exchange board keeps its row (and its board), only the fetching stops
    voox = BY_ID["ex_voox_exchange"]
    assert voox.board == "exchange" and voox.tier == "T1"
    assert sum(1 for s in SOURCES if s.board == "exchange" and s.enabled) == \
        sum(1 for s in SOURCES if s.board == "exchange") - 1
