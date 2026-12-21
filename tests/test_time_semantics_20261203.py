"""Two rules that read the wrong time (12-03 audit of 372 events; both cases are in the labelled corpus,
live-2026-12-03):
  · _names_its_cve — the 180-day first-report gap guards two stories; a vulnerability event without a CVE (a
    nickname, a PoC repo) is identified, not merged, by a report naming the other event's CVE. Log4j: three 2026
    exploit repos keyed tok:log4shell joined the 2021 event through 「Log4Shell CVE-2021-44228」 PoCs.
  · _lead_days — a structured incident record is dated by the incident, news by its disclosure. Unocoin was drained
    on 11-06 and said so on 11-12; SlowMist's record (11-06) missed the 3-day name window."""
from __future__ import annotations

from radar import pipeline
from radar.limits import Limits
from radar.model import Event, Item


def _ev(eid, first, cves=(), domain="vuln", title="t"):
    return Event(event_id=eid, domain=domain, title=title, first_seen=first, last_updated=first, item_ids=[], keys=[],
                 cves=list(cves))


def _it(published, entity=None, title="t", domain="web3"):
    return Item(item_id="it_x", source_id="slowmist_hacked", tier=1, org="slowmist", domain=domain, url="u",
                canonical_url="u", title=title, text="", published_at=published, fetched_at=published, content_hash="h",
                keys=[], links=[], entity=entity, eventful=True, signals={}, extra={})


def test_a_nameless_vulnerability_event_is_identified_by_a_report_naming_the_other_events_cve():
    log4j = _ev("ev_log4j", "2021-12-10T00:00:00Z", ["CVE-2021-44228"])
    repo = _ev("ev_repo", "2026-11-20T00:00:00Z")                         # tok:log4shell only
    assert not pipeline._different_stories(log4j, repo, {"CVE-2021-44228"})
    assert not pipeline._different_stories(repo, log4j, {"CVE-2021-44228"})          # either order
    # the report must name that CVE: a bare 「Log4Shell」 still meets the gap rule
    assert pipeline._different_stories(log4j, repo, set())
    assert pipeline._different_stories(log4j, repo, {"CVE-2026-1"})
    # two events with CVEs half a year apart: still two stories (the 12-01 Git P0, USN-9303-1)
    git_old = _ev("ev_alas", "2025-06-10T00:00:00Z", ["CVE-2025-48384"])      # one CVE-year apart: the gap rule's case
    git_new = _ev("ev_git", "2026-11-10T00:00:00Z", ["CVE-2026-111760"])
    assert pipeline._different_stories(git_old, git_new, {"CVE-2025-48384", "CVE-2026-111760"})
    # not outside vulnerabilities: two web3 events half a year apart stay apart
    a, b = _ev("ev_a", "2026-01-01T00:00:00Z", domain="web3"), _ev("ev_b", "2026-11-01T00:00:00Z", domain="web3")
    assert pipeline._different_stories(a, b, set())
    cited = _ev("ev_c", "2026-01-01T00:00:00Z", ["CVE-2026-5"], domain="web3")   # a crypto story citing a CVE
    assert pipeline._different_stories(cited, b, {"CVE-2026-5"})


def test_an_incident_record_may_be_dated_before_the_news_that_names_its_victim():
    news = _ev("ev_uno", "2026-11-12T06:23:00Z", domain="web3", title="印度交易所 Unocoin：3 个热钱包被盗，损失约 20 万美元")
    assert Limits.ENTITY_WINDOW_DAYS == 3 and Limits.DISCLOSURE_LAG_DAYS == 14
    assert pipeline._within(news, _it("2026-11-06T00:00:00Z", entity="Unocoin"), Limits.ENTITY_WINDOW_DAYS)
    assert not pipeline._within(news, _it("2026-10-27T00:00:00Z", entity="Unocoin"), Limits.ENTITY_WINDOW_DAYS)  # > 14 d
    # the headline must name the victim; a record of another victim, or a report without one, keeps 3 days
    assert not pipeline._within(news, _it("2026-11-06T00:00:00Z", entity="Bitget"), Limits.ENTITY_WINDOW_DAYS)
    assert not pipeline._within(news, _it("2026-11-06T00:00:00Z"), Limits.ENTITY_WINDOW_DAYS)
    assert pipeline._within(news, _it("2026-11-09T12:00:00Z"), Limits.ENTITY_WINDOW_DAYS)
