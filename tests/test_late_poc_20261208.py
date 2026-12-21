"""An old CVE's late PoC alone is no P0 (Neo 2026-12-08, 「超过 7 天只到 P1」; pipeline._late_poc_only). Live review of 113
pushes in 21 days: 71 went out when a PoC listing appeared on sploitus, 10 of them for a CVE first reported over a week
earlier (Algernon 24 days, AVideo 24, Fider 22, Directus 16 …)."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from radar import pipeline, timeutil
from radar.limits import Limits
from radar.model import Event, Item

T0 = datetime(2026, 11, 13, 16, 0, tzinfo=UTC)


def _it(n, src, title, text, at, poc=False, tier="T2", exploited="unclear"):
    a = timeutil.iso(at)
    return Item(item_id=f"it_{n}", source_id=src, tier=tier, org=src, domain="vuln", url=f"https://x/{n}", canonical_url=f"https://x/{n}",
                title=title, text=text, published_at=a, fetched_at=a, content_hash=str(n), keys=["cve:CVE-2026-6460"], links=[],
                entity=None, eventful=True, signals={"exploited": exploited, "kev": False, "poc": poc, "amount_usd": None}, extra={})


# PostgreSQL CVE-2026-6460's live shape (path C: a code-execution flaw in a cloud component + a public exploit)
REPORT = _it(1, "thehackernews", "PostgreSQL Patches 52 Flaws, Including 22-Year-Old Bug Enabling Authenticated RCE",
             "A type confusion flaw in PostgreSQL CVE-2026-6460 lets a database user who can create objects run code on the server.", T0)


def _poc(days):
    return _it(9, "sploitus", "Exploit for CVE-2026-6460", "Proof-of-concept exploit for CVE-2026-6460.", T0 + timedelta(days=days), poc=True)


def _sev(items, now):
    ev = Event(event_id="ev_x", domain="vuln", title="", first_seen=items[0].published_at, last_updated=items[-1].published_at,
               item_ids=[i.item_id for i in items], keys=["cve:CVE-2026-6460"])
    return pipeline.recompute(ev, items, now).severity


def test_a_poc_more_than_a_week_late_stops_at_p1():
    assert Limits.P0_LATE_POC_DAYS == 7
    assert _sev([REPORT, _poc(12)], T0 + timedelta(days=12, hours=1)) == "P1"


def test_a_poc_within_the_week_still_makes_it_p0():
    assert _sev([REPORT, _poc(3)], T0 + timedelta(days=3, hours=1)) == "P0"
    assert _sev([REPORT, _poc(7)], T0 + timedelta(days=7, hours=1)) == "P0"       # 7 days is still the week


def test_reported_exploitation_is_still_p0_however_late():
    wild = _it(5, "bleepingcomputer", "Hackers exploit PostgreSQL CVE-2026-6460 in the wild", "CVE-2026-6460 is being actively exploited in the wild against exposed servers.",
               T0 + timedelta(days=12), exploited="yes", tier="T2")
    items = [REPORT, _poc(12), wild]
    ev = Event(event_id="ev_w", domain="vuln", title="", first_seen=REPORT.published_at, last_updated=wild.published_at,
               item_ids=[i.item_id for i in items], keys=["cve:CVE-2026-6460"])
    out = pipeline.recompute(ev, items, T0 + timedelta(days=12, hours=1))
    assert out.exploitation in ("reported", "confirmed") and out.severity == "P0"


def test_the_late_poc_rule_reads_every_poc():
    early, late = _poc(2), _poc(12)
    assert pipeline._late_poc_only([REPORT, late], REPORT.published_at)
    assert not pipeline._late_poc_only([REPORT, early, late], REPORT.published_at)     # one PoC came in time
    assert not pipeline._late_poc_only([REPORT], REPORT.published_at)                  # no PoC at all
