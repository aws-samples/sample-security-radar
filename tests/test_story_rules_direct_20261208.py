"""Each rule of pipeline._different_stories, asserted on its own (CI 4456096, 2026-12-08: M1349 and M1883 had gone
inert). Their end-to-end fixtures are now also stopped earlier — by _names_the_flaw (a two-CVE PoC whose title names
neither flaw proves nothing) and by v1.6.37's no-lending — so a regression in the rule itself went unseen. Here the
bridging report's title names a CVE, which passes _names_the_flaw, and only the rule under test can say 「two stories」."""
from types import SimpleNamespace

from radar import pipeline
from radar.limits import Limits
from radar.model import Event


def _ev(first, cves):
    return Event(event_id=first + cves[0], domain="vuln", title="t", first_seen=first, last_updated=first, item_ids=[],
                 keys=[], cves=list(cves))


def test_cves_years_apart_are_two_stories_even_when_the_report_names_both():
    """M1349 — live 2026-11-12: exploit-catalog entries naming CVE-2013-2729 beside a later Acrobat CVE."""
    old, new = "CVE-2013-2729", "CVE-2021-21017"
    item = SimpleNamespace(title=f"Exploit for {old} and {new}")
    a, b = _ev("2026-10-23T00:00:00Z", [old]), _ev("2026-10-23T00:00:00Z", [new])
    assert pipeline._different_stories(a, b, {old, new}, item)
    # control: one release's CVEs, named together the same day, are one story
    c, d = _ev("2026-10-23T00:00:00Z", ["CVE-2026-109618"]), _ev("2026-10-23T00:00:00Z", ["CVE-2026-109619"])
    assert not pipeline._different_stories(c, d, {"CVE-2026-109618", "CVE-2026-109619"},
                                           SimpleNamespace(title="Exploit for CVE-2026-109618"))
    assert Limits.MERGE_MAX_CVE_YEARS <= 2021 - 2013


def test_cve_events_first_reported_three_months_apart_are_two_stories():
    """M1883 — live 2026-12-05: a PoC naming CVE-2026-59309 and -59310 merged the November vCenter zero-day into the
    August path-traversal KEV event (93 days apart, under the 180-day first-report gap, over the 60-day chain gap)."""
    aug, nov = _ev("2026-08-18T00:00:00Z", ["CVE-2026-59310"]), _ev("2026-11-19T00:00:00Z", ["CVE-2026-123890", "CVE-2026-59309"])
    item = SimpleNamespace(title="Exploit for CVE-2026-59309 and CVE-2026-59310")
    assert pipeline._different_stories(aug, nov, {"CVE-2026-59309", "CVE-2026-59310"}, item)
    assert Limits.MERGE_MAX_CHAIN_GAP_DAYS < 93 < Limits.MERGE_MAX_FIRST_GAP_DAYS
