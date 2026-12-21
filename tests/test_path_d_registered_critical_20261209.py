"""Path D to P0 (C1e of the 12-08 timeliness replay; Neo 12-09): a newly filed critical CVE in a registered product,
carried by one independent reporter, is P0 without waiting for a second one (path A waited ~25 h; vCenter 1.8 h
earlier, TeamCity 27 h)."""
from __future__ import annotations

from radar import pipeline
from radar.limits import Limits
from radar.model import Item


def _it(n, src, title, text="", tier="T2", cvss=None):
    return Item(item_id=f"it_{n}", source_id=src, tier=tier, org=src, domain="vuln", url=f"https://x/{n}",
                canonical_url=f"https://x/{n}", title=title, text=text, published_at="2026-12-09T01:00:00Z",
                fetched_at="2026-12-09T01:00:00Z", content_hash=str(n), keys=["cve:CVE-2026-555"], links=[],
                entity=None, eventful=True, signals={"exploited": "unclear", "kev": False, "poc": False, "amount_usd": None},
                extra={"cvss": cvss} if cvss is not None else {})


TITLE = "VMware vCenter Server heap overflow allows remote code execution (CVE-2026-555)"
RECORD = _it(1, "cve_list", "CVE-2026-555 VMware vCenter Server heap overflow", tier="T1", cvss=9.8)
REPORT = _it(2, "securityweek", TITLE, "Broadcom patched a heap overflow in vCenter Server.")


def test_a_registered_product_cve_record_of_cvss_9_and_one_reporter_is_path_d():
    assert pipeline._registered_critical("vuln", [RECORD, REPORT], 1, TITLE)


def test_each_condition_is_needed():
    assert not pipeline._registered_critical("vuln", [RECORD, REPORT], 0, TITLE)                    # no reporter
    crit = _it(2, "securityweek", TITLE, "The critical flaw, rated CVSS 9.8, lets unauthenticated attackers run code.")
    assert not pipeline._registered_critical("vuln", [crit], 1, TITLE)                              # no CVE record
    low = _it(1, "cve_list", RECORD.title, tier="T1", cvss=Limits.P0_PATH_D_CVSS - 0.2)
    assert not pipeline._registered_critical("vuln", [low, REPORT], 1, TITLE)                       # not critical
    other = "Foo Widget heap overflow (CVE-2026-555)"
    assert not pipeline._registered_critical("vuln", [RECORD, REPORT], 1, other)                    # unregistered product
    assert not pipeline._registered_critical("web3", [RECORD, REPORT], 1, TITLE)


def test_a_report_saying_critical_counts_without_a_record_score():
    rec = _it(1, "cve_list", RECORD.title, tier="T1")
    rep = _it(2, "securityweek", TITLE, "The critical flaw, rated CVSS 9.8, lets unauthenticated attackers run code.")
    assert pipeline._registered_critical("vuln", [rec, rep], 1, TITLE)


def test_path_d_reaches_the_event_severity():
    from datetime import UTC, datetime

    from radar.model import Event
    now = datetime(2026, 12, 9, 2, tzinfo=UTC)
    ev = Event(event_id="ev_d", domain="vuln", title=TITLE, first_seen=RECORD.published_at,
               last_updated=RECORD.published_at, item_ids=[RECORD.item_id, REPORT.item_id], keys=[])
    assert pipeline.recompute(ev, [RECORD, REPORT], now).severity == "P0"


def test_x_security_is_disabled():
    from radar.registry import BY_ID
    assert not BY_ID["x_security"].enabled          # Neo 12-09: the X data source 402 since 11-24, not renewed


def test_a_vendor_advisory_is_not_the_second_party():
    """Live 12-08 (Patch Tuesday): CVE-2026-144371 Hyper-V — MSRC's update + the CVE record only — would have been P0."""
    from datetime import UTC, datetime

    from radar.model import Event
    now = datetime(2026, 12, 9, 2, tzinfo=UTC)
    title = "CVE-2026-555 Windows Hyper-V Elevation of Privilege Vulnerability"
    rec = _it(1, "cve_list", title, tier="T1", cvss=9.9)
    msrc = _it(2, "msrc_update", title, tier="T1")
    ev = Event(event_id="ev_m", domain="vuln", title=title, first_seen=rec.published_at, last_updated=rec.published_at,
               item_ids=[rec.item_id, msrc.item_id], keys=[])
    assert pipeline.recompute(ev, [rec, msrc], now).severity != "P0"
    assert pipeline._second_party_reporters([rec, msrc, REPORT], [0, 1, 2]) == 1


def test_every_advisory_source_is_registered():
    from radar.registry import ADVISORY_SOURCES, BY_ID
    assert ADVISORY_SOURCES <= set(BY_ID), ADVISORY_SOURCES - set(BY_ID)
