"""Live 2026-12-05: a sploitus PoC naming CVE-2026-59309 and CVE-2026-59310 (「vc-strike」) merged the November vCenter
zero-day event (CVE-2026-123890 — 9.8, exploited; P0; it had picked up -59309 from a report naming both) into the
August path-traversal KEV event (CVE-2026-59310). The survivor was 「112 days old」, finalized P1. Two events with no
CVE in common, first reported more than Limits.MERGE_MAX_CHAIN_GAP_DAYS apart, are two stories whatever one report
names (pipeline._different_stories)."""
from datetime import UTC, datetime

from test_pipeline_replay import _raw

from radar import pipeline
from radar.limits import Limits
from radar.store import MemoryStore


def _at(s):
    return datetime.fromisoformat(s).astimezone(UTC)


def _two_vcenter_events(store, november="2026-11-19T00:00:00Z"):
    pipeline.ingest([_raw("cisa_kev", "CVE-2026-59310 Broadcom VMware vCenter: Path Traversal Vulnerability",
                          "Broadcom VMware vCenter contains a path traversal vulnerability.",
                          extra={"cves": ["CVE-2026-59310"], "kev": True}, when="2026-08-18T00:00:00Z")],
                    store, _at("2026-08-18T04:00:00Z"))
    pipeline.ingest([_raw("cisa_kev", "CVE-2026-123890 Broadcom VMware vCenter: Authentication Bypass Vulnerability",
                          "VMware vCenter contains an authentication bypass (see also CVE-2026-59309).",
                          extra={"cves": ["CVE-2026-123890", "CVE-2026-59309"], "kev": True}, when=november)],
                    store, _at(november))


def _bridge(store, when="2026-12-04T22:55:46Z"):
    title = "vc-strike exploit" if when.startswith("2026-12-04") else "Exploit for Path Traversal in Vmware Vcenter_Server"
    pipeline.ingest([_raw("sploitus", title, "Exploit for CVE-2026-59309 and CVE-2026-59310. CVSS 9.8.",
                          extra={"cves": ["CVE-2026-59309", "CVE-2026-59310"]}, when=when)], store, _at(when))


def test_a_two_cve_poc_does_not_merge_events_first_reported_three_months_apart():
    store = MemoryStore()
    _two_vcenter_events(store)
    _bridge(store)
    live = [e for e in store.events.values() if e.get("status") not in ("merged", "withdrawn")]
    assert len(live) == 2, [e["title"] for e in live]
    nov = next(e for e in live if "CVE-2026-123890" in e["cves"])
    assert nov["first_seen"] >= "2026-11-01"


def test_within_the_gap_the_chain_still_merges():
    store = MemoryStore()
    _two_vcenter_events(store, november="2026-09-10T00:00:00Z")      # 23 days after the August entry
    assert Limits.MERGE_MAX_CHAIN_GAP_DAYS > 23
    _bridge(store, when="2026-09-12T00:00:00Z")
    live = [e for e in store.events.values() if e.get("status") not in ("merged", "withdrawn")]
    assert len(live) == 1


def test_a_cve_lent_by_the_first_poc_does_not_let_the_second_merge_them():
    """12-07: 「Exploit for Path Traversal in Vmware Vcenter_Server」 (again -59309 and -59310) found both events holding
    -59309 — the first PoC had lent it to the August event — and merged them."""
    store = MemoryStore()
    _two_vcenter_events(store)
    _bridge(store)
    _bridge(store, when="2026-12-07T18:09:00Z")
    live = [e for e in store.events.values() if e.get("status") not in ("merged", "withdrawn")]
    assert len(live) == 2, [e["title"] for e in live]
