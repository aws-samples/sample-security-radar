"""Live 2026-11-21: 「Broadcom Patches Critical VMware vCenter Zero-Day Exploited By China-Linked Hackers」 — a report
naming no CVE — joined CVE-2026-133045, a TeamCity stored XSS in the 「VMware vSphere cloud profile」, through the one
shared word tok:vmware. An exploited zero-day became the second report of a P1 XSS and never opened its own event.
V16 (pipeline.find_events): a vulnerability report that names no CVE reaches a CVE event by name only through two
different words."""
from __future__ import annotations

from datetime import UTC, datetime

from test_pipeline_replay import _raw

from radar import pipeline
from radar.store import MemoryStore

T0 = datetime(2026, 11, 21, 14, tzinfo=UTC)
XSS = ("CVE-2026-133045 - JetBrains TeamCity VMware vSphere Cloud Profile Stored Cross-Site Scripting",
       ("CVE ID : CVE-2026-133045 | Description : In JetBrains TeamCity before 2026.2.1 stored XSS in VMware vSphere "
        "cloud profile settings was possible Severity: 6.8 | MEDIUM"))


def _ingest(store, source, title, text, when):
    raw = _raw(source, title, text, when=when)
    pipeline.ingest([raw], store, T0)


def _events(store):
    return [e for e in store.events.values() if e.get("status") not in ("merged", "withdrawn")]


def _teamcity(store):
    _ingest(store, "cvefeed", *XSS, "2026-11-19T13:31:32Z")


def test_one_shared_vendor_word_does_not_glue_a_cve_less_report_to_a_cve_event():
    store = MemoryStore()
    _teamcity(store)
    title = "Broadcom Patches Critical VMware vCenter Zero-Day Exploited By China-Linked Hackers Since September"
    _ingest(store, "gn_0day", title, title, "2026-11-21T13:05:26Z")
    evs = _events(store)
    assert len(evs) == 2, [e["title"] for e in evs]
    xss = next(e for e in evs if e.get("cves"))
    assert len(xss["item_ids"]) == 1


def test_a_cve_less_follow_up_sharing_two_name_words_still_joins():
    store = MemoryStore()
    _teamcity(store)
    title = "JetBrains TeamCity zero-day in VMware vSphere cloud profiles exploited in attacks"
    _ingest(store, "gn_0day", title, title, "2026-11-21T13:05:26Z")
    evs = _events(store)
    assert len(evs) == 1 and len(evs[0]["item_ids"]) == 2


def test_another_product_of_the_vendor_is_read_from_the_word_after_the_shared_name():
    other = pipeline._other_product
    assert other("vmware", "Broadcom Patches Critical VMware vCenter Zero-Day", XSS[0])            # vCenter ≠ vSphere
    assert not other("vmware", "VMware vSphere flaw exploited", XSS[0])                            # the same product
    # a Title Case headline capitalises every word: 「AirPlay Pairing」 against 「AirPlay Rate」 names no product
    assert not other("airplay", "Bluetooth, AirPlay Pairing Vulnerabilities Patched Across Apple Platforms",
                     "CVE-2026-113969 - Apple AirPlay Rate Limit Bypass Vulnerability")
    # nor does a vulnerability word: 「GitLab RCE」 against 「GitLab CE」
    assert not other("gitlab", "Max-severity GitLab RCE exploited in the wild",
                     "CVE-2026-97229 GitLab CE/EE: GitLab Community Edition and Enterprise Edition")
    assert not other("geoserver", "Two Newly Disclosed GeoServer Vulnerabilities Under Attack",
                     "CVE-2026-129243 OSGeo GeoServer: OSGeo GeoServer Incorrect Authorization Vulnerability")
