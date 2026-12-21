"""Health sweep 2026-12-21: holds that can resolve (G9 day-only first report, G10 no CVE) held exploited P0s for days —
an exploited SAP NetWeaver flaw from 3 sources (no CVE parsed) since 12-18, a national CERT's Mitel advisory, a theft
whose first report gave only a day. A hold is bounded or lifted when the notice stands on its own, and never silent.
An alarm-only DM was shown with 16 events 「pending」 that it never wants.

The two relaxations sit behind Limits switches that stay off until the owner decides (integration v1.6.75): off, both
holds act as on 11-19 (the `switched_off` tests); on, they release as the sweep asked (the `relaxed` fixture)."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from test_notice_gate_20261221 import NOW, SITE, SUB, errors, world

from radar import notify, notify_station
from radar.limits import Limits
from radar.model import Event


def vuln(eid, title, **kw):
    base = {"event_id": eid, "domain": "vuln", "title": title, "first_seen": "2026-12-17T11:53:41Z",
            "last_updated": "2026-12-21T07:00:00Z", "item_ids": [], "keys": [], "level": "V2", "severity": "P0",
            "exploitation": "reported", "independent_sources": 3, "escalated_at": "2026-12-18T16:04:20Z"}
    return Event(**{**base, **kw})


SAP = vuln("ev_91f1f0144a75be5c", "Hackers now exploit max-severity SAP NetWeaver flaw in attacks")
MITEL = vuln("ev_d0efcebc8c0b83a7", "Mitel security advisory (AV26-1227) – Update 2", level="V3", exploitation="confirmed",
             independent_sources=1, first_seen="2026-12-18T20:34:47Z")


@pytest.fixture
def relaxed(monkeypatch):
    monkeypatch.setattr(Limits, "NOTIFY_DAY_ONLY_HOLD_BOUNDED", True)
    monkeypatch.setattr(Limits, "NOTIFY_NO_CVE_RELIEF", True)


def test_both_relaxations_are_off_until_the_owner_decides():
    assert Limits.NOTIFY_DAY_ONLY_HOLD_BOUNDED is False and Limits.NOTIFY_NO_CVE_RELIEF is False


def test_switched_off_an_exploited_flaw_without_a_cve_stays_held_as_on_11_19():
    store, sent, senders = world()
    store.put_event(SAP)
    store.put_event(MITEL)
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert sent == []
    for e in (SAP, MITEL):
        assert errors(st, e.event_id) == ["no_cve"] and st["events"][e.event_id]["held_by"] == {"w3-p0": ["no_cve"]}


def test_an_exploited_flaw_without_a_cve_goes_out_saying_it_has_none(relaxed):
    store, sent, senders = world()
    store.put_event(SAP)
    store.put_event(MITEL)
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert sorted(e for _, e, _, _ in sent) == sorted([SAP.event_id, MITEL.event_id])
    assert all("🧩 尚无 CVE 编号" in text for *_, text in sent)


def test_a_catalog_announcement_or_an_unexploited_flaw_without_a_cve_stays_held_and_says_so(relaxed):
    store, sent, senders = world()
    kev = vuln("ev_00000000000000a7", "CISA Adds Four Known Exploited Vulnerabilities to Catalog", level="V3",
               exploitation="confirmed")
    quiet = vuln("ev_00000000000000a8", "Acme Router flaw lets attackers in", exploitation="none")
    lone = vuln("ev_00000000000000a9", "Acme VPN flaw exploited", independent_sources=1)
    for e in (kev, quiet, lone):
        store.put_event(e)
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert sent == []
    for e in (kev, quiet, lone):
        assert errors(st, e.event_id) == ["no_cve"]
        assert st["events"][e.event_id]["held_by"] == {"w3-p0": ["no_cve"]}      # held, and the reason is on the row
    assert Limits.NOTIFY_NO_CVE_MIN_SOURCES == 2


def test_a_day_only_first_report_is_held_for_a_bounded_time_then_sent_saying_so(relaxed):
    store, sent, senders = world()
    tac = Event(event_id="ev_f28f48f623c38dbb", domain="web3", title="TAC — Unknown", first_seen="2026-12-20T00:00:00Z",
                last_updated="2026-12-21T07:20:10Z", item_ids=[], keys=[], level="V2", severity="P0", exploitation="confirmed",
                amount_usd_latest=4.97e6, entities=["TAC"], independent_sources=3, escalated_at="2026-12-21T06:48:08Z")
    store.put_event(tac)
    st = notify_station.run(store, SUB, NOW, SITE, senders)                        # 1 h 49 min after it became P0
    assert sent == [] and errors(st, tac.event_id) == ["first_report_day_only"]
    later = datetime(2026, 12, 21, 6 + Limits.NOTIFY_HOLD_MAX_HOURS, 49, tzinfo=UTC)
    notify_station.run(store, SUB, later, SITE, senders)
    assert [e for _, e, _, _ in sent] == [tac.event_id] and "首报 2026-12-20（来源只给日期）" in sent[0][3]
    # without a clock the gate holds as before
    v = notify.view({**notify_station.publish._summary(tac)}, False)
    assert "first_report_day_only" in {p["error"] for p in notify.gate(notify.plan(v, {}, SITE)[0], v, SITE, [])}


def test_an_alarm_only_dm_is_not_shown_pending_for_messages_it_never_wants(relaxed):
    cfg = {**SUB, "subscriptions": [*SUB["subscriptions"], {"id": "own-dm", "owner": True, "channel": "slack_dm",
                                                              "target": "U-1", "filters": {"kinds": ["alarm"]}}]}
    store, sent, senders = world(cfg)
    store.put_event(SAP)
    st = notify_station.run(store, cfg, NOW, SITE, senders)
    row = st["events"][SAP.event_id]
    assert row["matched"] == 2 and row["pending"] == 0 and [s for s, *_ in sent] == ["w3-p0"]


def test_switched_off_a_day_only_first_report_stays_held_past_the_bound_as_on_11_19():
    store, sent, senders = world()
    tac = Event(event_id="ev_f28f48f623c38dbb", domain="web3", title="TAC — Unknown", first_seen="2026-12-20T00:00:00Z",
                last_updated="2026-12-21T07:20:10Z", item_ids=[], keys=[], level="V2", severity="P0", exploitation="confirmed",
                amount_usd_latest=4.97e6, entities=["TAC"], independent_sources=3, escalated_at="2026-12-21T06:48:08Z")
    store.put_event(tac)
    later = datetime(2026, 12, 22, 6, 49, tzinfo=UTC)                         # a day after it became P0
    st = notify_station.run(store, SUB, later, SITE, senders)
    assert sent == [] and errors(st, tac.event_id) == ["first_report_day_only"]
    assert st["events"][tac.event_id]["held_by"] == {"w3-p0": ["first_report_day_only"]}
