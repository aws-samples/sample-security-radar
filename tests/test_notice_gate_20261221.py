"""The notice gate is the last line of defence against old news announced as new (decision 2026-12-21).

Live 2026-12-21 08:37 UTC: a theft first reported 2026-10-29 went to the web3 team channel as a NEW P0 under the id of a
bucket event that became P0 and absorbed the old theft in the same run. The channel had been told about the same theft
on 2026-12-01 under another event id; that ledger row recorded no victim name (`names: []`) and the same-story rule
looked back only 72 h. The shapes below are the live rows (read-only, decoded with radar.dynamo.row_doc)."""
from __future__ import annotations

import copy
from datetime import UTC, datetime

from radar import notify, notify_station
from radar.limits import Limits
from radar.model import Event, Item
from radar.store import MemoryStore

SITE = "https://site"
NOW = datetime(2026, 12, 21, 8, 37, 41, tzinfo=UTC)
SUB = {"slack_bot_token": "x", "rollout": "owner_only", "subscriptions": [
    {"id": "w3-p0", "owner": True, "channel": "slack_channel", "target": "C-W3",
     "filters": {"severity": ["P0"], "domain": ["web3", "vuln"], "kinds": ["p0"]}}]}
RUN = "2026-12-21T08:35:27Z"
BUCKET, OLD = "ev_63102f644aff105e", "ev_baadeca608150bd0"
# the survivor's own timeline of that run, as stored (item ids of the live reports)
LIVE_RUN = [
    {"at": "2026-12-14T21:29:41Z", "kind": "created", "from": None, "to": "V0", "item_id": "it_7e422769e938f439"},
    {"at": "2026-12-17T14:35:09Z", "kind": "severity_change", "from": "P2", "to": "P1", "item_id": "it_fbd30654d74f6187"},
    {"at": RUN, "kind": "item_added", "from": None, "to": None, "item_id": "it_c0895f7c851c14f0"},
    {"at": RUN, "kind": "level_change", "from": "V1", "to": "V2", "item_id": "it_c0895f7c851c14f0"},
    {"at": RUN, "kind": "severity_change", "from": "P1", "to": "P0", "item_id": "it_c0895f7c851c14f0"},
    {"at": RUN, "kind": "exploitation_change", "from": "reported", "to": "confirmed", "item_id": "it_c0895f7c851c14f0"},
    {"at": RUN, "kind": "item_added", "from": None, "to": None, "item_id": "it_ab0c7203b27ad70e"},
    {"at": RUN, "kind": "level_change", "from": "V2", "to": "V4", "item_id": "it_ab0c7203b27ad70e"},
    {"at": RUN, "kind": "amount_change", "from": "10000000000.0", "to": "6340000000.0", "item_id": "it_ab0c7203b27ad70e"},
    {"at": RUN, "kind": "merged", "from": "ev_0a4e5c3e0fce8be9", "to": BUCKET, "item_id": "it_ab0c7203b27ad70e"}]
# the 12-01 ledger row of the earlier notice (written before the ledger knew domains; the event had no victim name then)
LEDGER_1201 = {"e": OLD, "at": "2026-12-01T16:44:28Z", "cves": [], "names": []}
OLD_ROW = {"keys": ["p0", "standing", "loss:4096M", "tx:8"], "thread": "T-old-notice",
           "sent_at": "2026-12-01T16:44:28Z", "gone": True}


def survivor(timeline=LIVE_RUN, **kw):
    base = {"event_id": BUCKET, "domain": "web3", "title": "Binance CEX — Key Leaked via Infrastructure",
            "first_seen": "2026-10-29T20:51:50Z", "last_updated": "2026-12-21T08:29:23Z", "item_ids": [], "keys": [],
            "level": "V4", "severity": "P0", "exploitation": "confirmed", "amount_usd_latest": 6.34e9,
            "entities": ["Binance", "Binance CEX"], "cves": ["CVE-2026-83844", "CVE-2026-98432"],
            "escalated_at": "2026-12-21T08:29:09Z", "timeline": copy.deepcopy(timeline)}
    return Event(**{**base, **kw})


def old_theft():
    # the 12-01 event still exists (P1 now); today it names its victim
    return Event(event_id=OLD, domain="web3", title="Elliptic Traces About $247M in Binance Theft-Linked Bitcoin to Coinjoins",
                 first_seen="2026-11-20T08:37:53Z", last_updated="2026-12-20T00:00:00Z", item_ids=[], keys=[], level="V2",
                 severity="P1", entities=["binance"], amount_usd_latest=3.31e8)


def world(cfg=SUB):
    store, sent = MemoryStore(), []

    def sender(c, sub, msg, thread, cache):
        sent.append((sub.id, msg["view"]["event_id"], msg["key"], msg.get("text", "")))
        return thread or f"T-{msg['view']['event_id']}"
    senders = {c: sender for c in notify.CHANNELS}
    empty = MemoryStore()
    notify_station.run(empty, cfg, NOW, SITE, senders)          # the first run of a subscription is its baseline
    for k in (notify_station.STATUS_KEY, notify_station.BASELINED_KEY):
        store.put_source_state(k, empty.get_source_state(k))
    return store, sent, senders


def with_1201(store):
    store.put_event(old_theft())
    store.put_source_state(notify_station.state_key(OLD, "w3-p0"), dict(OLD_ROW))
    store.put_source_state(notify_station.state_key(notify_station.LEDGER_ID, "w3-p0"), {"rows": [dict(LEDGER_1201)]})


def errors(st, eid=BUCKET):
    return sorted({p["error"] for b in st.get("blocked") or [] if b["event_id"] == eid for p in b["problems"]})


# ---------------------------------------------------------------- the live case

def test_the_live_12_21_send_is_not_announced_again():
    store, sent, senders = world()
    with_1201(store)
    store.put_event(survivor())
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert sent == []
    assert errors(st) == ["duplicate_p0", "old_story_not_new"]
    # the same-story block is recorded (never retried); the held one would be checked again — the block wins
    assert "p0" in store.get_source_state(notify_station.state_key(BUCKET, "w3-p0"))["keys"]
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert sent == []


def test_the_old_ledger_row_without_a_victim_still_matches_through_its_event():
    """The same-story rule alone (the survivor raised by a report of its own, no merge in its run)."""
    store, sent, senders = world()
    with_1201(store)
    store.put_event(survivor(timeline=LIVE_RUN[:6]))
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert sent == [] and errors(st) == ["duplicate_p0"]
    (p,) = [p for b in st["blocked"] for p in b["problems"]]
    assert p["actual"] == ["binance"] and p["limit"] == OLD
    # nothing is written back into the old row: what its event says today is read, not stored
    assert store.get_source_state(notify_station.state_key(notify_station.LEDGER_ID, "w3-p0"))["rows"] == [LEDGER_1201]


def test_an_old_story_made_p0_by_a_merge_is_held_not_sent_and_checked_again():
    """The old-story rule alone (empty ledger): held — not recorded — so it is looked at again next run."""
    store, sent, senders = world()
    store.put_event(survivor())
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert sent == [] and errors(st) == ["old_story_not_new"]
    assert [b.get("held") for b in st["blocked"]] == [True]
    assert "p0" not in (store.get_source_state(notify_station.state_key(BUCKET, "w3-p0")).get("keys") or [])
    assert errors(notify_station.run(store, SUB, NOW, SITE, senders)) == ["old_story_not_new"] and sent == []


def test_the_cause_reads_the_timeline():
    first = "2026-10-29T20:51:50Z"
    assert notify.p0_cause(LIVE_RUN, first, "web3") == "merged"
    assert notify.p0_cause(LIVE_RUN[:6], first, "web3") is None            # a new report raised it, no merge
    young = "2026-12-15T09:00:00Z"                                          # < NOTIFY_OLD_STORY_DAYS: never questioned
    assert Limits.NOTIFY_OLD_STORY_DAYS == 7 and notify.p0_cause(LIVE_RUN, young, "web3") is None
    rejudged = [*LIVE_RUN[:2], {"at": RUN, "kind": "severity_change", "from": "P1", "to": "P0", "item_id": None}]
    assert notify.p0_cause(rejudged, first, "web3") == "recompute"          # no report in the change: judged again
    onchain = [*LIVE_RUN[:2], {"at": RUN, "kind": "severity_change", "from": "P1", "to": "P0", "item_id": None, "by": "onchain"}]
    assert notify.p0_cause(onchain, first, "web3") is None                  # the pipeline marks on-chain proof (when it does)
    repaired = [{"at": RUN, "kind": "created", "from": None, "to": "V2", "item_id": "it_x"},
                {"at": RUN, "kind": "repaired", "from": None, "to": "V2", "item_id": "it_x"}]
    assert notify.p0_cause(repaired, first, "web3") == "repaired"           # a repair moved old reports into a new event


# ---------------------------------------------------------------- what stays sent

def vuln_late(merge=False):
    """A vulnerability first reported 25 days ago that a KEV entry (it_kev) makes exploited today."""
    tl = [{"at": "2026-11-26T08:00:00Z", "kind": "created", "from": None, "to": "V3", "item_id": "it_first"},
          {"at": RUN, "kind": "item_added", "from": None, "to": None, "item_id": "it_kev"},
          {"at": RUN, "kind": "exploitation_change", "from": "none", "to": "confirmed", "item_id": "it_kev"},
          {"at": RUN, "kind": "severity_change", "from": "P1", "to": "P0", "item_id": "it_kev"}]
    if merge:
        tl.append({"at": RUN, "kind": "merged", "from": "ev_00000000000000ee", "to": "ev_00000000000000e1", "item_id": "it_kev"})
    return Event(event_id="ev_00000000000000e1", domain="vuln", title="CVE-2026-4242 Acme Gateway RCE",
                 first_seen="2026-11-26T08:00:00Z", last_updated=RUN, item_ids=["it_first", "it_kev"], keys=[],
                 level="V3", severity="P0", exploitation="confirmed", cves=["CVE-2026-4242"], entities=["Acme"],
                 escalated_at="2026-12-21T07:00:00Z", timeline=tl)


def kev_item(published):
    return Item(item_id="it_kev", source_id="cisa_kev", tier="T1", org="cisa", domain="vuln", url="https://k/1",
                canonical_url="https://k/1", title="CVE-2026-4242", text="", published_at=published, fetched_at=published,
                content_hash="h", keys=["cve:CVE-2026-4242"], links=[], entity=None, eventful=True,
                signals={"kev": True, "exploited": "yes"}, extra={})


def test_a_vulnerability_exploited_25_days_after_its_first_report_is_sent_with_its_reason():
    store, sent, senders = world()
    store.put_event(vuln_late())
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert [(e, k) for _, e, k, _ in sent] == [("ev_00000000000000e1", "p0")]
    assert "⏫ 首报 25 天后升为 P0：已证实被利用" in sent[0][3]


def test_a_fresh_kev_entry_that_also_merged_is_new_evidence_but_a_weeks_old_one_is_not():
    store, sent, senders = world()
    store.put_event(vuln_late(merge=True))
    store.put_item(kev_item("2026-12-21T06:00:00Z"))
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert [k for _, _, k, _ in sent] == ["p0"]
    store, sent, senders = world()
    store.put_event(vuln_late(merge=True))
    store.put_item(kev_item("2026-11-30T06:00:00Z"))      # 11-18 shape: a merge brought in an old KEV entry
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert sent == [] and errors(st, "ev_00000000000000e1") == ["old_story_not_new"]


def theft(eid, first, entities=("Acme Exchange",), **kw):
    return Event(event_id=eid, domain="web3", title=f"{entities[0] if entities else 'A protocol'} hot wallet drained",
                 first_seen=first, last_updated=kw.pop("last_updated", "2026-12-21T07:00:00Z"), item_ids=[], keys=[],
                 level="V2", severity="P0",
                 exploitation="confirmed", amount_usd_latest=4.0e7, entities=list(entities), escalated_at=first,
                 timeline=[{"at": first, "kind": "created", "from": None, "to": "V2", "item_id": "it_a"}], **kw)


def test_a_second_theft_of_a_victim_robbed_months_ago_is_a_new_p0():
    store, sent, senders = world()
    kl = notify_station.state_key(notify_station.LEDGER_ID, "w3-p0")
    earlier = theft("ev_00000000000000f0", "2026-08-01T10:00:00Z")
    store.put_event(dataclass_replace(earlier, severity="P2"))
    # one row in today's shape, one in the old shape (no domain, no names) whose event still names the victim
    store.put_source_state(kl, {"rows": [{"e": "ev_00000000000000f0", "at": "2026-08-01T12:00:00Z", "cves": [], "names": []},
                                         notify.ledger_entry(notify.view(_row(earlier, "ev_00000000000000f9"), False),
                                                             "2026-09-01T12:00:00Z")]})
    store.put_event(theft("ev_00000000000000f1", "2026-12-21T06:00:00Z"))
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert [(e, k) for _, e, k, _ in sent] == [("ev_00000000000000f1", "p0")]


def test_the_same_cve_at_any_age_is_the_same_story():
    v = notify.view(_row(vuln_late(), "ev_00000000000000e1"), False)
    m = notify.plan(v, {}, SITE)[0]
    old = notify.ledger_entry({**v, "event_id": "ev_00000000000000e0"}, "2026-11-01T00:00:00Z")    # seven weeks before
    assert [p["error"] for p in notify.gate(m, v, SITE, [old], "2026-12-21T08:37:41Z")] == ["duplicate_p0"]
    # a victim name alone is not a vulnerability's story: a vendor has many flaws (told after this one was first reported)
    named = {**old, "at": "2026-12-01T00:00:00Z", "cves": ["CVE-2026-1111"], "names": ["acme"], "d": "vuln"}
    assert notify.gate(m, v, SITE, [named], "2026-12-21T08:37:41Z") == []
    # past the window, a CVE an advisory lent is not the story (replay: a .NET event that came to hold an Azure CVE);
    # inside it, any shared CVE still is (a burst)
    lent = {**v, "cves": ["CVE-2026-4242", "CVE-2026-5555"]}
    assert notify.gate(notify.plan(lent, {}, SITE)[0], lent, SITE, [old], "2026-12-21T08:37:41Z") == []
    assert notify.gate(notify.plan(lent, {}, SITE)[0], lent, SITE, [{**old, "at": "2026-12-20T00:00:00Z"}],
                       "2026-12-21T08:37:41Z")[0]["error"] == "duplicate_p0"


def _row(e, eid=None):
    from radar import publish
    return {**publish._summary(e), **({"event_id": eid} if eid else {})}


def dataclass_replace(e, **kw):
    import dataclasses
    return dataclasses.replace(e, **kw)
