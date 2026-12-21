"""A notify row is tied to the story it was sent for (12-22). Live: CyberConnect's Lark row (ev_cf51a59370c2d467) holds
the thread of the notice sent on 11-20 under ev_9d0781141d331056 — an XMR1 / Wagyu theft, merged into CyberConnect on
11-22 — with that notice's keys. Had CyberConnect become P0 again, its updates would have replied inside the XMR1
thread. Rows below are the stored shapes (thread ids replaced)."""
import json
import logging
from datetime import UTC, datetime

import pytest

from radar import moves, notify, notify_station, publish, removals
from radar.model import Event
from radar.store import MemoryStore

NOW = datetime(2026, 11, 22, 23, 0, tzinfo=UTC)
AT = "2026-11-22T22:00:00Z"
XMR1, CYBER = "ev_9d0781141d331056", "ev_cf51a59370c2d467"
TEAM = {"id": "team", "owner": True, "channel": "slack_channel", "target": "C-TEAM", "filters": {"severity": ["P0"]}}
CFG = {"slack_bot_token": "xoxb-test", "rollout": "owner_only", "subscriptions": [TEAM]}


def ev(eid, title, entities, amount):
    return Event(event_id=eid, domain="web3", title=title, first_seen=AT, last_updated=AT, item_ids=[], keys=[],
                 severity="P0", level="V2", exploitation="confirmed", entities=entities, amount_usd_latest=amount)


@pytest.fixture
def world(monkeypatch):
    store = MemoryStore()
    monkeypatch.setattr(publish, "_response", lambda e, s, now: None)
    sent, edits = [], []

    def sender(cfg, sub, msg, thread, cache):
        sent.append((msg["view"]["event_id"], msg["key"], thread))
        return thread or f"T-{msg['view']['event_id']}-{len(sent)}"
    senders = {c: sender for c in notify.CHANNELS}
    senders["slack_update"] = lambda cfg, sub, msg, ts: edits.append(ts)
    empty = MemoryStore()                                   # the subscription's baseline run, on an empty table
    notify_station.run(empty, CFG, NOW, "https://site", senders)
    store.put_source_state(notify_station.STATUS_KEY, empty.get_source_state(notify_station.STATUS_KEY))
    store.put_source_state(notify_station.BASELINED_KEY, empty.get_source_state(notify_station.BASELINED_KEY))
    return store, sent, edits, senders


def _merge(store, old, to):
    store.delete_event(old)
    removals.record(store, [(old, "2026-11", to)], AT)


def _row(store, eid):
    return store.get_source_state(notify_station.state_key(eid, "team"))


def _lines(caplog):
    return [json.loads(r.getMessage()) for r in caplog.records if "thread_of_another_story" in r.getMessage()]


def test_a_sent_notice_records_the_story_it_was_about(world):
    store, sent, _, senders = world
    store.put_event(ev(XMR1, "Wagyu's XMR1 wrapped Monero plunges 99% after $13 million hack", ["Wagyu", "XMR1"], 13e6))
    notify_station.run(store, CFG, NOW, "https://site", senders)
    assert [(e, k) for e, k, _ in sent] == [(XMR1, "p0")]
    assert _row(store, XMR1)["story"] == {"e": XMR1, "names": ["wagyu", "xmr1"]}


def test_a_carried_thread_of_another_story_is_let_go_once_and_the_update_opens_a_thread_of_its_own(world, caplog):
    store, sent, _, senders = world
    store.put_event(ev(XMR1, "Wagyu's XMR1 wrapped Monero plunges 99% after $13 million hack", ["Wagyu", "XMR1"], 13e6))
    notify_station.run(store, CFG, NOW, "https://site", senders)
    xmr1_thread = _row(store, XMR1)["thread"]
    store.put_event(ev(CYBER, "CyberConnect — Private Key Compromised", ["Cyber Bridge", "CyberConnect"], 20e6))
    _merge(store, XMR1, CYBER)
    del sent[:]
    caplog.set_level(logging.WARNING, logger="radar.notify_station")
    notify_station.run(store, CFG, NOW, "https://site", senders)
    # the correction goes into the old notice's thread; CyberConnect's loss update does not
    assert (XMR1, f"moved:{CYBER}", xmr1_thread) in sent
    upd = [(k, t) for e, k, t in sent if e == CYBER]
    assert upd == [("loss:16M", None)]
    row = _row(store, CYBER)
    assert row["thread"] not in (None, xmr1_thread) and row["detached"]["story"]["e"] == XMR1
    assert row["story"] == {"e": CYBER, "names": ["cyber bridge", "cyberconnect"]} and "p0" in row["keys"]
    assert [(x["event_id"], x["key"]) for x in _lines(caplog)] == [(CYBER, "loss:16M")]
    # the next update continues in CyberConnect's own thread, and nothing is logged again
    new_thread = row["thread"]
    e = store.get_event(CYBER)
    e.amount_usd_latest = 40e6
    store.put_event(e)
    del sent[:]
    caplog.clear()
    notify_station.run(store, CFG, NOW, "https://site", senders)
    assert [(e_, k, t) for e_, k, t in sent if e_ == CYBER] == [(CYBER, "loss:32M", new_thread)]
    assert _lines(caplog) == []


def test_a_carried_thread_whose_victim_the_event_still_names_keeps_its_thread(world, caplog):
    store, sent, _, senders = world
    store.put_event(ev(XMR1, "Wagyu's XMR1 wrapped Monero plunges 99% after $13 million hack", ["Wagyu", "XMR1"], 13e6))
    notify_station.run(store, CFG, NOW, "https://site", senders)
    thread = _row(store, XMR1)["thread"]
    store.put_event(ev("ev_00000000000000d2", "Wagyu relaunches after $13.5M XMR1 hack", ["Wagyu"], 20e6))
    _merge(store, XMR1, "ev_00000000000000d2")
    del sent[:]
    caplog.set_level(logging.WARNING, logger="radar.notify_station")
    notify_station.run(store, CFG, NOW, "https://site", senders)
    assert [(k, t) for e, k, t in sent if e == "ev_00000000000000d2"] == [("loss:16M", thread)]
    assert _lines(caplog) == [] and "detached" not in _row(store, "ev_00000000000000d2")


def test_the_live_row_cannot_tell_its_story_so_the_repair_lets_its_carried_thread_go(world):
    """The stored CyberConnect row records no story (written before 12-22): the station cannot tell, and replies in the
    thread — the per-event repair (moves.detach_thread) is what lets it go, after checking the thread is the carried one."""
    store, sent, edits, senders = world
    store.put_event(ev(CYBER, "CyberConnect — Private Key Compromised", ["Cyber Bridge", "CyberConnect"], 20e6))
    live = {"keys": ["p0", "standing", "loss:8M", "loss:2048M", "loss:1M", "tx:2", "level:V4"], "thread": "om_xmr1"}
    store.put_source_state(notify_station.state_key(CYBER, "team"), dict(live))
    old = {"keys": ["p0", "standing", "loss:8M", "loss:2048M", "tx:2", f"moved:{CYBER}"], "thread": "om_xmr1",
           "rendered": "8bdc2552808503e6", "sent_at": "2026-11-20T06:15:43Z"}
    store.put_source_state(notify_station.state_key(XMR1, "team"), old)
    with pytest.raises(moves.MoveError, match="not_carried"):
        moves.detach_thread(store, CYBER, "team", NOW, XMR1)          # no removal ledger entry yet
    removals.record(store, [(XMR1, "2026-11", CYBER)], AT)
    with pytest.raises(moves.MoveError, match="thread_not_carried"):
        store.put_source_state(notify_station.state_key(XMR1, "team"), {**old, "thread": "om_other"})
        moves.detach_thread(store, CYBER, "team", NOW, XMR1)
    store.put_source_state(notify_station.state_key(XMR1, "team"), old)
    dry = moves.detach_thread(store, CYBER, "team", NOW, XMR1)
    assert dry["written"] is False and _row(store, CYBER) == live           # a dry run writes nothing
    assert dry["after"]["thread"] is None and dry["after"]["keys"] == live["keys"]
    assert dry["after"]["detached"] == {"at": "2026-11-22T23:00:00Z", "why": f"carried_from:{XMR1}", "story": None,
                                        "thread_was": True}
    moves.detach_thread(store, CYBER, "team", NOW, XMR1, apply=True)
    notify_station.run(store, CFG, NOW, "https://site", senders)
    assert [(k, t) for e, k, t in sent if e == CYBER] == [("loss:16M", None)]   # its own thread, not the XMR1 one
    assert edits == []                                                       # the old notice is never edited


def test_a_notice_of_another_story_is_not_edited_in_place(world):
    store, _, edits, senders = world
    # below $1M: no loss step, so no update — only the edit path (follow) is asked
    store.put_event(ev(CYBER, "CyberConnect — Private Key Compromised", ["Cyber Bridge", "CyberConnect"], 900_000.0))
    row = {"keys": ["p0", "standing"], "thread": "om_xmr1", "rendered": "8bdc2552808503e6", "sent_at": AT,
           "story": {"e": XMR1, "names": ["wagyu", "xmr1"]}}
    store.put_source_state(notify_station.state_key(CYBER, "team"), row)
    notify_station.run(store, CFG, NOW, "https://site", senders)
    assert edits == []                                       # rendering differs, but the notice is XMR1's
    store.put_source_state(notify_station.state_key(CYBER, "team"), {k: v for k, v in row.items() if k != "story"})
    notify_station.run(store, CFG, NOW, "https://site", senders)
    assert edits == ["om_xmr1"]                              # control: a row that cannot tell is edited as before
