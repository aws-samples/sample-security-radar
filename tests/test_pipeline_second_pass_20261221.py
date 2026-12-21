"""Integration v1.6.75, second pass on pipeline.py (the files the 12-21 branches left to the integrator):

- the rule that made an event P0 is written on that change (`path`, notify.P0_PATHS) and reaches the notice's reason;
  the page's timeline keeps its schema (the marks are the station's);
- verify_onchain marks its changes `by: "onchain"`: notify's old-story rule G11 then reads the on-chain proof as new
  evidence; the hourly refresh marks `by: "refresh"`;
- an attacker moving funds (「Hacker Moves $63 Million in Stolen Ether」, "shifts", "splits", 转至 / 换成) states no loss;
- a repair (radar.moves) rebuilds an event's keys with the attach rules (pipeline._lent_keys);
- an event is never titled by a one-word catalog entry (「Exploit」)."""
from __future__ import annotations

from datetime import timedelta

import jsonschema
from test_path_c_root_escape_20261217 import T0, _event, dirty_wrap
from test_publish import SCHEMA

from radar import moves, notify, pipeline, publish, signals, timeutil
from radar.model import Event, Item
from radar.store import MemoryStore

LATER = T0 + timedelta(hours=12)


def _p0_change(items):
    before = Event.from_dict({**_event(items).to_dict(), "severity": "P2", "level": "V1"})
    after = pipeline.recompute(Event.from_dict(before.to_dict()), items, LATER)
    return before, after, pipeline._timeline_diff(before, after, timeutil.iso(LATER), items[-1].item_id)


def test_the_rule_that_made_it_p0_is_written_on_the_change_and_named_in_the_notice():
    _, after, diff = _p0_change(dirty_wrap())
    (p0,) = [t for t in diff if t["kind"] == "severity_change" and t["to"] == "P0"]
    assert after.severity == "P0" and p0["path"] == "host_root_escape"
    assert notify.p0_path_of(diff) == "host_root_escape" and notify.path_label("host_root_escape")
    # created at P0 carries it too (a repair's new event, radar.moves)
    (made,) = pipeline._timeline_diff(None, after, timeutil.iso(LATER), None)
    assert made["kind"] == "created" and made["path"] == "host_root_escape"


def test_the_reason_line_names_the_rule():
    *_, diff = _p0_change(dirty_wrap())
    timeline = [{"at": timeutil.iso(T0 - timedelta(days=6)), "kind": "created", "from": None, "to": "V1", "item_id": "it_0"},
                *[{**t, "at": timeutil.iso(LATER)} for t in diff if t["kind"] != "item_added"]]
    line = notify.why_now(timeline, timeutil.iso(T0 - timedelta(days=6)), notify.p0_path_of(timeline), "vuln")
    assert line and notify.path_label("host_root_escape") in line


def test_a_p2_event_writes_no_path_and_the_page_timeline_keeps_its_schema():
    items = dirty_wrap()
    ev = pipeline.recompute(_event(items), items, LATER + timedelta(days=30))     # no longer fresh: P1
    assert ev.severity == "P1" and ev.event_id not in pipeline.P0_PATH
    _, after, diff = _p0_change(dirty_wrap())
    store = MemoryStore()
    for it in dirty_wrap():
        store.put_item(it)
    after.timeline = [*diff, {**diff[0], "by": "onchain"}]
    store.put_event(after)
    doc = publish.event_doc(after, store, LATER)
    assert all(set(t) == set(publish.TIMELINE_KEYS) for t in doc["timeline"])
    for t in doc["timeline"]:
        jsonschema.validate(t, {"$defs": SCHEMA["$defs"], "$ref": "#/$defs/TimelineEntry"})


def test_verify_onchain_and_refresh_mark_their_changes(monkeypatch):
    before = Event(event_id="ev_oc", domain="web3", title="t", first_seen="2026-12-01T00:00:00Z",
                   last_updated="2026-12-01T00:00:00Z", item_ids=[], keys=[], severity="P1", level="V1")
    after = Event.from_dict({**before.to_dict(), "severity": "P0", "level": "V2"})
    for by in ("onchain", "refresh"):
        diff = pipeline._timeline_diff(before, after, "2026-12-21T09:00:00Z", None, by=by)
        assert diff and all(t["by"] == by for t in diff)
    # G11 reads the mark: a P0 proven on chain weeks after the first report is new evidence, a plain recompute is not
    old = [{"at": "2026-11-01T00:00:00Z", "kind": "created", "from": None, "to": "V1", "item_id": "it_1"}]
    change = {"at": "2026-12-21T09:00:00Z", "kind": "severity_change", "from": "P1", "to": "P0", "item_id": None}
    assert notify.p0_cause([*old, {**change, "by": "onchain"}], "2026-11-01T00:00:00Z", "web3") is None
    assert notify.p0_cause([*old, {**change, "by": "refresh"}], "2026-11-01T00:00:00Z", "web3") == "recompute"


def test_verify_onchain_writes_the_onchain_mark(monkeypatch):
    store = MemoryStore()
    ev = Event(event_id="ev_oc2", domain="web3", title="t", first_seen="2026-12-01T00:00:00Z",
               last_updated="2026-12-21T08:00:00Z", item_ids=[], keys=[], severity="P1", level="V1",
               tx=[{"hash": "0x" + "a" * 64, "chain": "ethereum", "verified": "unchecked"}])
    store.put_event(ev)
    from radar import chain
    monkeypatch.setattr(chain, "due", lambda t, now: True)
    monkeypatch.setattr(chain, "check_txs", lambda txs, now, budget, call: ([{**txs[0], "verified": "confirmed"}], 1))
    monkeypatch.setattr(pipeline, "recompute", lambda e, items, now, *a: Event.from_dict(
        {**e.to_dict(), "level": "V2", "severity": "P0"}))
    pipeline.verify_onchain(store, timeutil.parse("2026-12-21T09:00:00Z"))
    marks = [t for t in store.get_event("ev_oc2").timeline if t["kind"] in ("severity_change", "level_change")]
    assert marks and all(t.get("by") == "onchain" for t in marks)


def test_an_attacker_moving_funds_states_no_loss():
    for t in ("Hacker Moves $63 Million in Stolen Ether", "Exploiter splits $12M across 30 wallets",
              "Binance hacker shifts $40M in ETH to Tornado", "黑客将被盗资金换成 DAI 共 300 万美元",
              "攻击者将 2,000 枚 ETH（约 600 万美元）转至 Tornado Cash",
              # the passive, and the attacker losing (12-21 integration replay)
              "$137M in Stolen Binance ETH Moves as OKX CEO Blames Binance for Crash",
              "$63M in Ethereum moved from Binance hack wallets after two weeks of inactivity",
              "North Korean Hackers Lose approximately $122 Million in Rush to Convert Stolen Crypto"):
        assert all(k != "loss" for _, k in signals.amount_mentions(t)), t
    # the theft itself, and the original loss named after a move, stay the loss
    assert signals.amount_mentions("Acme exploited, $63 million stolen") == [(63e6, "loss")]
    assert (6.3e9, "loss") in signals.amount_mentions("Binance hacker moves $16M of the $6.3 billion stolen")
    assert signals.amount_mentions("North Korea behind $1.5 billion in stolen ETH from Bybit") == [(1.5e9, "loss")]
    assert signals.amount_mentions("Acme hacked, $5M stolen and moved to Tornado") == [(5e6, "loss")]


def _it(n: int, title: str, keys: list[str], source: str = "cryptonews", extra: dict | None = None) -> Item:
    return Item(item_id=f"it_{n}", source_id=source, tier="T2", org=source, domain="web3", url=f"https://x.example/{n}",
                canonical_url=f"https://x.example/{n}", title=title, text=title, published_at="2026-12-03T00:00:00Z",
                fetched_at="2026-12-03T00:05:00Z", content_hash=str(n), keys=keys, links=[], entity=None, eventful=True,
                signals={"exploited": "unclear", "kev": False, "poc": False, "amount_usd": None}, extra=extra or {})


def test_a_repair_rebuilds_keys_with_the_attach_rules():
    theft = _it(1, "Lighter exploited, $10.39 million drained", ["amt:10390000", "tok:lighter"])
    side = _it(2, "Foxconn ransom demand of $15 million", ["amt:15000000", "tok:foxconn"])
    ev = Event(event_id="ev_l", domain="web3", title=theft.title, first_seen=theft.published_at,
               last_updated=theft.published_at, item_ids=["it_1", "it_2"], keys=[], amount_usd_latest=10.39e6)
    got = moves.event_keys([theft, side], ev)
    assert "amt:10390000" in got and "amt:15000000" not in got            # an amount is only the event's own loss's door
    assert "amt:15000000" in moves.event_keys([theft, side])               # what indexed_keys alone would give back


def test_an_event_is_never_titled_by_a_one_word_catalog_entry():
    bare = _it(3, "Exploit", [], source="sploitus")
    named = _it(4, "Acme VPN gateway flaw exploited in the wild", ["tok:acme"], source="cryptonews")
    assert pipeline._title([bare, named]) == named.title
    alone = pipeline._title([bare])
    assert alone != "Exploit" and alone.endswith("Exploit") and "CVE" in alone
    assert pipeline._title([_it(5, "CVE-2026-1 exploit", [], source="sploitus")]) == "CVE-2026-1 exploit"


def test_the_station_view_carries_the_path_written_on_the_change():
    from test_notice_gate_20261221 import world

    from radar import notify_station
    store, _, _ = world()
    now = timeutil.parse("2026-12-21T09:00:00Z")
    ev = Event(event_id="ev_path", domain="vuln", title="Linux kernel flaw gives root, public exploit",
               first_seen="2026-12-11T09:00:00Z", last_updated="2026-12-21T08:50:00Z", item_ids=[], keys=[],
               severity="P0", level="V2", exploitation="poc", cves=["CVE-2026-145930"], escalated_at="2026-12-21T08:00:00Z",
               timeline=[{"at": "2026-12-11T09:05:00Z", "kind": "created", "from": None, "to": "V1", "item_id": "it_a"},
                         {"at": "2026-12-21T08:55:00Z", "kind": "severity_change", "from": "P2", "to": "P0",
                          "item_id": "it_b", "path": "host_root_escape"}])
    store.put_event(ev)
    vs, _ = notify_station.views(store, now)
    (v,) = [x for x in vs if x["event_id"] == "ev_path"]
    assert v["p0_path"] == "host_root_escape" and notify.path_label("host_root_escape") in (v["why_now"] or "")
