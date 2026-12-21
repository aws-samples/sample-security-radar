"""renormalize --event (12-22): one event's reports re-marked from their own raw captures, audited before it writes.

The live case: two P1 events titled 「Sploitus entry without a CVE: Exploit」, each one report stored `eventful=True`
before v1.6.39 (an exploit catalog's listing naming no CVE is context since then). The raw captures below are the stored
ones (raw/2026-12-05/…/sploitus.jsonl). Re-normalized, the report is context (eventful False) — and the event stays P1,
because its 「Proof-of-concept exploit.」 still reads as a PoC: the dry run says so instead of a blanket rewrite."""
import importlib.util
from datetime import UTC, datetime
from pathlib import Path

from radar import notify_station, pipeline
from radar.model import Event, RawItem
from radar.registry import BY_ID
from radar.store import MemoryStore

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 22, 3, 0, tzinfo=UTC)
KEY = "raw/2026-12-05/2026-12-05T07:29:21Z/sploitus.jsonl"


def _mod():
    spec = importlib.util.spec_from_file_location("renormalize", ROOT / "scripts" / "renormalize.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _raw(**kw):
    d = {"source_id": "sploitus", "url": "https://sploitus.com/exploit?id=284B0430-7B22-5B3C-AA6D-3022ED23343F&utm_source=rss&utm_medium=rss",
         "title": "Exploit", "text": "Proof-of-concept exploit.", "published_at": "2026-12-05T06:25:33Z",
         "guid": "284B0430-7B22-5B3C-AA6D-3022ED23343F", "author": None, "links": [], "extra": {}}
    return RawItem.from_dict({**d, **kw})


def _stored(raw, key=KEY, **marks):
    """The report as the store holds it: normalized then, with the marks of the release that stored it."""
    it = pipeline.normalize(raw, BY_ID[raw.source_id], pipeline.timeutil.parse(key.split("/")[2]))
    it.extra = {**it.extra, "amount_history": [], "first_fetched_at": it.fetched_at}
    for k, v in marks.items():
        if k == "signals":
            it.signals.update(v)
        else:
            setattr(it, k, v)
    return it


def _event(items, eid="ev_12ad184fdfda7aac"):
    ev = Event(event_id=eid, domain=items[0].domain, title=items[0].title, first_seen=items[0].published_at,
               last_updated=items[0].published_at, item_ids=[i.item_id for i in items], keys=[])
    return pipeline.recompute(ev, items, NOW)


def test_the_exploit_listing_is_re_marked_context_and_the_dry_run_shows_it_stays_p1():
    m = _mod()
    it = _stored(_raw(), eventful=True)                       # stored before v1.6.39
    ev = _event([it])
    assert ev.severity == "P1" and ev.title == "Sploitus entry without a CVE: Exploit"
    # the source revised the entry once (a CVE added): that capture is a content change, not the rule — not picked
    revised = _raw(text="Proof-of-concept exploit for CVE-2026-11111.")
    plan = m.event_plan(ev, [it], {it.item_id: [("raw/2026-12-05/2026-12-05T09:00:00Z/sploitus.jsonl", revised),
                                                (KEY, _raw())]}, {}, NOW)
    assert plan["items"] == [{"item": it.item_id, "title": "Exploit", "changes": {"eventful": [True, False]}}]
    assert plan["event"]["severity"] == ["P1", "P1", "P1"]    # stored, recomputed as stored, after the repair
    assert plan["refused"] is None and plan["writes"] is True
    assert plan["patched"][it.item_id].eventful is False and plan["patched"][it.item_id].signals["poc"] is True


def test_only_the_events_own_reports_are_planned_and_one_without_a_capture_is_left_as_stored():
    m = _mod()
    it = _stored(_raw(), eventful=True)
    other = _stored(_raw(guid="C968540F-236C-5226-B725-2A0502425AA8",
                         url="https://sploitus.com/exploit?id=C968540F-236C-5226-B725-2A0502425AA8"), eventful=True)
    ev = _event([it])
    plan = m.event_plan(ev, [it], {other.item_id: [(KEY, _raw(guid="C968540F-236C-5226-B725-2A0502425AA8"))]}, {}, NOW)
    assert [r["item"] for r in plan["items"]] == [it.item_id]
    assert plan["items"][0]["capture"].startswith("none") and plan["patched"] == {} and plan["writes"] is False


def test_a_repair_that_would_make_the_event_p0_is_refused():
    m = _mod()
    now = datetime(2026, 12, 5, 8, 0, tzinfo=UTC)
    raw = RawItem.from_dict({"source_id": "ivanti_advisories", "url": "https://forums.ivanti.com/s/article/SA-2026-20001",
                             "title": "Ivanti EPMM CVE-2026-20001",
                             "text": "CVE-2026-20001 in Ivanti EPMM is being actively exploited in the wild.",
                             "published_at": "2026-12-05T06:00:00Z", "guid": "SA-2026-20001", "links": [], "extra": {}})
    it = _stored(raw, key="raw/2026-12-05/2026-12-05T06:10:00Z/ivanti_advisories.jsonl", signals={"exploited": "no"})
    ev = pipeline.recompute(Event(event_id="ev_00000000000020a1", domain="vuln", title=it.title, first_seen=it.published_at,
                                  last_updated=it.published_at, item_ids=[it.item_id], keys=[]), [it], now)
    assert ev.severity != "P0"
    plan = m.event_plan(ev, [it], {it.item_id: [("raw/2026-12-05/2026-12-05T06:10:00Z/ivanti_advisories.jsonl", raw)]},
                        {}, now)
    assert plan["event"]["severity"][2] == "P0"
    assert plan["refused"]["error"] == "would_become_p0" and plan["writes"] is False


def test_an_event_someone_was_told_about_is_refused_and_nothing_is_written():
    m = _mod()
    store = MemoryStore()
    it = _stored(_raw(), eventful=True)
    ev = _event([it])
    store.put_item(it)
    store.put_event(ev)
    row = {notify_station.state_key(ev.event_id, "lark"): {"keys": ["p0", "standing"], "thread": "om_thread"}}
    plan = m.event_plan(ev, [it], {it.item_id: [(KEY, _raw())]}, row, NOW)
    assert plan["refused"]["error"] == "event_has_notices" and plan["refused"]["actual"] == sorted(row)
    assert m.apply_plan(store, plan, NOW) == 0
    assert store.get_item(it.item_id).eventful is True and store.get_event(ev.event_id).timeline == ev.timeline


def test_apply_writes_the_events_reports_and_the_event_and_leaves_notify_rows_alone():
    m = _mod()
    store = MemoryStore()
    it = _stored(_raw(), eventful=True)
    ev = _event([it])
    store.put_item(it)
    store.put_event(ev)
    store.put_source_state(notify_station.STATUS_KEY, {"subscriptions": {"lark": {}, "team-radar-p0": {}}})
    other = notify_station.state_key("ev_25b08bc2552b8985", "lark")
    store.put_source_state(other, {"keys": ["p0"], "thread": "om_other"})
    assert m.notice_rows(store, ev.event_id) == {}
    plan = m.event_plan(ev, [it], {it.item_id: [(KEY, _raw())]}, m.notice_rows(store, ev.event_id), NOW)
    assert m.apply_plan(store, plan, NOW) == 1
    got = store.get_item(it.item_id)
    assert got.eventful is False and got.extra["renormalized_at"] == "2026-12-22T03:00:00Z" and got.keys == it.keys
    after = store.get_event(ev.event_id)
    assert after.severity == "P1" and after.timeline[-1]["kind"] == "repaired"
    assert store.get_source_state(other) == {"keys": ["p0"], "thread": "om_other"}
    assert m.notice_rows(store, ev.event_id) == {}


def test_the_notice_check_that_cannot_run_is_not_read_as_nobody_was_told():
    m = _mod()
    store = MemoryStore()
    assert m.notice_rows(store, "ev_12ad184fdfda7aac") is None          # no status row: unknown, not 「none」
    store.put_source_state(notify_station.STATUS_KEY, {"subscriptions": {"lark": {}}})
    store.put_source_state(notify_station.state_key("ev_12ad184fdfda7aac", "lark"), {"keys": ["p0"], "thread": None})
    assert list(m.notice_rows(store, "ev_12ad184fdfda7aac")) == [notify_station.state_key("ev_12ad184fdfda7aac", "lark")]
