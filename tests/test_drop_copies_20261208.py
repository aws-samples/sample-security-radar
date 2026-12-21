"""12-08: 2,625 stored CrowdStrike reports were copies of 32 posts (a new feed guid per fetch). The repair takes the
copies out of their events and recomputes them; the copies stay stored, marked, so the repair can be undone."""
from datetime import UTC, datetime

from radar import moves, pipeline
from radar.model import Event, RawItem
from radar.registry import BY_ID
from radar.store import MemoryStore

NOW = datetime(2026, 12, 8, tzinfo=UTC)
URL = "https://www.crowdstrike.com/en-us/blog/crowdstrike-helps-protect-against-java4shell-cve-2026-114938/"


def _item(source, guid, hour, url=URL, title="Java4Shell (CVE-2026-114938): CrowdStrike Detects Exposure"):
    raw = RawItem(source_id=source, url=url, title=title, text="CVE-2026-114938 exploited.",
                  published_at=datetime(2026, 11, 19, 6, tzinfo=UTC), guid=guid)
    return pipeline.normalize(raw, BY_ID[source], datetime(2026, 11, 19, hour, tzinfo=UTC))


def _event(store, items):
    for i in items:
        store.put_item(i)
    ev = Event(event_id="ev_x", domain="vuln", title="Java4Shell", first_seen=items[0].published_at,
               last_updated=items[0].published_at, item_ids=[i.item_id for i in items], keys=[])
    store.put_event(ev)
    return ev


def test_an_events_copies_leave_it_and_the_earliest_report_stays():
    store = MemoryStore()
    first, a, b = _item("crowdstrike", "?p=1", 18), _item("crowdstrike", "?p=2", 19), _item("crowdstrike", "?p=3", 20)
    other = _item("thehackernews", None, 21, url="https://thehackernews.com/java4shell", title="Java4Shell exploited")
    ev = _event(store, [b, first, other, a])
    copies = moves.drop_copies(store, ev, NOW)
    assert copies == {a.item_id: first.item_id, b.item_id: first.item_id}
    assert sorted(store.events["ev_x"]["item_ids"]) == sorted([first.item_id, other.item_id])
    assert store.get_item(a.item_id).extra[moves.DUP] == first.item_id      # kept, marked: the repair can be undone


def test_a_source_whose_entries_share_one_page_has_no_copies():
    shared = next(i for i in BY_ID.values() if not i.url_is_identity).source_id
    x, y = _item(shared, "1", 18, title="A"), _item(shared, "2", 19, title="B")
    assert moves.copies_in([x, y]) == {}
