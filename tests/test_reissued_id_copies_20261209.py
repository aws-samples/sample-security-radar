"""12-08 source audit: Google News gave one article a new news.google.com id (and URL) per fetch — up to 6 copies of
one report — and tg_bwenews stored message 16634 three times after channel renames. Neither id nor URL tells those
copies apart, so a copy is: same reissued-id source, same title and text, published within 5 minutes."""
from datetime import UTC, datetime

from radar import moves, pipeline
from radar.model import RawItem
from radar.registry import BY_ID
from radar.store import MemoryStore

NOW = datetime(2026, 12, 9, tzinfo=UTC)
# the live copies were of a seizure headline, which opens no event since 12-21 (signals.court_seizure): the same copies
# of a theft headline
TITLE = "Hackers steal $1.1 billion in crypto in exchange hack - Chosunbiz"
TEXT = "Hackers steal $1.1 billion in crypto in exchange hack Chosunbiz"


def _item(source, n, minute=41, title=TITLE, text=TEXT, fetched_hour=12):
    raw = RawItem(source_id=source, url=f"https://news.google.com/rss/articles/CBMi{n}", title=title, text=text,
                  published_at=datetime(2026, 12, 7, 11, minute, tzinfo=UTC), guid=f"CBMi{n}")
    return pipeline.normalize(raw, BY_ID[source], datetime(2026, 12, 7, fetched_hour, n, tzinfo=UTC))


def _ingest(store, item):
    store.put_item(item)
    pipeline.attach(item, store, "2026-12-07T12:00:00Z", NOW, pipeline.IngestResult())


def _events_of(store, item_id):
    return [e for e, d in store.events.items() if item_id in d["item_ids"]]


def test_a_google_news_copy_with_a_new_id_stays_out_of_the_event():
    store = MemoryStore()
    first, again = _item("gn_crypto_hack", 1), _item("gn_crypto_hack", 2, minute=43, fetched_hour=13)
    _ingest(store, first)
    (eid,) = _events_of(store, first.item_id)
    _ingest(store, again)
    assert store.events[eid]["item_ids"] == [first.item_id]
    assert store.get_item(again.item_id).extra[moves.DUP] == first.item_id     # stored, marked: auditable


def test_a_different_report_of_the_same_source_still_joins():
    store = MemoryStore()
    first = _item("gn_crypto_hack", 1)
    later = _item("gn_crypto_hack", 2, minute=59)                              # 18 minutes later: not a copy
    _ingest(store, first)
    _ingest(store, later)
    assert not store.get_item(later.item_id).extra.get(moves.DUP)


def test_sploitus_listings_with_one_title_are_not_copies():
    a, b = _item("gn_0day", 1), _item("gn_0day", 2)
    assert pipeline.copy_of(b, [a]) == a.item_id
    sp = next(s for s in BY_ID.values() if s.source_id == "sploitus")
    assert not pipeline.reissues_ids(sp)                                        # different PoCs share title + body


def test_telegram_sources_reissue_ids():
    assert pipeline.reissues_ids(BY_ID["tg_bwenews"])


def test_drop_copies_takes_the_stored_google_news_copies_out():
    items = [_item("gn_exchange_zh", n, fetched_hour=12 + n) for n in (1, 2, 3)]
    assert moves.copies_in(items) == {items[1].item_id: items[0].item_id, items[2].item_id: items[0].item_id}


def test_same_title_with_a_different_text_is_not_a_copy():
    a, b = _item("gn_0day", 1), _item("gn_0day", 2, text="A different summary of another story")
    assert pipeline.copy_of(b, [a]) is None
