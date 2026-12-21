"""v1.6.70 — a large event row is stored zlib-compressed. Live 2026-12-16: the Binance event's row was 316 KB of
DynamoDB's 400 KB (181 KB of it its reports' url: keys) and was compacted every cycle; compressed it is 128 KB."""
from test_store_contract import table  # noqa: F401  (moto table fixture)

from radar.dynamo import DynamoStore, row_doc
from radar.limits import Limits
from radar.model import Event


def _big(eid: str, n: int) -> Event:
    return Event(event_id=eid, domain="web3", title="Binance CEX — Key Leaked", first_seen="2026-10-29T20:51:00Z",
                 last_updated="2026-12-16T00:00:00Z", item_ids=[f"it_{i:016x}" for i in range(n)],
                 keys=[f"url:https://news.google.com/rss/articles/{i:0200d}" for i in range(n)])


def test_a_large_event_row_is_compressed_and_reads_back_whole(table):  # noqa: F811
    s = DynamoStore(table)
    ev = _big("ev_big", 1500)                                          # ≈ 350 KB of JSON
    s.put_event(ev)
    row = table.get_item(Key={"pk": "EVENT#ev_big", "sk": "META"})["Item"]
    assert "d" not in row and len(bytes(row["dz"].value)) < Limits.EVENT_ROW_ZIP_BYTES
    assert row_doc(row)["keys"] == ev.keys                            # nothing compacted away
    fresh = DynamoStore(table)
    assert fresh.get_event("ev_big").keys == ev.keys                  # get
    assert [e.event_id for e in fresh.events_updated_since("2026-12-01T00:00:00Z")] == ["ev_big"]   # the GSI window
    assert not s.near_limit                                           # 2.5× under the warning line


def test_a_small_event_row_stays_plain_json(table):  # noqa: F811
    s = DynamoStore(table)
    s.put_event(_big("ev_small", 3))
    row = table.get_item(Key={"pk": "EVENT#ev_small", "sk": "META"})["Item"]
    assert "dz" not in row and row_doc(row)["event_id"] == "ev_small"
