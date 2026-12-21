"""recompute_check reads every report in one batched pass, not one BatchGetItem per event (12-09: 9,221 events took
~20 min, past the 900 s its wrapper allowed). Counted in calls on a moto table."""
from datetime import UTC, datetime

from test_mitigate_batched_reads_20261208 import _Counted
from test_store_contract import table  # noqa: F401  (moto table fixture)

from radar import recheck
from radar.dynamo import DynamoStore
from radar.model import Event, Item

N = 40


def test_recheck_reads_do_not_grow_with_the_events(table):  # noqa: F811
    seed = DynamoStore(table)
    for e in range(N):
        it = Item(item_id=f"it_{e}", source_id="cvefeed", tier="T2", org="cvefeed", domain="vuln", url=f"https://x/{e}",
                  canonical_url=f"https://x/{e}", title=f"CVE-2026-{e:04} RCE", text="x", published_at="2026-12-07T00:00:00Z",
                  fetched_at="2026-12-07T00:00:00Z", content_hash=str(e), keys=[], links=[], entity=None, eventful=True,
                  signals={"exploited": "unclear", "kev": False, "poc": False, "amount_usd": None}, extra={})
        seed.put_item(it)
        seed.put_event(Event(event_id=f"ev_{e:016}", domain="vuln", title=it.title, first_seen=it.published_at,
                             last_updated=it.published_at, item_ids=[it.item_id], keys=[]))
    n = {"get_item": 0, "batch_get_item": 0}
    rep = recheck.diff(DynamoStore(_Counted(table, n)), datetime(2026, 12, 9, tzinfo=UTC), 14)
    assert rep["events"] == N
    assert n["batch_get_item"] < N // 4, n
