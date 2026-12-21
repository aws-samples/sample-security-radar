"""Analyze reads its P0 / P1 window's reports and attack-path rows in batches, not once per event (live 2026-12-08:
~2,170 P0 / P1 events in the 60-day window — one BatchGetItem each for the brief evidence, then one GetItem each for
the attack-path rows; the first ~30 s of every Analyze run). Counted in calls on a moto table."""
import datetime as dt

from test_mitigate_batched_reads_20261208 import _Counted
from test_store_contract import table  # noqa: F401  (moto table fixture)

from radar.dynamo import DynamoStore
from radar.model import Event, Item

N = 40


def test_analyze_reads_do_not_grow_with_the_window(table, monkeypatch):  # noqa: F811
    for k, v in {"AWS_DEFAULT_REGION": "ap-northeast-1", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x"}.items():
        monkeypatch.setenv(k, v)
    from radar import analyst, attack_path
    from radar import handlers as h
    seed = DynamoStore(table)
    for e in range(N):
        it = Item(item_id=f"it_{e}", source_id="cvefeed", tier="T2", org="cvefeed", domain="vuln", url=f"https://x/{e}",
                  canonical_url=f"https://x/{e}", title=f"CVE-2026-{e:04} RCE", text="x", published_at="2026-12-07T00:00:00Z",
                  fetched_at="2026-12-07T00:00:00Z", content_hash=str(e), keys=[], links=[], entity=None, eventful=True,
                  signals={}, extra={})
        seed.put_item(it)
        seed.put_event(Event(event_id=f"ev_{e:016}", domain="vuln", title=it.title, first_seen=it.published_at,
                             last_updated=it.published_at, item_ids=[it.item_id], keys=[], severity="P1"))
    n = {"get_item": 0, "batch_get_item": 0}
    monkeypatch.setattr(h, "_store", DynamoStore(_Counted(table, n)))
    for f in ("_daily_digest", "_cluster_judge", "_retitle_shadow"):
        monkeypatch.setattr(h, f, lambda now: [])
    monkeypatch.setattr(h, "_ghsa_alias", lambda now: [])
    monkeypatch.setattr(h, "_send_judge", lambda now, since, left=None: [])
    monkeypatch.setattr(analyst, "analyze", lambda ev_in, now, **_kw: {"status": "ok", "input_hash": "h"})
    monkeypatch.setattr(attack_path, "build", lambda ev, now: {"status": "ok", "input_hash": "p", "steps": {}, "defenses": []})
    monkeypatch.setattr(h.Limits, "ATTACK_PATHS_PER_CYCLE", 0)      # count the reads, not the writes of built paths
    monkeypatch.setattr(h, "MAX_ANALYSES_PER_CYCLE", 0)
    monkeypatch.setattr(h.timeutil, "now", lambda: dt.datetime(2026, 12, 8, 12, tzinfo=dt.UTC))
    h.analyze_events({})
    assert n["get_item"] < N // 2 and n["batch_get_item"] < N // 4, n
