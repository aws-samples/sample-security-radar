"""The Mitigate station reads the window's responses and reports in batches, not once per event (live 2026-12-08: the
30-day window held 15,997 events / 25,317 reports — one GetItem and one BatchGetItem per event, ~32 k serial round
trips; 48 of 51 runs that day timed out at 300 s, and the ledger, written last, was lost each time). Counted in calls."""
from datetime import UTC, datetime, timedelta

from test_store_contract import table  # noqa: F401  (moto table fixture)

from radar import mitigate_station
from radar.dynamo import DynamoStore
from radar.model import Event, Item

NOW = datetime(2026, 12, 8, 12, tzinfo=UTC)
N = 40


class _Counted:
    """The table as DynamoStore sees it, counting GetItem and BatchGetItem."""
    def __init__(self, t, n):
        self._t, self._n = t, n
        outer = self

        class _Client:
            def __getattr__(self, a):
                f = getattr(t.meta.client, a)
                if a != "batch_get_item":
                    return f

                def counted(**kw):
                    outer._n["batch_get_item"] += 1
                    return f(**kw)
                return counted

        class _Meta:
            client = _Client()
        self.meta = _Meta()

    def get_item(self, **kw):
        self._n["get_item"] += 1
        return self._t.get_item(**kw)

    def __getattr__(self, a):
        return getattr(self._t, a)


class _NoAws:
    """No web ACL, no Inspector target, no DNS Firewall, no Security Hub: only the store-side work runs."""
    def __getattr__(self, a):
        stub = {"web_acls": {}, "load_targets": [], "changelog_rows": [], "group_meta": {}, "check_capacity": {},
                "poc_get": "", "dns_config": None, "security_hub": None, "scan_sbom": {}}
        return lambda *x, **k: stub[a]


def test_mitigate_reads_do_not_grow_with_the_window(table):  # noqa: F811
    seed = DynamoStore(table)
    for e in range(N):
        ids = [f"it_{e}_{k}" for k in range(2)]
        for i in ids:
            seed.put_item(Item(item_id=i, source_id="nvd", tier=1, org="NVD", domain="vuln", url=f"https://x/{i}",
                               canonical_url=f"https://x/{i}", title=f"CVE-2026-{e} flaw", text="see evil-{e}.example",
                               published_at="2026-12-07T00:00:00Z", fetched_at="2026-12-07T00:00:00Z", content_hash=i,
                               keys=[], links=[], entity=None, eventful=True, signals={}, extra={}))
        seed.put_event(Event(event_id=f"ev_{e}", domain="vuln", title=f"CVE-2026-{e} flaw", first_seen="2026-12-07T00:00:00Z",
                             last_updated="2026-12-07T00:00:00Z", item_ids=ids, keys=[], cves=[f"CVE-2026-{e}"]))
    n = {"get_item": 0, "batch_get_item": 0}
    store = DynamoStore(_Counted(table, n))
    mitigate_station.run(store, _NoAws(), NOW)
    # source-state rows (ledgers) are a handful of GetItems; one per event would be ≥ N
    assert n["get_item"] < N // 2 and n["batch_get_item"] < N // 4, n
    # R12.2: a delta run whose group labels moved rebuilds every rule pack — batched too, not one read per event
    led = seed.get_source_state(mitigate_station.MITIGATE_KEY)
    seed.put_source_state(mitigate_station.MITIGATE_KEY, {**led, "pass": {**led["pass"], "labels": "moved"}})
    n.update(get_item=0, batch_get_item=0)
    out = mitigate_station.run(DynamoStore(_Counted(table, n)), _NoAws(), NOW + timedelta(minutes=5), [])
    assert (out["pass"], out["reason"]) == ("delta", "labels")
    assert n["get_item"] < N // 2 and n["batch_get_item"] < N // 4, n
