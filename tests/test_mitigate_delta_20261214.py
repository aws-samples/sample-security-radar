"""R12.2 (12-14 cost review): the Mitigate station re-read the whole 30-day window — every response, report and rule
pack — every 5 minutes: 67 k read units a run, 55 % of the radar's reads. Between hourly full passes it now looks at the
events the stations before it changed, plus the events whose response has targets. The invariant: a delta run ends in
the same ledger and the same rule-pack rows as a full run over the same store would."""
from __future__ import annotations

import copy
from datetime import timedelta

from test_mitigate_station import ACL, NOW, FakeWaf, _seed

from radar import mitigate_station
from radar.dynamo import DynamoStore
from radar.limits import Limits
from radar.model import Event, Item
from radar.store import MemoryStore

T1 = NOW + timedelta(minutes=5)


class _Reads(MemoryStore):
    """MemoryStore that records which reports and responses a run asked for."""
    def __init__(self) -> None:
        super().__init__()
        self.item_reads: set[str] = set()
        self.resp_reads: set[str] = set()

    def get_items(self, item_ids):
        self.item_reads |= set(item_ids)
        return super().get_items(item_ids)

    def get_response(self, event_id):
        self.resp_reads.add(event_id)
        return super().get_response(event_id)


def _filler(store, k: int, text: str = "nothing to see") -> str:
    eid = f"ev_fill_{k}"
    it = Item(item_id=f"it_fill_{k}", source_id="nvd", tier=1, org="NVD", domain="vuln", url=f"https://x/{k}",
              canonical_url=f"https://x/{k}", title=f"CVE-2026-1000{k} flaw", text=text,
              published_at="2026-10-23T10:00:00Z", fetched_at="2026-10-23T10:00:00Z", content_hash=f"h{k}", keys=[],
              links=[], entity=None, eventful=True, signals={}, extra={"cves": [f"CVE-2026-1000{k}"]})
    store.put_item(it)
    store.put_event(Event(event_id=eid, domain="vuln", title=f"CVE-2026-1000{k} flaw", first_seen="2026-10-23T10:00:00Z",
                          last_updated="2026-10-23T10:00:00Z", item_ids=[it.item_id], keys=[], cves=[f"CVE-2026-1000{k}"]))
    return eid


def _world():
    store = _Reads()
    eid = _seed(store)
    fills = [_filler(store, k) for k in range(6)]
    waf = FakeWaf({"demo-shop": {"name": ACL, "id": "a1"}})
    mitigate_station.run(store, waf, NOW)          # the first run is a full pass
    return store, waf, eid, fills


def _change(store, eid: str) -> None:
    """Process gave the event a new report naming a (defanged) domain."""
    ev = store.get_event(eid)
    it = Item(item_id=f"{eid}_new", source_id="nvd", tier=1, org="NVD", domain="vuln", url="https://x/new",
              canonical_url="https://x/new", title="loader", text="C2 at hxxps://fill-loader[.]top/p",
              published_at="2026-10-23T18:01:00Z", fetched_at="2026-10-23T18:01:00Z", content_hash="hn", keys=[],
              links=[], entity=None, eventful=True, signals={}, extra={})
    store.put_item(it)
    ev.item_ids = [*ev.item_ids, it.item_id]
    ev.last_updated = "2026-10-23T18:01:00Z"
    store.put_event(ev)


def _state(store):
    led = {k: v for k, v in store.get_source_state(mitigate_station.MITIGATE_KEY).items() if k != "pass"}
    return led, {k: v for k, v in store.sources.items() if k.startswith("__rule_pack__#")}


def test_a_delta_run_ends_where_a_full_run_over_the_same_store_ends():
    store, waf, eid, fills = _world()
    _change(store, fills[2])
    twin, twin_waf = copy.deepcopy(store), copy.deepcopy(waf)
    out = mitigate_station.run(store, waf, T1, [fills[2]])
    mitigate_station.run(twin, twin_waf, T1, None)
    assert out["pass"] == "delta" and out["looked_at"] == 1
    assert _state(store) == _state(twin)
    m = store.get_source_state(mitigate_station.MITIGATE_KEY)["events"]
    assert m[fills[2]]["dns"]["domains"] == ["fill-loader.top"]       # the changed event was looked at
    assert m[eid]["plans"]                                            # the targeted one keeps its WAF plan


def test_a_delta_run_reads_only_the_changed_events_and_the_targeted_ones():
    store, waf, eid, fills = _world()
    _change(store, fills[2])
    store.item_reads.clear()
    store.resp_reads.clear()
    mitigate_station.run(store, waf, T1, [fills[2]])
    mine = {i for e in (eid, fills[2]) for i in store.get_event(e).item_ids}
    assert store.item_reads <= mine and store.resp_reads <= {eid, fills[2]}
    assert not store.item_reads & {f"it_fill_{k}" for k in (0, 1, 3, 4, 5)}


def test_an_unchanged_event_keeps_the_domains_it_had():
    store, waf, _eid, fills = _world()
    _change(store, fills[2])
    mitigate_station.run(store, waf, T1, [fills[2]])
    mitigate_station.run(store, waf, T1 + timedelta(minutes=5), [])   # nothing changed this cycle
    m = store.get_source_state(mitigate_station.MITIGATE_KEY)
    assert m["events"][fills[2]]["dns"]["domains"] == ["fill-loader.top"]
    assert m["pass"]["kind"] == "delta" and m["pass"]["events"] == 0


def test_a_response_that_gains_targets_is_seen_through_the_changed_list():
    store, waf, eid, fills = _world()
    resp = copy.deepcopy(store.get_response(eid))
    store.put_response(fills[4], resp)                # Respond wrote it this cycle ⇒ it reports the event as changed
    mitigate_station.run(store, waf, T1, [fills[4]])
    led = store.get_source_state(mitigate_station.MITIGATE_KEY)
    assert fills[4] in led["resp_targets"] and led["events"][fills[4]]["plans"]
    mitigate_station.run(store, waf, T1 + timedelta(minutes=5), [])   # and keeps it on the runs after
    assert store.get_source_state(mitigate_station.MITIGATE_KEY)["events"][fills[4]]["plans"]


def test_why_a_run_looks_at_every_event():
    at = mitigate_station.timeutil.iso(NOW)
    led = {"pass": {"full_at": at}}
    assert mitigate_station._full_reason({}, NOW, [], False) == "first"
    assert mitigate_station._full_reason(led, NOW, None, False) == "requested"
    assert mitigate_station._full_reason(led, NOW + timedelta(minutes=5), [], False) is None
    assert mitigate_station._full_reason(led, NOW + timedelta(minutes=5), [], True) == "catalog"
    assert mitigate_station._full_reason(led, NOW + timedelta(minutes=Limits.MITIGATE_FULL_PASS_MIN), [], False) == "hourly"


def test_the_hourly_full_pass_keeps_its_clock_between_delta_runs():
    store, waf, _eid, _fills = _world()
    mitigate_station.run(store, waf, T1, [])
    led = store.get_source_state(mitigate_station.MITIGATE_KEY)
    assert led["pass"]["kind"] == "delta" and led["pass"]["full_at"] == mitigate_station.timeutil.iso(NOW)
    out = mitigate_station.run(store, waf, NOW + timedelta(minutes=Limits.MITIGATE_FULL_PASS_MIN), [])
    assert out["pass"] == "full" and out["reason"] == "hourly"


def _env(monkeypatch):
    for k, v in {"AWS_DEFAULT_REGION": "ap-northeast-1", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x"}.items():
        monkeypatch.setenv(k, v)


def test_the_handler_asks_for_every_event_when_the_list_may_be_incomplete(monkeypatch):
    _env(monkeypatch)
    from radar import handlers
    seen = []
    monkeypatch.setattr(mitigate_station, "run", lambda s, a, n, ch=None: seen.append(ch) or {"events": []})
    monkeypatch.setattr("radar.stationtime.record", lambda *a, **k: None)
    handlers.mitigate_events({"changed": ["a"]})
    handlers.mitigate_events({"changed": ["a"], "full": True})
    handlers.mitigate_events({"changed": [f"e{i}" for i in range(handlers.MAX_CHANGED_IDS)]})   # maybe cut at the cap
    handlers.mitigate_events({"changed": ["a"], "respond_error": {"Error": "x"}})               # Respond died partway
    assert seen == [["a"], None, None, None]


class _Batch:
    """BatchGetItem that returns only the rows it holds and records ConsistentRead of every call."""
    name = "T"

    def __init__(self, rows):
        self.meta = type("M", (), {"client": self})()
        self.rows, self.calls = rows, []

    def batch_get_item(self, RequestItems, **kw):
        req = RequestItems["T"]
        self.calls.append((req["ConsistentRead"], sorted(k["pk"] for k in req["Keys"])))
        got = [{"pk": k["pk"], "sk": k["sk"], "d": self.rows[k["pk"]]} for k in req["Keys"] if k["pk"] in self.rows]
        return {"Responses": {"T": got}}


def test_reports_are_read_eventually_consistent_and_the_absent_ones_again_strongly():
    import json
    it = Item(item_id="a", source_id="nvd", tier=1, org="NVD", domain="vuln", url="u", canonical_url="u", title="t",
              text="x", published_at="p", fetched_at="f", content_hash="h", keys=[], links=[], entity=None,
              eventful=True, signals={}, extra={})
    t = _Batch({"ITEM#a": json.dumps(it.to_dict())})
    got = DynamoStore(t).get_items(["a", "b"])
    assert [i.item_id for i in got] == ["a"]
    assert t.calls == [(False, ["ITEM#a", "ITEM#b"]), (True, ["ITEM#b"])]


def test_a_moved_waf_changelog_makes_the_run_full(monkeypatch):
    monkeypatch.setattr(Limits, "MITIGATE_FULL_PASS_MIN", 10 ** 6)     # keep the hourly pass out of the way
    store, waf, _eid, _fills = _world()
    later = NOW + timedelta(hours=Limits.WAF_CHANGELOG_REFRESH_H)
    assert mitigate_station.run(store, waf, later, [])["pass"] == "delta"           # re-read, the same rows
    rows = waf.changelog_rows()
    waf.changelog_rows = lambda: rows[1:]
    out = mitigate_station.run(store, waf, later + timedelta(hours=Limits.WAF_CHANGELOG_REFRESH_H), [])
    assert (out["pass"], out["reason"]) == ("full", "catalog")


def test_moved_group_labels_rebuild_every_rule_pack(monkeypatch):
    monkeypatch.setattr(Limits, "MITIGATE_FULL_PASS_MIN", 10 ** 6)
    store, waf, _eid, _fills = _world()
    meta = waf.group_meta
    waf.group_meta = lambda g: {**meta(g), "labels": ["awswaf:managed:aws:php-app:Renamed"]}
    store.item_reads.clear()
    out = mitigate_station.run(store, waf, NOW + timedelta(days=1), [])       # _group re-reads once a day
    assert (out["pass"], out["reason"]) == ("delta", "labels")
    assert {f"it_fill_{k}" for k in range(6)} <= store.item_reads             # every pack was rebuilt


def test_a_rule_pack_error_of_the_last_full_pass_is_carried_not_dropped(monkeypatch):
    store, waf, _eid, fills = _world()
    led = store.get_source_state(mitigate_station.MITIGATE_KEY)
    boom = {"channel": "waf", "what": f"CheckCapacity rp-{fills[3]}", "error": "AWS rejected"}
    gone = {"channel": "waf", "what": f"rule pack {fills[2]}", "error": "x"}
    store.put_source_state(mitigate_station.MITIGATE_KEY, {**led, "pack_errors": [boom, gone]})
    _change(store, fills[2])
    out = mitigate_station.run(store, waf, T1, [fills[2]])
    errs = store.get_source_state(mitigate_station.MITIGATE_KEY)["errors"]
    assert out["errors"] >= 1 and any(e["what"] == boom["what"] and e["carried_from"] for e in errs)
    assert not any(e["what"] == gone["what"] for e in errs)          # its event was looked at again: not carried
