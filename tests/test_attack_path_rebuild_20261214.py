"""R12.3 (12-14 cost review): an attack path is rebuilt on the brief's rule — a fact the code decided moved, or a
report it cites left — not on every new report. 12-01 → 12-12 live: 1,932 builds for 1,051 events, 737 of them over a
path that was already ok, one event 168 times; attack paths were 60–65 % of Sonnet calls."""
import datetime as dt

from test_store_contract import table  # noqa: F401  (moto table fixture)

from radar import attack_path
from radar.dynamo import DynamoStore
from radar.model import Event, Item

NOW = "2026-12-14T12:00:00Z"
FACTS = {"severity": "P1", "exploitation": "none", "cves": ["CVE-2026-0001"], "amount": None}


def _row(status="ok", cite=("it_0",), facts=FACTS, at="2026-12-14T00:00:00Z", **kw):
    s = {"text": "x", "cite": list(cite)}
    base = {"status": status, "generated_at": at, "input_hash": "h", "defenses": [],
            "steps": {"entry": [s] if status != "empty" else [], "condition": [], "trigger": [], "impact": []}, **kw}
    return base if facts is None else {**base, "facts": facts}        # build() returns no facts: the station adds them


def test_an_ok_path_keeps_through_new_reports():
    assert attack_path.needs_rebuild(_row(), ["it_0", "it_1", "it_2"], FACTS, NOW) is None


def test_a_moved_fact_rebuilds():
    assert attack_path.needs_rebuild(_row(), ["it_0"], {**FACTS, "exploitation": "itw"}, NOW) == "facts_exploitation"
    assert attack_path.needs_rebuild(_row(), ["it_0"], {**FACTS, "severity": "P0"}, NOW) == "facts_severity"
    more = {**FACTS, "cves": ["CVE-2026-0001", "CVE-2026-0002"]}
    assert attack_path.needs_rebuild(_row(at="2026-12-14T09:00:00Z"), ["it_0"], more, NOW) is None   # 3 h: cooldown
    assert attack_path.needs_rebuild(_row(), ["it_0"], more, NOW) == "facts_cves"                    # 12 h


def test_a_cited_report_that_left_rebuilds():
    assert attack_path.needs_rebuild(_row(cite=("it_9",)), ["it_0"], FACTS, NOW) == "cited_report_gone"


def test_new_failed_and_incomplete():
    assert attack_path.needs_rebuild(None, ["it_0"], FACTS, NOW) == "new"
    assert attack_path.needs_rebuild(_row(status="failed"), ["it_0"], FACTS, NOW) == "failed"
    assert attack_path.needs_rebuild(_row(status="empty", at="2026-12-14T00:00:00Z"), ["it_0"], FACTS, NOW) is None
    assert attack_path.needs_rebuild(_row(status="empty", at="2026-12-13T00:00:00Z"), ["it_0"], FACTS, NOW) == "incomplete"
    checked = _row(status="partial", at="2026-12-12T00:00:00Z", checked_at="2026-12-14T06:00:00Z")
    assert attack_path.needs_rebuild(checked, ["it_0"], FACTS, NOW) is None       # looked 6 h ago, nothing new then


def _seed(table, n_items=1):  # noqa: F811
    s = DynamoStore(table)
    ids = []
    for i in range(n_items):
        it = Item(item_id=f"it_{i}", source_id="cvefeed", tier="T2", org="cvefeed", domain="vuln", url=f"https://x/{i}",
                  canonical_url=f"https://x/{i}", title="CVE-2026-0001 RCE", text="x", published_at="2026-12-14T00:00:00Z",
                  fetched_at="2026-12-14T00:00:00Z", content_hash=str(i), keys=[], links=[], entity=None, eventful=True,
                  signals={}, extra={})
        s.put_item(it)
        ids.append(it.item_id)
    s.put_event(Event(event_id="ev_1", domain="vuln", title="CVE-2026-0001 RCE", first_seen="2026-12-14T00:00:00Z",
                      last_updated="2026-12-14T00:00:00Z", item_ids=ids, keys=[], severity="P1", cves=["CVE-2026-0001"]))
    return s


def _station(table, monkeypatch, row):  # noqa: F811
    for k, v in {"AWS_DEFAULT_REGION": "ap-northeast-1", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x"}.items():
        monkeypatch.setenv(k, v)
    from radar import handlers as h
    s = _seed(table, 3)
    if row is not None:
        s.put_source_state(attack_path.key("ev_1"), row)
    built, reads = [], []
    monkeypatch.setattr(attack_path, "build", lambda ev_in, now: built.append(ev_in) or _row(facts=None))
    store = DynamoStore(table)
    orig = store.get_items
    monkeypatch.setattr(store, "get_items", lambda ids: reads.append(list(ids)) or orig(ids))
    monkeypatch.setattr(h, "_store", store)
    now = dt.datetime(2026, 12, 14, 12, tzinfo=dt.UTC)
    done = h._attack_paths(now, "2026-10-15T00:00:00Z")
    return done, built, reads, store.get_source_state(attack_path.key("ev_1"))


def test_the_station_keeps_an_ok_path_without_reading_reports(table, monkeypatch):  # noqa: F811
    done, built, reads, _row_after = _station(table, monkeypatch, _row())
    assert done == [] and built == [] and reads == []


def test_the_station_rebuilds_a_moved_fact_and_stores_the_facts(table, monkeypatch):  # noqa: F811
    done, built, _, row = _station(table, monkeypatch, _row(facts={**FACTS, "exploitation": "poc"}))
    assert done == ["ev_1"] and len(built) == 1 and row["facts"]["exploitation"] == "none"


def test_a_path_from_before_the_rule_gets_its_facts_without_a_call(table, monkeypatch):  # noqa: F811
    legacy = {k: v for k, v in _row().items() if k != "facts"}
    done, built, reads, row = _station(table, monkeypatch, legacy)
    assert done == [] and built == [] and reads == [] and row["facts"] == FACTS


def test_an_incomplete_path_with_the_same_evidence_is_only_marked_checked(table, monkeypatch):  # noqa: F811
    def same_hash(ev_in, model=None):
        return "h"
    monkeypatch.setattr(attack_path, "input_hash", same_hash)
    done, built, reads, row = _station(table, monkeypatch, _row(status="partial", at="2026-12-12T00:00:00Z"))
    assert done == [] and built == [] and reads and row["checked_at"] == NOW
