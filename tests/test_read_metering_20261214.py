"""R12.1 (12-14 cost review): every station run logs the read units it used, by read kind, from DynamoDB's own
ConsumedCapacity — a round read ~98k units and only ~30k could be placed by hand."""
import json
import logging

from radar.dynamo import DynamoStore


class _Table:
    """The four read calls DynamoStore makes, each answering with a ConsumedCapacity like DynamoDB does."""
    name = "T"

    def __init__(self) -> None:
        self.meta = type("M", (), {"client": self})()
        self.asked: list[str] = []

    def get_item(self, **kw):
        self.asked.append(kw.get("ReturnConsumedCapacity"))
        return {"ConsumedCapacity": {"TableName": "T", "CapacityUnits": 1.0}}

    def batch_get_item(self, RequestItems, **kw):
        self.asked.append(kw.get("ReturnConsumedCapacity"))
        return {"Responses": {"T": []}, "ConsumedCapacity": [{"TableName": "T", "CapacityUnits": 50.0}]}

    def query(self, **kw):
        self.asked.append(kw.get("ReturnConsumedCapacity"))
        return {"Items": [], "ConsumedCapacity": {"TableName": "T", "CapacityUnits": 4140.0}}


def test_each_read_kind_adds_its_consumed_units():
    t = _Table()
    s = DynamoStore(t)
    s.get_event("e1")                       # GetItem EVENT#
    s.get_items(["a", "b"])                 # BatchGetItem ITEM#
    s.events_updated_since("2026-10-15")    # the window Query
    s.event_ids_for_key("cve:x")            # the key-index Query
    s.get_source_state("src")               # GetItem SRC#
    # batch:ITEM is two calls: the eventually consistent read, then a strong one for the two reports it did not return
    assert s.rcu == {"get:EVENT": 1.0, "batch:ITEM": 100.0, "window": 4140.0, "query:KEY": 4140.0, "get:SRC": 1.0}
    assert set(t.asked) == {"TOTAL"}        # every read asked for its capacity
    s.begin_run()
    assert s.rcu == {}                      # a run counts its own reads only


def test_a_response_without_consumed_capacity_adds_nothing():
    s = DynamoStore(_Table())
    s._meter("window", {"Items": []})
    assert s.rcu == {}


def _env(monkeypatch):
    for k, v in {"AWS_DEFAULT_REGION": "ap-northeast-1", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x"}.items():
        monkeypatch.setenv(k, v)


def test_a_station_run_logs_its_read_units(monkeypatch, caplog):
    _env(monkeypatch)
    from radar import handlers
    s = DynamoStore(_Table())
    monkeypatch.setattr(handlers, "_store", s)
    monkeypatch.setattr("radar.stationtime.record", lambda *a, **k: None)

    @handlers._timed("probe")
    def station(event, _ctx=None):
        s.events_updated_since("2026-10-15")
        return {}

    with caplog.at_level(logging.INFO, logger=handlers.log.name):
        station({})
    line = next(json.loads(r.getMessage()) for r in caplog.records if '"rcu"' in r.getMessage())
    assert line["station"] == "probe" and line["rcu"] == 4140.0 and line["rcu_by"] == {"window": 4140.0}


def test_plan_and_collect_log_only_this_invocations_units(monkeypatch, caplog):
    _env(monkeypatch)
    from radar import handlers
    s = DynamoStore(_Table())
    s.rcu = {"window": 100.0}               # left from an earlier warm invocation
    monkeypatch.setattr(handlers, "_store", s)

    @handlers._metered("collect")
    def batch(event, _ctx=None):
        s.get_source_state("x")
        return {}

    with caplog.at_level(logging.INFO, logger=handlers.log.name):
        batch({})
    line = next(json.loads(r.getMessage()) for r in caplog.records if '"rcu"' in r.getMessage())
    assert line == {"station": "collect", "rcu": 1.0, "rcu_by": {"get:SRC": 1.0}}
