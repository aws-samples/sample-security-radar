"""Integration v1.6.75: the station wiring the 12-21 branches left for handlers.py.

- process logs `event_anomaly` (what the EventAnomaly alarm counts) only for the rows anomaly.record says are new; a
  repeat of the same event and kind on the same day stays on #/ops, silent.
- publish logs `source_dead` (the SourceDead alarm) once per failure streak, and a failing check never stops Publish.
- analyze re-grades a stored card with the current grader (analyst.regrade, no model call), writes it only when it
  differs, and returns it as changed so its page shows the new grade."""
from __future__ import annotations

import json
import logging

from test_handlers import _put, env  # noqa: F401  (fixture)
from test_store_contract import table as _table  # noqa: F401  (fixture used by env)

from radar import anomaly, publish, timeutil
from radar.model import Event

ROW = {"kind": "loss_changed", "level": "error", "event_id": "ev_00000000000000aa", "title": "t",
       "at": "2026-10-23T04:30:00Z", "actual": "$1M → $37M", "limit": "×10", "message": "m",
       "from": 1_000_000, "to": 37_000_000}


def _anomaly_lines(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records if '"event_anomaly"' in r.getMessage()]


def test_a_repeat_anomaly_is_kept_on_ops_and_logs_no_alarm_line(env, monkeypatch, caplog):  # noqa: F811
    h, s3 = env
    _put(s3, "raw/2026-10-23/2026-10-23T04:00:00Z/bleepingcomputer.jsonl", "x")
    real = h.pipeline.ingest

    def ingest(*a, **k):
        res = real(*a, **k)
        res.anomalies = [dict(ROW)]
        return res
    monkeypatch.setattr(h.pipeline, "ingest", ingest)
    caplog.set_level(logging.ERROR)
    h.process({})
    assert [r["count"] for r in _anomaly_lines(caplog)] == [1]          # a new shape: the alarm's line
    caplog.clear()
    h.process({})                                                         # the same event and kind, the same day
    assert _anomaly_lines(caplog) == []                                   # … no alarm line
    kept = anomaly.recent(h._store, timeutil.now())
    assert [r["event_id"] for r in kept] == [ROW["event_id"]] and kept[0]["repeats"] == 1   # still on #/ops


DEAD = {"source_id": "horizon3", "name": "Horizon3.ai", "kind": "dead", "since": "2026-12-04T19:29:00Z", "days": 17, "error": "HTTP 403"}


def _site(monkeypatch):
    import boto3
    monkeypatch.setenv("SITE_BUCKET", "site")
    monkeypatch.setenv("SITE_URL", "https://site")
    boto3.client("s3", region_name="ap-northeast-1").create_bucket(
        Bucket="site", CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"})


def test_publish_announces_a_dead_source_once_per_failure_streak(env, monkeypatch, caplog):  # noqa: F811
    h, _ = env
    _site(monkeypatch)
    at = "2026-10-23T02:00:00Z"
    h._store.put_event(Event(event_id="ev_0000000000000001", domain="vuln", title="x", first_seen=at,
                             last_updated=at, item_ids=[], keys=[], severity="P1"))
    monkeypatch.setattr(publish, "stalled_sources", lambda states, now: [dict(DEAD)])
    caplog.set_level(logging.ERROR)
    h.publish_site({"full": True})
    lines = [json.loads(r.getMessage()) for r in caplog.records if '"source_dead"' in r.getMessage()]
    assert [(x["station"], x["source"], x["days"]) for x in lines] == [("publish", "horizon3", 17)]
    caplog.clear()
    h.publish_site({"changed": []})
    assert not [r for r in caplog.records if '"source_dead"' in r.getMessage()]   # the next cycle: already told


def test_a_dead_check_that_fails_is_said_and_publish_goes_on(env, monkeypatch, caplog):  # noqa: F811
    h, _ = env
    _site(monkeypatch)

    def boom(*a, **k):
        raise RuntimeError("batch read refused")
    monkeypatch.setattr(publish, "announce_dead", boom)
    caplog.set_level(logging.WARNING)
    out = h.publish_site({"full": True})
    assert out is not None
    msgs = [r.getMessage() for r in caplog.records]
    assert any('"dead_check_unavailable"' in m and "batch read refused" in m for m in msgs)
    assert not any('"source_dead"' in m for m in msgs)


def _analyze_only(h, monkeypatch):
    """The brief loop alone: no model call, no side station of the Analyze run."""
    from radar import llm
    for name in ("_attack_paths", "_send_judge", "_cluster_judge", "_ghsa_alias"):
        monkeypatch.setattr(h, name, lambda *a, **k: [])
    for name in ("_daily_digest", "_retitle_shadow"):
        monkeypatch.setattr(h, name, lambda *a, **k: None)

    def no_model(*a, **k):
        raise AssertionError("re-grading must not call a model")
    monkeypatch.setattr(llm, "converse", no_model)


def test_a_current_card_is_regraded_without_a_model_call_and_written_only_when_it_differs(env, monkeypatch):  # noqa: F811
    from radar import analyst
    h, _ = env
    _analyze_only(h, monkeypatch)
    at = "2026-10-23T02:00:00Z"
    card = {"status": "partial", "reason": None, "facts": {"severity": "P0"}, "bluf": [{"text": "x", "cite": []}]}
    h._store.put_event(Event(event_id="ev_0000000000000002", domain="web3", title="x", first_seen=at,
                             last_updated=at, item_ids=[], keys=[], severity="P0", analysis=card))
    monkeypatch.setattr(analyst, "needs_rewrite", lambda *a, **k: None)          # current: no rewrite is due
    seen = []

    def regrade(a, ev):
        seen.append(ev)
        return {**a, "status": "ok"}
    monkeypatch.setattr(analyst, "regrade", regrade)
    out = h.analyze_events({"changed": []})
    assert out["changed"] == ["ev_0000000000000002"] and len(seen) == 1
    assert h._store.get_event("ev_0000000000000002").analysis["status"] == "ok"
    out = h.analyze_events({"changed": []})                                       # graded already: same card back
    assert out["changed"] == [] and len(seen) == 2
