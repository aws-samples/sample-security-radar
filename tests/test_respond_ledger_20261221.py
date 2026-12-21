"""Requirement pack at its cap (live 2026-12-21): Security Agent refused a new rule with "Adding 1 requirements would
exceed the limit of 30 per pack" and three events retried it every 5-minute cycle (7,303 warnings in 14 days, the
oldest waiting since 12-04) while 16 of the 30 rules had not been re-asserted for >= 2 days. A refusal is now a state
(retry once a day after the prune, or oldest-first when the station lists the pack), idle rules are released when the
pack is full, and none of it may start a paid scan."""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from test_handlers import env  # noqa: F401  (fixture)
from test_respond_station import FX, station  # noqa: F401  (fixtures)
from test_store_contract import table as _table  # noqa: F401  (fixture used by env)

from radar import continuum_aws as A
from radar import respond
from radar.limits import Limits

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / "tests" / "fixtures" / "events"
DEMO = ROOT / "integrations/continuum/targets"
# the refusal as a response row stored it live (EVENT#…/RESPONSE actions.requirement.detail, 12-21)
LIVE_REFUSAL = ("ServiceQuotaExceededException: An error occurred (ServiceQuotaExceededException) when calling the "
                "BatchCreateSecurityRequirements operation: Adding 1 requirements would exceed the limit of 30 per pack")
# the pack as ListSecurityRequirements listed it on 12-21 (30 radar rules) and the ledger's last re-assert day of each
LIVE_SEEN = {
    "radar-cve-2023-36844-cve-2023-36845": "2026-12-08", "radar-cve-2026-125812": "2026-12-08",
    "radar-cve-2020-17530": "2026-12-12", "radar-cve-2023-22621-cve-2023-22894": "2026-12-12",
    "radar-cve-2026-114432": "2026-12-12", "radar-cve-2026-141047": "2026-12-12",
    "radar-cve-2019-16759-cve-2020-17496": "2026-12-13", "radar-cve-2026-119977": "2026-12-13",
    "radar-cve-2026-87902": "2026-12-14", "radar-cve-2026-137330": "2026-12-15", "radar-ev-b75507fc2855e49a": "2026-12-15",
    "radar-cve-2017-5638": "2026-12-17", "radar-cve-2026-129481": "2026-12-18", "radar-ev-d6ef497f8e88148d": "2026-12-18",
    "radar-cve-2019-13358": "2026-12-19", "radar-cve-2026-144346": "2026-12-19",
    "radar-cve-2026-150630-cve-2026-150691": "2026-12-20",
    "radar-cve-2026-10961-cve-2026-109618-cve-2026-109619-cve-2026-11": "2026-12-21",
    "radar-cve-2026-114583-cve-2026-115557-cve-2026-1234-cve-2026-123": "2026-12-21",
    "radar-cve-2026-143945": "2026-12-21", "radar-cve-2026-150630-cve-2026-151070-cve-2026-151113": "2026-12-21",
    "radar-cve-2026-41940": "2026-12-21", "radar-cve-2026-60137-cve-2026-63030": "2026-12-21",
    "radar-cve-2026-83844-cve-2026-98432": "2026-12-21", "radar-ev-024bc638401bf7c6": "2026-12-21",
    "radar-ev-3152f9d57eef9483": "2026-12-21", "radar-ev-55950af7d237ceae": "2026-12-21",
    "radar-ev-c9a61aa07696e2ae": "2026-12-21", "radar-ev-e712e020278a5b34": "2026-12-21", "radar-cve-2026-151113": "2026-12-21"}
# the three refused events and when each was first refused (decisions.sa_requirement.at on their rows)
LIVE_WAITING = {"ev_ae1c7e19134306d0": "2026-12-04T21:09:57Z", "ev_83d61f9d43e86479": "2026-12-17T00:05:00Z",
                "ev_f28f48f623c38dbb": "2026-12-21T07:25:00Z"}


def _doc(name: str) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None]:
    d = json.loads((EVENTS / f"{name}.json").read_text())
    return d["event"], d["items"], d.get("analysis")


def _fleet() -> list[respond.Target]:
    def files(t: str) -> dict[str, str]:
        return {f"{t}/{p.relative_to(DEMO / t)}": p.read_text() for p in sorted((DEMO / t).rglob("*")) if p.is_file()}
    return [respond.Target(t, t, t, files(t)) for t in ("demo-shop", "node-gateway", "wp-storefront", "alps-vault")]


def _answer(op: respond.Op, refuse: bool) -> dict[str, Any]:
    if op.kind == "sync_requirement":
        return {"error": LIVE_REFUSAL} if refuse else {"ok": True}
    if op.kind.startswith("submit_finding"):
        return {"finding_id": f"f-{op.payload['uid'][-6:]}", "status": "SUBMITTED", "title": "t"}
    if op.kind.startswith("request_scan"):
        return {"scan_run_id": "s-1", "status": "BUILDING"}
    if op.kind.startswith("poll_continuum"):
        return {"findings": [], "issues": [], "issues_complete": False, "scan": {"status": "SUCCEEDED"}}
    return {"ok": True}


def _cycles(refuse: bool, pack: bool = False) -> tuple[list[str], list[str], dict[str, Any]]:
    """PHP2Shell (P0, located in demo-shop on S3) through cycles of 5 minutes from 07:25Z, then the next day 01:05Z.
    The scan clock is the station's: open until a scan is requested, then shut for 24 h. Returns (when each
    sync_requirement was sent, when each scan was requested, the last state)."""
    ev, items, an = _doc("php2shell")
    st: dict[str, Any] | None = None
    syncs, scans, last_scan = [], [], ""
    times = [f"2026-12-21T{h}Z" for h in ("07:25:00", "07:30:00", "07:35:00", "07:40:00", "12:00:00")] + \
            ["2026-12-22T00:05:00Z", "2026-12-22T01:05:00Z", "2026-12-22T01:10:00Z"]
    for now in times:
        names = set(LIVE_SEEN) if refuse else set()
        b = respond.Budget(6, last_scan == "" or now >= last_scan.replace("12-21", "12-22"), today=now[:10], now=now,
                           pack=respond.Pack.of(sorted(names), None) if pack else None, event_reviews=False)
        st, ops = respond.decide(ev, items, an, st, _fleet(), b)
        for op in ops:
            if op.kind == "sync_requirement":
                syncs.append(now)
            if op.kind.startswith("request_scan"):
                scans.append(now)
                last_scan = now
            st = respond.apply(st, op, _answer(op, refuse), now)
    assert st is not None
    return syncs, scans, st


def test_the_live_refusal_is_read_as_a_full_pack():
    assert respond.pack_full(LIVE_REFUSAL) == 30
    assert respond.pack_full("ServiceQuotaExceededException: quota") == Limits.SA_PACK_MAX_REQUIREMENTS
    assert respond.pack_full("ThrottlingException: Rate exceeded") is None and respond.pack_full(None) is None


def test_a_refused_event_retries_once_a_day_after_the_prune_and_never_every_cycle():
    syncs, _scans, st = _cycles(refuse=True)
    # one refusal, then nothing until the day's retry hour (the prune ran in the first cycle after 00:00Z)
    assert syncs == ["2026-12-21T07:25:00Z", "2026-12-22T01:05:00Z"]
    w = st["requirement_wait"]
    assert w["since"] == "2026-12-21T07:25:00Z" and w["attempts"] == 2 and w["limit"] == 30
    assert w["retry_at"] == "2026-12-23T01:00:00Z"
    row = st["decisions"]["sa_requirement"]
    assert row["outcome"] == "fire" and row["result"] == "error" and row["error"].startswith("pack_full:")
    assert "2026-12-23T01:00" in row["error"] and st["actions"]["requirement"]["status"] == "failed"


def test_a_refusal_before_the_retry_hour_retries_the_same_day():
    assert respond.next_requirement_retry("2026-12-22T00:05:00Z") == "2026-12-22T01:00:00Z"
    assert respond.next_requirement_retry("2026-12-22T01:00:00Z") == "2026-12-23T01:00:00Z"


def test_a_full_pack_starts_no_scan_the_same_state_would_not_have_started():
    """Paid scans (about $10 a hit, issueBudget = 1): the scan sequence is the same whether the pack takes the rule or
    refuses it, with or without the station listing the pack."""
    _, ok_scans, _ = _cycles(refuse=False)
    _, full_scans, _ = _cycles(refuse=True)
    _, listed_scans, _ = _cycles(refuse=True, pack=True)
    assert ok_scans and full_scans == ok_scans and listed_scans == ok_scans


def test_the_rule_written_at_last_clears_the_wait():
    ev, items, an = _doc("php2shell")
    st, ops = respond.decide(ev, items, an, None, _fleet(), respond.Budget(6, False, today="2026-12-21",
                                                                           now="2026-12-21T07:25:00Z"))
    sync = next(o for o in ops if o.kind == "sync_requirement")
    st = respond.apply(st, sync, {"error": LIVE_REFUSAL}, "2026-12-21T07:25:00Z")
    assert st["requirement_wait"]
    st = respond.apply(st, sync, {"ok": True}, "2026-12-22T01:05:00Z")
    assert "requirement_wait" not in st and st["requirement"]["synced_day"] == "2026-12-22"


def test_an_event_that_cools_down_leaves_the_queue():
    ev, items, an = _doc("php2shell")
    st, ops = respond.decide(ev, items, an, None, _fleet(), respond.Budget(6, False, today="2026-12-21",
                                                                           now="2026-12-21T07:25:00Z"))
    st = respond.apply(st, next(o for o in ops if o.kind == "sync_requirement"), {"error": LIVE_REFUSAL},
                       "2026-12-21T07:25:00Z")
    cooled = {**ev, "severity": "P1", "exploitation": "reported"}
    st2, _ = respond.decide(cooled, items, an, st, _fleet(), respond.Budget(6, False, today="2026-12-21",
                                                                            now="2026-12-21T08:00:00Z"))
    assert "requirement_wait" not in st2


# ---------------------------------------------------------------- the station lists the pack (Budget.pack)

def _waiter(eid: str, since: str) -> tuple[dict[str, Any], list[dict[str, Any]], Any, dict[str, Any]]:
    """PHP2Shell under another event id, refused at `since` (its stored state, as apply left it)."""
    ev, items, an = _doc("php2shell")
    ev = {**ev, "event_id": eid}
    st, ops = respond.decide(ev, items, an, None, _fleet(), respond.Budget(6, False, today=since[:10], now=since))
    st = respond.apply(st, next(o for o in ops if o.kind == "sync_requirement"), {"error": LIVE_REFUSAL}, since)
    return ev, items, an, st


def test_a_freed_slot_goes_to_the_oldest_waiter_whichever_is_evaluated_first():
    names = sorted(LIVE_SEEN)[:28]                       # the prune freed two of the 30
    status = {"waiting": [{"event_id": e, "since": s, "seen_at": "2026-12-22T00:55:00Z"} for e, s in LIVE_WAITING.items()]}
    pack = respond.Pack.of(names, status)
    now = "2026-12-22T01:05:00Z"
    sent, states = {}, []
    for eid in ("ev_f28f48f623c38dbb", "ev_83d61f9d43e86479", "ev_ae1c7e19134306d0"):   # youngest evaluated first
        ev, items, an, st = _waiter(eid, LIVE_WAITING[eid])
        st, ops = respond.decide(ev, items, an, st, _fleet(), respond.Budget(6, False, today=now[:10], now=now, pack=pack))
        sent[eid] = [o for o in ops if o.kind == "sync_requirement"]
        for op in sent[eid]:
            st = respond.apply(st, op, {"ok": True}, now)
        states.append((eid, st))
    assert not sent["ev_f28f48f623c38dbb"] and sent["ev_83d61f9d43e86479"] and sent["ev_ae1c7e19134306d0"]
    row = pack.status(states, now)
    assert row["status"] == "full" and row["used"] == 30 and [w["event_id"] for w in row["waiting"]] == ["ev_f28f48f623c38dbb"]
    assert "已满（30/30）" in row["line"] and "ev_f28f48f623c38dbb" in row["line"]


def test_a_rule_already_in_the_pack_is_re_asserted_even_when_the_pack_is_full():
    ev, items, an, st = _waiter("ev_ae1c7e19134306d0", LIVE_WAITING["ev_ae1c7e19134306d0"])
    name = respond.requirement_name(ev)
    pack = respond.Pack.of([*sorted(LIVE_SEEN)[:29], name], None)       # full, and its rule is one of the 30
    _, ops = respond.decide(ev, items, an, st, _fleet(), respond.Budget(6, False, today="2026-12-21",
                                                                        now="2026-12-21T09:00:00Z", pack=pack))
    assert [o for o in ops if o.kind == "sync_requirement"]


def test_a_waiter_not_evaluated_for_a_day_leaves_the_status_row():
    status = {"waiting": [{"event_id": "ev_ae1c7e19134306d0", "since": "2026-12-04T21:09:57Z", "seen_at": "2026-12-20T10:00:00Z"},
                          {"event_id": "ev_83d61f9d43e86479", "since": "2026-12-17T00:05:00Z", "seen_at": "2026-12-21T09:00:00Z"}]}
    row = respond.Pack.of(sorted(LIVE_SEEN), status).status([], "2026-12-21T12:00:00Z")
    assert [w["event_id"] for w in row["waiting"]] == ["ev_83d61f9d43e86479"]


# ---------------------------------------------------------------- slots are freed (prune_plan under pressure)

def test_the_live_pack_releases_its_oldest_idle_rules_and_no_active_one():
    today = "2026-12-21"
    idle = [n for n, d in LIVE_SEEN.items() if d <= "2026-12-19"]
    assert len(LIVE_SEEN) == 30 and len(idle) == 16                  # what the 12-21 sweep counted
    gone, kept = respond.prune_plan(sorted(LIVE_SEEN), LIVE_SEEN, today, Limits.REQUIREMENT_TTL_DAYS)
    assert gone == sorted(["radar-cve-2023-36844-cve-2023-36845", "radar-cve-2026-125812", "radar-cve-2020-17530",
                           "radar-cve-2023-22621-cve-2023-22894", "radar-cve-2026-114432"])   # oldest first, 5 freed
    assert all(LIVE_SEEN[n] <= "2026-12-19" for n in gone) and len(kept) == 25
    more, _ = respond.prune_plan(sorted(LIVE_SEEN), LIVE_SEEN, today, Limits.REQUIREMENT_TTL_DAYS, want_free=20)
    assert len(more) == 16 and set(more) == set(idle)                  # never a rule re-asserted in the last 2 days


def test_a_pack_with_room_keeps_its_idle_rules_for_their_full_ttl():
    names = sorted(LIVE_SEEN)[:20]
    gone, _ = respond.prune_plan(names, LIVE_SEEN, "2026-12-21", Limits.REQUIREMENT_TTL_DAYS)
    assert gone == []


def test_the_station_lists_the_pack_once_with_the_last_queue(monkeypatch):
    monkeypatch.setattr(A, "requirement_names", lambda: sorted(LIVE_SEEN))
    p = A.requirement_pack({"waiting": [{"event_id": "ev_ae1c7e19134306d0", "since": "2026-12-04T21:09:57Z"}]})
    assert p.free() == 0 and list(p.waiting) == ["ev_ae1c7e19134306d0"]


# ---------------------------------------------------------------- the station as deployed (handlers unchanged)

@pytest.mark.parametrize("refuse", [False, True])
def test_the_station_sends_one_refused_create_and_the_same_scans(station, refuse, monkeypatch):  # noqa: F811
    """handlers.respond_events with the live refusal: the create is tried once, not every cycle, and the scan
    requests are exactly those of a pack that accepts the rule."""
    h, fake, clock = station
    real = fake.execute

    def execute(op: respond.Op, *a: Any) -> dict[str, Any]:
        if op.kind == "sync_requirement" and refuse:
            fake.ops.append((op.kind, op.target_id))
            return {"error": LIVE_REFUSAL}
        return real(op, *a)
    monkeypatch.setattr(A, "execute", execute)
    for _ in range(4):
        h.respond_events({"changed": []})
        clock["now"] += timedelta(minutes=10)
    syncs = [o for o in fake.ops if o[0] == "sync_requirement"]
    scans = [o for o in fake.ops if o[0].startswith("request_scan")]
    assert len(syncs) == 1
    assert scans == [("request_scan_gh", None)]
    eid = json.loads(FX.read_text())["event"]["event_id"]
    st = h._store.get_response(eid)
    assert bool(st.get("requirement_wait")) == refuse
