"""The station lists the requirement pack once a cycle (handlers.respond_events → continuum_aws.requirement_pack →
respond.Budget.pack): a full pack sends no create, the ledger's status row says it is full and who waits, and the
event gets its slot as soon as the pack has one. Same moto station as test_respond_station."""
from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from test_handlers import env  # noqa: F401  (fixture)
from test_respond_ledger_20261221 import LIVE_REFUSAL, LIVE_SEEN
from test_respond_station import FX, station  # noqa: F401  (fixtures)
from test_store_contract import table as _table  # noqa: F401  (fixture used by env)

from radar import continuum_aws as A
from radar import respond


def test_a_full_pack_is_a_status_row_and_the_slot_goes_out_when_one_frees(station, monkeypatch):  # noqa: F811
    h, fake, clock = station
    fake.pack = sorted(LIVE_SEEN)                                   # 30 of 30, as listed live on 12-21
    real = fake.execute

    def execute(op: respond.Op, *a: Any) -> dict[str, Any]:
        if op.kind == "sync_requirement" and len(fake.pack) >= 30:
            fake.ops.append((op.kind, op.target_id))
            return {"error": LIVE_REFUSAL}
        return real(op, *a)
    monkeypatch.setattr(A, "execute", execute)
    eid = json.loads(FX.read_text())["event"]["event_id"]
    for _ in range(3):
        h.respond_events({"changed": []})
        clock["now"] += timedelta(minutes=10)
    assert len([o for o in fake.ops if o[0] == "sync_requirement"]) == 1      # one refused create, then a state
    row = h._store.get_source_state(h.CONTINUUM_KEY)["requirement_pack"]
    assert row["status"] == "full" and [w["event_id"] for w in row["waiting"]] == [eid] and eid in row["line"]
    fake.pack = fake.pack[:29]                                      # a slot frees (the prune, or by hand) …
    h.respond_events({"changed": []})
    assert len([o for o in fake.ops if o[0] == "sync_requirement"]) == 1      # … but the refusal waits for its retry_at
    clock["now"] = clock["now"].replace(hour=1, minute=5) + timedelta(days=1)  # the next day, after the prune
    h.respond_events({"changed": []})
    assert len([o for o in fake.ops if o[0] == "sync_requirement"]) == 2
    assert "requirement_wait" not in h._store.get_response(eid)
    assert h._store.get_source_state(h.CONTINUUM_KEY)["requirement_pack"]["waiting"] == []
