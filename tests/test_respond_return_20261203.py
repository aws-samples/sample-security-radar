"""Live 2026-12-03: PHP2Shell (ev_9d36…) had been merged into a React RSC event (first reports 320 days apart, before
the 180-day rule). Replayed today they split and PHP2Shell gets its id back, but the React event keeps its id: the
removal rule (respond_dest) never fires, and PHP2Shell's job records — Continuum findings, PRs #25/#26, a Security Agent
review — would stay on the React page. The repair now names such states and refuses to write until told where they go."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from radar.model import Event

ROOT = Path(__file__).resolve().parents[1]


def _rw():
    sys.path.insert(0, str(ROOT / "scripts"))
    import recluster_web3
    return recluster_web3


def _ev(eid):
    return Event(event_id=eid, domain="vuln", title=eid, first_seen="2026-10-21T00:00:00Z",
                 last_updated="2026-12-02T00:00:00Z", item_ids=[], keys=[])


def test_a_kept_event_holding_a_recreated_events_state_is_named():
    rw = _rw()
    new = {"ev_react": _ev("ev_react"), "ev_php": _ev("ev_php")}
    states = {"ev_react": {"merged_from": ["ev_php"], "delivered_prs": {"h": "pr/25"}}}
    assert rw.respond_returns(new, states) == {"ev_react": ["ev_php"]}
    # absorbed event not re-created (a real merge that stands): nothing to decide
    assert rw.respond_returns({"ev_react": _ev("ev_react")}, states) == {}
    # its own id in merged_from (a replay re-created the survivor itself) is no return
    assert rw.respond_returns(new, {"ev_react": {"merged_from": ["ev_react"]}}) == {}
    assert rw.respond_returns(new, {"ev_react": None}) == {}


def test_every_return_needs_a_decision_and_a_move_must_name_a_recreated_id():
    rw = _rw()
    returns = {"ev_react": ["ev_php"]}
    assert rw.respond_decisions([], [], returns) == ({}, ["ev_react"])                 # undecided ⇒ the script writes nothing
    assert rw.respond_decisions(["ev_react=ev_php"], [], returns) == ({"ev_react": "ev_php"}, [])
    assert rw.respond_decisions([], ["ev_react"], returns) == ({}, [])
    with pytest.raises(SystemExit):
        rw.respond_decisions(["ev_react=ev_other"], [], returns)                   # not where the state came from
    with pytest.raises(SystemExit):
        rw.respond_decisions(["ev_x=ev_php"], [], returns)


def test_moving_back_rekeys_findings_to_the_destination():
    """merge_states is the move: findings get the uid the destination computes for the same location (else the next
    cycle sees them as gone and pays for a new scan)."""
    from radar import respond
    loc = {"file": "demo-shop/Dockerfile", "line": 1, "found_version": "8.3.30"}
    src = {"targets": {"demo-shop": {"locations": [loc]}},
           "s3": {"findings": {respond.finding_uid({"event_id": "ev_react"}, loc): {"target_id": "demo-shop", "file": loc["file"], "line": 1}}},
           "merged_from": ["ev_php"]}
    out = respond.merge_states("ev_php", None, "ev_react", src)
    assert list(out["s3"]["findings"]) == [respond.finding_uid({"event_id": "ev_php"}, loc)]


def _evn(eid, n):
    e = _ev(eid)
    e.item_ids = [f"{eid}_{i}" for i in range(n)]
    return e


def test_the_audit_tells_a_split_from_a_reseed():
    """12-03 survey of 372 events: 41 changed under a lone replay, but a third only came back under a new id with the
    same reports (Chainflip 80 → 80) — repairing those would break links and notify threads for nothing."""
    rw = _rw()
    was = _evn("ev_react", 180)
    assert rw.split_kind(was, {"ev_react": _evn("ev_react", 34), "ev_php": _evn("ev_php", 145)}) == "split"
    assert rw.split_kind(was, {"ev_new": _evn("ev_new", 180)}) == "reseed"
    assert rw.split_kind(was, {"ev_react": _evn("ev_react", 178), "ev_x": _evn("ev_x", 2)}) == "same"   # a stray is no story
    assert rw.split_kind(was, {"ev_react": _evn("ev_react", 3), "ev_x": _evn("ev_x", 3)}) == "split"     # the floor is inclusive


def test_a_split_keeps_the_old_id_with_the_story_its_page_was_about():
    """12-03 dry runs: CyberConnect (a Lark P0 thread) was seeded by a merged-in OpenJDK report — its id would have been
    removed; Gonka AI's id stayed on a 6-report Abraxas story; React RSC keeps its id with 34 of 180 reports (its title)."""
    rw = _rw()

    def ev(eid, ids, title="t", first="2026-11-20T00:00:00Z"):
        e = _ev(eid)
        e.item_ids, e.title, e.first_seen = list(ids), title, first
        return e

    r = [f"r{i}" for i in range(180)]
    # CyberConnect: the id was not in the replay — it goes to the part holding most of its reports
    new = {"ev_new_cc": ev("ev_new_cc", r[19:69]), "ev_jdk": ev("ev_jdk", r[:19], first="2026-11-18T00:00:00Z")}
    assert rw.keep_ids({"ev_cc": ev("ev_cc", r[:72], "CyberConnect")}, new) == [("ev_new_cc", "ev_cc")]
    assert set(new) == {"ev_cc", "ev_jdk"} and new["ev_cc"].event_id == "ev_cc" and len(new["ev_cc"].item_ids) == 50
    # Gonka: the seed gave the id to the small part; the titled part takes it and the two swap
    new = {"ev_g": ev("ev_g", r[:6], "Abraxas"), "ev_fec": ev("ev_fec", r[6:40], "Gonka")}
    assert rw.keep_ids({"ev_g": ev("ev_g", r[:40], "Gonka")}, new) == [("ev_fec", "ev_g"), ("ev_g", "ev_fec")]
    assert new["ev_g"].title == "Gonka" and new["ev_fec"].title == "Abraxas"
    assert all(k == e.event_id for k, e in new.items())
    # React: the titled part already holds the id, though it is the smaller one — nothing renamed
    new = {"ev_react": ev("ev_react", r[:34], "React"), "ev_php": ev("ev_php", r[34:], "PHP2Shell")}
    assert rw.keep_ids({"ev_react": ev("ev_react", r, "React")}, new) == []
    # no titled part: most reports, a tie to the earlier first report
    new = {"ev_a": ev("ev_a", ["r0"]), "ev_b": ev("ev_b", ["r1"], first="2026-01-01T00:00:00Z")}
    assert rw.keep_ids({"ev_x": ev("ev_x", ["r0", "r1"], "gone")}, new) == [("ev_b", "ev_x")]
    # another repaired event's id is never taken
    other = ev("ev_other", ["r0"])
    assert rw.keep_ids({"ev_x": ev("ev_x", ["r0"], "x"), "ev_other": other}, {"ev_other": other}) == []


def test_a_repair_queues_its_pages_without_dropping_a_deferred_runs():
    from radar import publish
    from radar.store import MemoryStore
    rw, s = _rw(), MemoryStore()
    s.put_source_state(publish.PENDING_KEY, {"ids": ["ev_deferred"], "at": "2026-12-03T00:00:00Z"})
    rw.queue_pages(s, ["ev_gonka", "ev_abraxas"], "2026-12-03T14:00:00Z")
    assert s.get_source_state(publish.PENDING_KEY)["ids"] == ["ev_abraxas", "ev_deferred", "ev_gonka"]
