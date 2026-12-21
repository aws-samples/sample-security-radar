"""Decision 2026-12-21, the station side: why a P0 is P0 in plain words, one notice per story in a burst, a deleted
notice never comes back under another id, and the P0 ledger forgets its oldest sends first."""
from __future__ import annotations

from test_notice_gate_20261221 import NOW, RUN, SITE, SUB, errors, theft, world

from radar import notify, notify_station, removals
from radar.limits import Limits

FIRST = "2026-12-15T08:00:00Z"
P0_RULE = [{"at": RUN, "kind": "severity_change", "from": "P1", "to": "P0", "item_id": None}]


# ---------------------------------------------------------------- the P0 path, said when the pipeline exposes it

def test_a_rule_path_is_the_reason_instead_of_rule_change():
    assert notify.why_now(P0_RULE, FIRST) == "首报 6 天后升为 P0：判定规则更新后重判"          # field absent: as before
    got = notify.why_now(P0_RULE, FIRST, "host_root_escape", "vuln")
    assert got == "首报 6 天后升为 P0：内核 / 容器 / 虚拟化层可提权或逃逸，已有公开利用"
    two = notify.why_now(P0_RULE, FIRST, "critical_reporters", "vuln")
    assert two == f"首报 6 天后升为 P0：严重漏洞，已有 {Limits.P0_PATH_A_REPORTERS} 个以上独立来源报道"
    # what changed comes first; a rule path says why that change is a P0
    poc = [{"at": RUN, "kind": "exploitation_change", "from": "none", "to": "poc", "item_id": "it_p"},
           {"at": RUN, "kind": "severity_change", "from": "P2", "to": "P0", "item_id": "it_p"}]
    assert notify.why_now(poc, FIRST, "cloud_code_exec", "vuln") == "首报 6 天后升为 P0：新出现公开 PoC；云组件代码执行漏洞，已有公开利用"
    assert notify.why_now(poc, FIRST, "exploited_confirmed", "vuln") == "首报 6 天后升为 P0：新出现公开 PoC"
    # an unknown code says nothing internal, and no label carries a grading word
    assert notify.why_now(P0_RULE, FIRST, "path_c_T1", "vuln").endswith("判定规则更新后重判")
    for label in notify.P0_PATHS.values():
        assert not any(w in label for w in ("path", "V2", "V3", "T1", "T2", "level", "路径"))


def test_a_theft_says_its_corroboration_not_exploited():
    """Live 12-21: 「已证实被利用、损失金额更新」 on a theft — a web3 event's exploitation only mirrors its level."""
    tl = [{"at": RUN, "kind": "level_change", "from": "V1", "to": "V2", "item_id": "it_a"},
          {"at": RUN, "kind": "exploitation_change", "from": "reported", "to": "confirmed", "item_id": "it_a"},
          {"at": RUN, "kind": "severity_change", "from": "P1", "to": "P0", "item_id": "it_a"}]
    assert notify.why_now(tl, FIRST, None, "web3") == "首报 6 天后升为 P0：获得多方互证"
    assert notify.why_now(tl, FIRST, None, "vuln") == "首报 6 天后升为 P0：已证实被利用、获得多方互证"


def test_the_view_carries_the_path_and_the_notice_shows_it(monkeypatch):
    from radar import publish
    store, sent, senders = world()
    e = theft("ev_00000000000000a1", FIRST, ("Kava",))
    e.timeline = [*e.timeline, {"at": "2026-12-16T09:00:00Z", "kind": "severity_change", "from": "P1", "to": "P0", "item_id": None}]
    store.put_event(e)
    orig = publish._summary
    monkeypatch.setattr(publish, "_summary", lambda ev, extra=None: {**orig(ev, extra), "p0_path": "web3_loss"})
    (v,) = notify_station.views(store, NOW)[0]
    assert v["p0_path"] == "web3_loss" and v["why_now"] == "首报 25 小时后升为 P0：损失金额达到 P0 线，且多方互证"
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert "⏫ 首报 25 小时后升为 P0：损失金额达到 P0 线，且多方互证" in sent[0][3]
    # a row published before the field: no path, the notice as before
    assert notify.view({"event_id": "ev_0000000000000001", "title": "t", "severity": "P0", "domain": "web3"}, False)["p0_path"] is None


# ---------------------------------------------------------------- a burst, and the cap

def test_a_burst_of_thefts_of_one_victim_in_one_cycle_is_one_notice():
    store, sent, senders = world()
    for n in range(4):
        store.put_event(theft(f"ev_00000000000000b{n}", f"2026-12-21T0{n + 1}:00:00Z", ("Acme Exchange",)))
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert [e for _, e, _, _ in sent] == ["ev_00000000000000b0"]
    assert sorted(b["event_id"] for b in st["blocked"]) == [f"ev_00000000000000b{n}" for n in (1, 2, 3)]
    assert all(errors(st, f"ev_00000000000000b{n}") == ["duplicate_p0"] for n in (1, 2, 3))


def test_the_cap_holds_the_rest_for_the_next_cycle():
    store, sent, senders = world()
    for n in range(Limits.NOTIFY_MAX_PER_CYCLE + 2):
        store.put_event(theft(f"ev_0000000000000c{n:02d}", "2026-12-21T06:00:00Z", (f"Victim{n:02d}",)))
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert len(sent) == Limits.NOTIFY_MAX_PER_CYCLE and st["subscriptions"]["w3-p0"]["stopped"] == "cap"
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert len(sent) == Limits.NOTIFY_MAX_PER_CYCLE + 2 and len({e for _, e, _, _ in sent}) == len(sent)


# ---------------------------------------------------------------- a deleted notice stays deleted

def _sent_then_deleted(store, senders, eid, entities):
    store.put_event(theft(eid, "2026-12-10T06:00:00Z", entities))
    notify_station.run(store, SUB, notify_station.timeutil.parse("2026-12-10T07:00:00Z"), SITE, senders)
    k = notify_station.state_key(eid, "w3-p0")
    store.put_source_state(k, {**store.get_source_state(k), "gone": True})


def test_a_deleted_notice_is_not_posted_again_when_its_story_is_merged_into_another_id():
    store, sent, senders = world()
    _sent_then_deleted(store, senders, "ev_00000000000000d0", ())       # a theft whose event named no victim
    assert len(sent) == 1
    store.put_event(theft("ev_00000000000000d1", "2026-12-21T06:00:00Z", ()))
    store.delete_event("ev_00000000000000d0")
    removals.record(store, [("ev_00000000000000d0", "2026-12", "ev_00000000000000d1")], "2026-12-21T08:00:00Z")
    notify_station.run(store, SUB, NOW, SITE, senders)
    notify_station.run(store, SUB, NOW, SITE, senders)
    assert len(sent) == 1                                     # no correction under the deleted one, no new P0
    surv = store.get_source_state(notify_station.state_key("ev_00000000000000d1", "w3-p0"))
    assert "p0" in surv["keys"] and surv["gone"] is True and not surv.get("thread")


def test_a_deleted_notice_is_not_posted_again_when_a_repair_moves_its_reports_to_a_new_event():
    store, sent, senders = world()
    _sent_then_deleted(store, senders, "ev_00000000000000d2", ("Acme Exchange",))
    moved = theft("ev_00000000000000d3", "2026-12-10T06:00:00Z", ("Acme Exchange",))
    moved.timeline = [{"at": RUN, "kind": "created", "from": None, "to": "V2", "item_id": "it_m"},
                      {"at": RUN, "kind": "repaired", "from": None, "to": "V2", "item_id": "it_m"}]
    moved.escalated_at = "2026-12-21T06:00:00Z"
    store.put_event(moved)
    st = notify_station.run(store, SUB, NOW, SITE, senders)
    assert len(sent) == 1 and errors(st, "ev_00000000000000d3") == ["duplicate_p0", "old_story_not_new"]


def test_a_backfill_marker_keeps_the_survivor_quiet_and_gets_no_correction():
    """A row with `p0` but no thread and no sent_at (live: 「rule change backfill, not pushed」) was never seen by the
    subscriber: no 「更正：已并入」 may be the first message it gets about the story."""
    cfg = {**SUB, "subscriptions": [{**SUB["subscriptions"][0], "filters": {"severity": ["P0"]}}]}
    store, sent, senders = world(cfg)
    store.put_source_state(notify_station.state_key("ev_00000000000000e5", "w3-p0"),
                           {"keys": ["p0"], "thread": None, "held": "rule change backfill, not pushed"})
    store.put_event(theft("ev_00000000000000e6", "2026-12-21T06:00:00Z", ("Other",)))
    removals.record(store, [("ev_00000000000000e5", "2026-12", "ev_00000000000000e6")], "2026-12-21T08:00:00Z")
    notify_station.run(store, cfg, NOW, SITE, senders)
    assert sent == []
    assert "p0" in store.get_source_state(notify_station.state_key("ev_00000000000000e6", "w3-p0"))["keys"]


# ---------------------------------------------------------------- the ledger: bounded, oldest forgotten first

def test_at_the_cap_the_oldest_send_is_forgotten_not_a_recent_one():
    rows = [{"e": f"ev_{n:016x}", "at": f"2026-11-{1 + n % 28:02d}T00:00:{n % 60:02d}Z", "cves": [], "names": []}
            for n in range(Limits.NOTIFY_P0_LEDGER_MAX)]
    recent = {"e": "ev_recent", "at": "2026-12-20T00:00:00Z", "cves": [], "names": []}
    new = {"e": "ev_new", "at": "2026-12-21T00:00:00Z", "cves": [], "names": []}
    out = notify.ledger_add([recent, *rows[1:]], new)
    assert len(out) == Limits.NOTIFY_P0_LEDGER_MAX and out[-2:] == [recent, new]
    assert min(rows[1:], key=lambda r: r["at"]) not in out


def test_the_ledger_row_stays_under_the_state_row_limit():
    big = [{"e": f"ev_{n:016x}", "at": f"2026-12-01T00:{n // 60 % 60:02d}:{n % 60:02d}Z", "cves": [f"CVE-2026-{n:05d}"] * 20,
            "names": ["x" * 40] * 20} for n in range(Limits.NOTIFY_P0_LEDGER_MAX)]
    out = notify.ledger_add(big, {**big[0], "e": "ev_new", "at": "2026-12-21T00:00:00Z"})
    import json
    assert len(json.dumps({"rows": out}).encode()) <= Limits.NOTIFY_STATE_ROW_MAX_BYTES and out[-1]["e"] == "ev_new"
