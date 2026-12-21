"""Integration v1.6.75: a P0 the send gate HOLDS (notify.HOLD_CODES) reads on its event page as held, with the rule —
not as the per-cycle cap 「每订阅每轮 ≤ N 条」 (live 12-21: a held P0 read "cap" on its page). notify_station writes
`events[eid].held_by = {subscription: [codes]}`; decisions._notify_row reads it."""
from __future__ import annotations

from datetime import UTC, datetime

from radar import decisions, notify

NOW = datetime(2026, 12, 21, 9, 0, tzinfo=UTC)
EV = {"event_id": "ev_f28f48f623c38dbb", "severity": "P0", "last_updated": "2026-12-21T07:20:10Z"}


def _status(row: dict) -> dict:
    return {"status": "ok", "at": "2026-12-21T08:55:00Z", "subscriptions": {"a": {"status": "ok"}, "b": {"status": "ok"}},
            "events": {EV["event_id"]: {"matched": 2, "has_message": True, "failed": 0, **row}}}


def test_a_held_p0_says_it_is_held_and_by_which_rule_not_the_cap():
    row = decisions._notify_row(EV, _status({"pending": 2, "held_by": {"a": ["old_story_not_new"],
                                                                      "b": ["first_report_day_only", "old_story_not_new"]}}), NOW)
    assert row["gate"] == "B_NOTIFY_PENDING" and row["outcome"] == "blocked"
    assert "暂扣" in row["reason"] and "首报只给日期" in row["reason"] and "旧事件" in row["reason"]
    assert "2 个订阅" in row["reason"] and "每轮" not in row["reason"]
    assert "a:" not in row["reason"] and "b:" not in row["reason"]          # subscription ids stay off the public page


def test_a_p0_pending_for_the_cap_still_says_the_cap():
    row = decisions._notify_row(EV, _status({"pending": 1}), NOW)
    assert row["gate"] == "B_NOTIFY_PENDING" and "每订阅每轮" in row["reason"]


def test_every_hold_code_has_its_page_text():
    assert set(decisions.HOLD_TEXT) == set(notify.HOLD_CODES)
