"""A late P0 says why it is pushed now (notify.why_now). Live 2026-12-08 review of 113 pushes in 21 days: the median story
was 39 h old when pushed; 71 late ones went out when a PoC repository appeared on sploitus days or weeks after the CVE,
and the notice said only 「首报 <date>」 — readers took it for a stale alert."""
from __future__ import annotations

from radar import notify
from radar.limits import Limits


def tl(*rows):
    return [{"at": at, "kind": k, "from": None, "to": to, "item_id": None} for at, k, to in rows]


def test_a_p0_days_after_its_first_report_says_what_changed():
    t = tl(("2026-11-20T10:00:00Z", "created", "V3"), ("2026-12-02T03:04:00Z", "item_added", None),
           ("2026-12-02T03:04:00Z", "exploitation_change", "poc"), ("2026-12-02T03:05:00Z", "severity_change", "P0"))
    assert notify.why_now(t, "2026-11-20T10:00:00Z") == "首报 12 天后升为 P0：新出现公开 PoC"


def test_hours_two_reasons_and_a_default():
    t = tl(("2026-12-01T10:00:00Z", "exploitation_change", "confirmed"), ("2026-12-01T10:00:00Z", "level_change", "V3"),
           ("2026-12-01T10:00:00Z", "severity_change", "P0"))
    assert notify.why_now(t, "2026-11-30T08:00:00Z") == "首报 26 小时后升为 P0：已证实被利用、获得厂商 / 机构确认"
    # a report came in that run and changed nothing else: a new independent report moved it
    p0 = tl(("2026-12-02T08:00:00Z", "item_added", None), ("2026-12-02T08:00:00Z", "severity_change", "P0"))
    assert notify.why_now(p0, "2026-11-30T08:00:00Z") == "首报 2 天后升为 P0：新增独立报道"
    # nothing came in at all: the same reports judged again under a new rule (11 events at the v1.6.6 deploy)
    rule = tl(("2026-11-20T17:53:00Z", "severity_change", "P0"))
    assert notify.why_now(rule, "2026-11-18T17:00:00Z") == "首报 2 天后升为 P0：判定规则更新后重判"
    # a change two hours before the P0 is not its reason
    old = tl(("2026-12-02T06:00:00Z", "exploitation_change", "poc"), ("2026-12-02T08:00:00Z", "severity_change", "P0"))
    assert notify.why_now(old, "2026-11-30T08:00:00Z").endswith("判定规则更新后重判")


def test_a_prompt_p0_has_no_line_and_the_notice_shows_it_when_late():
    assert Limits.NOTIFY_LATE_P0_HOURS == 24
    assert notify.why_now(tl(("2026-12-02T07:59:00Z", "severity_change", "P0")), "2026-12-01T08:00:00Z") is None   # < 24 h
    assert notify.why_now(tl(("2026-12-02T07:59:00Z", "severity_change", "P0")), None) is None
    assert notify.why_now([], "2026-11-01T08:00:00Z") is None                       # never P0: nothing to explain
    v = {"domain": "vuln", "title": "CVE-2026-1 flaw", "first_seen": "2026-11-20T10:00:00Z", "why_now": "首报 12 天后升为 P0：新出现公开 PoC"}
    assert "⏫ 首报 12 天后升为 P0：新出现公开 PoC" in notify.p0_parts(v, "https://x/#/events/e")["first"]
    assert "⏫" not in notify.p0_parts({**v, "why_now": None}, "https://x/#/events/e")["first"]


def test_the_station_view_carries_why_now():
    from datetime import UTC, datetime

    from radar import notify_station, timeutil
    from radar.model import Event
    from radar.store import MemoryStore
    now = datetime(2026, 12, 2, 4, tzinfo=UTC)
    s = MemoryStore()
    s.put_event(Event(event_id="ev_0000000000000001", domain="vuln", title="CVE-2026-1 Example RCE", first_seen="2026-11-20T10:00:00Z",
                      last_updated=timeutil.iso(now), item_ids=[], keys=[], severity="P0", escalated_at="2026-12-02T01:00:00Z",
                      timeline=tl(("2026-12-02T03:04:00Z", "exploitation_change", "poc"), ("2026-12-02T03:05:00Z", "severity_change", "P0"))))
    vs, _ = notify_station.views(s, now)
    assert vs and vs[0]["why_now"] == "首报 12 天后升为 P0：新出现公开 PoC"


def test_the_live_shape_reads_the_reason_at_the_radars_time():
    """Algernon CVE-2026-68548, live: escalated_at 02:07 (the PoC's publication) but the P0 entered the timeline at 04:49,
    with the PoC item and none→poc in the same run; an earlier P0 → P1 → P0 must take the last P0."""
    t = tl(("2026-11-12T19:50:28Z", "created", "V3"), ("2026-11-26T20:34:50Z", "level_change", "V4"),
           ("2026-11-20T00:00:00Z", "severity_change", "P0"), ("2026-11-23T00:00:00Z", "severity_change", "P2"),
           ("2026-12-07T04:49:48Z", "item_added", None), ("2026-12-07T04:49:48Z", "severity_change", "P0"),
           ("2026-12-07T04:49:48Z", "exploitation_change", "poc"))
    assert notify.why_now(t, "2026-11-12T19:39:10Z") == "首报 24 天后升为 P0：新出现公开 PoC"
