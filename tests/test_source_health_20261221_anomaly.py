"""12-21 health sweep — the EventAnomaly alarm (radar.anomaly).

12-07 18:09Z … 12-21 12:10Z the process station logged event_anomaly in 29 cycles, each one an alarm. Five were an
event re-reporting itself (Drift $285M ↔ $27,790, UXLINK $115M ↔ $7.43M 47 h apart, a yearly tally $9B → $3.5M →
$8B, Tether $9B ↔ $9.6B within 2.5 h, Kaspa twice in five hours); six were CISA ICS advisories whose CSAF record
brought their CVE list to an event that had none (0 → 5–10). `record` now returns only what should alarm; `scan`
no longer calls an advisory's own CVE list a jump. The sequence below is the logged one (event ids, times, figures)."""
from datetime import UTC, datetime, timedelta

from radar import anomaly, timeutil
from radar.limits import Limits
from radar.model import Event
from radar.store import MemoryStore

# (at, kind, event_id, from, to) — loss_changed rows carry their figures; the rest as logged
LOGGED = [
    ("2026-12-07T18:09:41Z", "absorbed_large_event", "ev_9d36bf8dfb16f83c", None, None),
    ("2026-12-07T19:39:40Z", "loss_changed", "ev_3920146e28fed33e", 155e6, 12.4e6),
    ("2026-12-08T04:09:40Z", "loss_changed", "ev_3920146e28fed33e", 12.4e6, 300e3),
    ("2026-12-08T08:44:49Z", "loss_changed", "ev_34701db78bd4372a", 8e6, 80e6),
    ("2026-12-08T15:49:02Z", "loss_changed", "ev_4ecb7505271278ef", 250e3, 8.84e9),
    ("2026-12-11T16:29:41Z", "absorbed_large_event", "ev_19420f8d6504a30d", None, None),
    ("2026-12-15T07:24:58Z", "loss_changed", "ev_c2ce90cf48bc8b42", 9e9, 19.1e6),
    ("2026-12-15T09:59:43Z", "loss_changed", "ev_c2ce90cf48bc8b42", 19.1e6, 9.6e9),         # flips back
    ("2026-12-15T16:05:00Z", "loss_changed", "ev_c12307bf483aa5f8", 86e6, 1e6),
    ("2026-12-15T20:58:16Z", "loss_changed", "ev_c12307bf483aa5f8", 1e6, 37e6),             # same event, same day
    ("2026-12-16T20:37:25Z", "loss_changed", "ev_7dd1f6d21738a12d", 285e6, 27_790),
    ("2026-12-17T07:00:01Z", "loss_changed", "ev_005d5cb3e0003dd1", 9e9, 3.5e6),
    ("2026-12-17T12:35:01Z", "loss_changed", "ev_f25786d4b50914c7", 9.62e9, 500e6),
    ("2026-12-17T16:35:22Z", "loss_changed", "ev_7dd1f6d21738a12d", 27_790, 285e6),         # flips back next day
    ("2026-12-18T12:05:01Z", "loss_changed", "ev_082582b37df5ddfd", 9.86e6, 137e6),
    ("2026-12-18T12:40:07Z", "loss_changed", "ev_4b1b02158ae791ce", 20e6, 10e9),
    ("2026-12-19T13:00:11Z", "loss_changed", "ev_46faaa4914437fad", 115e6, 7.43e6),
    ("2026-12-19T21:10:07Z", "loss_changed", "ev_005d5cb3e0003dd1", 3.5e6, 8e9),            # back to ~$9B
    ("2026-12-21T05:40:01Z", "loss_changed", "ev_c2ce90cf48bc8b42", 9.7e9, 137e6),          # a new figure: alarms
    ("2026-12-21T07:50:05Z", "loss_changed", "ev_9fb419994ef83e37", 10e6, 450e3),
    ("2026-12-21T08:35:27Z", "absorbed_large_event", "ev_63102f644aff105e", None, None),
    ("2026-12-21T11:30:03Z", "loss_changed", "ev_42378f7cecb50254", 10e9, 84e6),
    ("2026-12-21T12:10:12Z", "loss_changed", "ev_46faaa4914437fad", 7.43e6, 115e6),         # flips back after 47 h
]
REPEATS = {"2026-12-15T09:59:43Z", "2026-12-15T20:58:16Z", "2026-12-17T16:35:22Z", "2026-12-19T21:10:07Z",
           "2026-12-21T12:10:12Z"}


def row(at, kind, eid, x=None, y=None, p0_flip=False):
    r = {"kind": kind, "level": "error", "event_id": eid, "title": "t", "at": at, "actual": "a", "limit": "l", "message": "m"}
    return {**r, "from": x, "to": y, "p0_flip": p0_flip} if kind == "loss_changed" else r


def when(at):
    return timeutil.parse(at)


def test_the_logged_fortnight_alarms_on_new_figures_and_not_on_flips_back():
    store, loud = MemoryStore(), []
    for at, kind, eid, x, y in LOGGED:
        loud += anomaly.record(store, [row(at, kind, eid, x, y)], when(at))
    assert {r["at"] for r in loud} == {a for a, *_ in LOGGED} - REPEATS
    assert len(loud) == len(LOGGED) - 5 == 18
    # the page still shows the repeat: folded into the row of the same event and kind
    uxlink = [r for r in anomaly.recent(store, when("2026-12-21T12:10:12Z")) if r["event_id"] == "ev_46faaa4914437fad"]
    assert len(uxlink) == 1 and uxlink[0]["repeats"] == 1 and uxlink[0]["last_at"] == "2026-12-21T12:10:12Z"


def test_once_a_day_per_event_and_kind_and_a_new_day_or_kind_alarms_again():
    store = MemoryStore()
    at = "2026-12-15T16:05:00Z"
    assert anomaly.record(store, [row(at, "loss_changed", "e", 86e6, 1e6)], when(at))
    assert anomaly.record(store, [row("2026-12-15T20:58:16Z", "loss_changed", "e", 1e6, 37e6)], when(at)) == []
    assert anomaly.record(store, [row("2026-12-15T21:00:00Z", "items_jump", "e")], when(at))           # another kind
    assert anomaly.record(store, [row("2026-12-15T21:05:00Z", "loss_changed", "x", 1e6, 37e6)], when(at))  # another event
    assert anomaly.record(store, [row("2026-12-16T01:00:00Z", "loss_changed", "e", 37e6, 400e6)], when(at))  # next day


def test_a_flip_back_that_crosses_p0_still_alarms():
    store = MemoryStore()
    anomaly.record(store, [row("2026-12-19T13:00:11Z", "loss_changed", "e", 115e6, 7.43e6)], when("2026-12-19T13:00:11Z"))
    back = row("2026-12-21T12:10:12Z", "loss_changed", "e", 7.43e6, 115e6, p0_flip=True)
    assert anomaly.record(store, [back], when("2026-12-21T12:10:12Z")) == [back]


def test_a_known_figure_is_forgotten_after_the_memory_window_and_the_memory_is_capped():
    store = MemoryStore()
    t0 = "2026-12-01T00:00:00Z"
    anomaly.record(store, [row(t0, "loss_changed", "e", 285e6, 27_790)], when(t0))
    late = timeutil.iso(when(t0) + timedelta(days=Limits.ANOMALY_MEMORY_DAYS + 1))
    anomaly.record(store, [row(late, "items_jump", "other")], when(late))                  # a later cycle prunes "e"
    assert "e" not in store.get_source_state(anomaly.MEMO_KEY)["events"]
    back = row(timeutil.iso(when(late) + timedelta(hours=1)), "loss_changed", "e", 27_790, 285e6)
    assert anomaly.record(store, [back], when(late)) == [back]
    many = [row(late, "items_jump", f"ev_{n}") for n in range(Limits.ANOMALY_MEMORY_MAX + 10)]
    anomaly.record(store, many, when(late))
    assert len(store.get_source_state(anomaly.MEMO_KEY)["events"]) == Limits.ANOMALY_MEMORY_MAX


def test_a_repeat_whose_row_left_the_page_is_shown_again_marked():
    store = MemoryStore()
    t0 = "2026-12-16T20:37:25Z"
    anomaly.record(store, [row(t0, "loss_changed", "e", 285e6, 27_790)], when(t0))
    t1 = timeutil.iso(when(t0) + timedelta(hours=Limits.ANOMALY_SHOW_HOURS + 1))
    assert anomaly.record(store, [row(t1, "loss_changed", "e", 27_790, 285e6)], when(t1)) == []
    (shown,) = anomaly.recent(store, when(t1))
    assert shown["repeat"] is True and shown["at"] == t1


def ev(cves=0, loss=None, severity="P2", items=2):
    return Event(event_id="e", domain="vuln", title="ICSA-26-342-02 CISA Malcolm", first_seen="2026-12-08T00:00:00Z",
                 last_updated="2026-12-08T18:15:27Z", item_ids=[f"it_{n}" for n in range(items)], keys=[],
                 cves=[f"CVE-2026-{n}" for n in range(cves)], amount_usd_latest=loss, severity=severity)


def scan(before, after):
    return anomaly.scan({"e": anomaly.snap(before)}, {}, {"e": after}.get, "2026-12-08T18:15:27Z")


def test_an_advisory_bringing_its_own_cve_list_is_not_a_jump():
    """ev_7d8d4c1b2c17af1b: the ICS RSS entry, then its CSAF record — 2 reports, 0 → 10 CVEs. Gaining as many on top of
    CVEs it already had is still a jump."""
    assert scan(ev(cves=0, items=1), ev(cves=10)) == []
    assert [r["kind"] for r in scan(ev(cves=1, items=1), ev(cves=1 + Limits.ANOMALY_CVES_ADDED))] == ["cves_jump"]


def test_a_loss_row_carries_its_figures_and_whether_it_crossed_p0():
    (r,) = scan(ev(loss=115e6, severity="P0"), ev(loss=7.43e6, severity="P1"))
    assert (r["kind"], r["from"], r["to"], r["p0_flip"]) == ("loss_changed", 115e6, 7.43e6, True)
    (r,) = scan(ev(loss=115e6), ev(loss=7.43e6))
    assert r["p0_flip"] is False


def test_an_empty_cycle_alarms_nothing_and_writes_nothing():
    store = MemoryStore()
    assert anomaly.record(store, [], datetime(2026, 12, 21, tzinfo=UTC)) == []
    assert store.get_source_state(anomaly.MEMO_KEY) == {}
