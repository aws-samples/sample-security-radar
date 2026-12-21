"""12-21 health sweep — source health (publish.stalled_sources, ops source_stalled / source_unhealthy).

1. Monday 12-21 13:19Z #/ops said 「28 个一向有产出的信源连续 3 天没有新内容」: MSRC, CERT-FR, USN … — every one a
   weekday publisher, quiet on Saturday, Sunday and Monday morning (the same on 12-06/07 and 12-12/13). The quiet days
   are now the source's own publishing days, read from its stored per-day counts.
2. Six feeds had failed every run for 17–37 days (bitcoinmagazine since 11-14 … horizon3 since 12-04) and #/ops listed
   them exactly like the 26 sources that failed a few runs that week. Now: dead after SOURCE_DEAD_DAYS, one item with
   the dates, announced once per failure streak.

Fixtures are the live source states of 12-21 13:19Z (per-day counts 11-22 … 12-21, today partial)."""
import dataclasses
from datetime import UTC, datetime, timedelta

import pytest

from radar import ops, publish, timeutil
from radar.limits import Limits
from radar.registry import BY_ID
from radar.store import MemoryStore

NOW = datetime(2026, 12, 21, 13, 19, tzinfo=UTC)          # a Monday
FIRST = datetime(2026, 11, 22, tzinfo=UTC)                 # the oldest stored date (SOURCE_DAYS_KEPT = 30)

# the 28 sources the old rule called silent on 12-21, plus stepsecurity (posted on Sunday 12-20 only)
DAYS = {
    "cisa_kev": "0 3 3 10 0 3 0 0 2 0 0 1 3 0 0 1 1 6 5 1 0 0 0 4 22 3 10 0 0 0",
    "cisa_advisories": "0 1 6 1 0 1 0 0 2 3 1 1 2 0 0 1 10 1 14 2 0 0 2 20 1 13 2 0 0 0",
    "chrome_releases": "1 5 7 0 0 1 0 0 0 4 9 2 2 0 0 0 4 9 0 2 0 0 0 7 5 3 4 0 0 0",
    "msrc": "2 10 1 0 0 0 0 0 0 0 2 4 0 0 0 1 105 4 16 12 6 0 2 27 6 19 0 0 0 0",
    "aws_bulletins": "0 2 4 2 0 0 0 0 1 2 4 1 0 0 0 0 2 1 0 3 0 0 2 4 3 8 4 0 0 0",
    "cccs": "0 10 8 8 1 3 0 0 2 3 7 8 4 0 0 5 8 11 12 4 0 0 3 4 11 13 10 0 0 0",
    "cert_fr": "0 10 7 9 7 11 0 0 7 6 8 10 12 0 0 8 7 22 12 16 0 0 3 0 5 5 6 0 0 0",
    "cybersecdive": "0 6 3 2 0 0 1 0 5 2 2 5 2 0 0 6 3 4 2 4 0 0 6 3 4 2 5 0 0 0",
    "risky": "0 1 0 2 1 1 0 0 1 0 1 1 1 0 0 1 1 1 2 1 0 0 1 0 2 1 1 0 0 0",
    "techcrunch_sec": "0 2 2 6 0 0 0 0 4 4 2 2 0 1 0 3 4 0 3 0 0 1 4 2 2 2 3 0 0 0",
    "ms_sec": "0 1 1 2 0 0 0 1 0 1 2 3 0 0 0 0 1 0 1 2 3 0 1 1 3 1 4 0 0 0",
    "socket": "0 1 1 1 1 0 0 0 1 1 1 1 1 0 0 1 1 1 1 1 1 0 1 3 2 1 2 0 0 0",
    "unit42": "0 0 2 1 0 0 0 0 1 2 3 2 0 0 0 1 0 2 0 1 1 0 1 1 1 0 1 0 0 0",
    "wiz": "0 1 2 1 2 0 0 0 3 1 1 2 1 0 0 2 1 2 1 3 0 0 1 1 4 1 0 0 0 0",
    "aikido": "0 1 1 3 1 4 1 0 0 1 1 3 1 2 0 1 3 5 3 2 1 2 1 0 2 4 2 0 0 0",
    "elastic_sl": "0 4 0 0 0 0 0 0 0 0 1 1 1 0 0 1 2 3 6 3 0 0 1 0 1 1 2 0 0 0",
    "rapid7": "0 1 4 4 1 0 0 0 1 0 3 1 1 0 0 1 1 5 3 7 0 0 2 0 2 7 1 0 0 0",
    "tenable": "0 0 0 0 0 0 0 0 0 2 2 4 0 0 0 1 2 1 5 4 1 0 0 2 4 3 0 0 0 0",
    "zdi_published": "0 0 146 2 0 0 0 0 0 8 0 12 2 0 0 27 14 1 45 1 0 0 0 1 0 16 1 0 0 0",
    "msrc_update": "0 2771 5520 0 0 2738 0 0 0 3087 4846 2423 0 2424 3099 2440 11208 8793 8849 5834 2913 0 5825 9233 5924 "
                   "5726 3087 0 0 0",
    "ubuntu_usn": "0 4 10 9 13 1 0 0 8 70 30 25 4 0 0 38 18 8 28 2 0 0 11 10 22 24 5 0 0 0",
    "ex_bitso": "0 0 3 4 2 1 1 0 0 1 4 5 2 0 0 1 4 3 0 0 1 1 2 4 6 10 3 0 0 0",
    "tg_malwr": "2 3 6 2 5 1 0 5 3 5 0 0 0 2 3 0 0 3 0 9 4 0 4 1 3 0 0 0 0 0",
    "wx_qianxin_cert": "1 0 1 1 0 0 2 0 0 1 0 1 1 0 0 1 0 1 1 1 0 0 0 1 1 1 1 0 0 0",
    "wx_threatbook": "0 0 2 0 0 0 0 0 0 0 0 0 0 0 0 0 1 1 2 1 0 0 1 1 1 0 1 0 0 0",
    "wx_nsfocus_cert": "0 0 0 2 1 2 0 0 0 1 0 1 1 0 0 1 0 2 1 2 0 0 0 1 1 1 1 0 0 0",
    "wx_sangfor": "0 0 0 2 0 0 0 0 0 0 1 1 2 0 0 0 2 2 1 2 0 0 0 1 2 1 2 0 0 0",
    "wx_huorong": "2 2 0 3 2 3 0 0 2 2 2 2 3 0 0 2 2 4 2 4 0 0 2 2 2 2 4 0 0 0",
    "stepsecurity": "0 0 0 2 0 0 0 0 1 1 1 1 0 1 0 3 3 2 3 1 1 0 0 2 1 0 0 0 1 0",
}

# the six dead feeds and the paused X source, as stored on 12-21 (fields the rules read)
DEAD = {
    "bitcoinmagazine": ("2026-11-14T17:52:57Z", 173, ("redirect_refused: redirect to http://bitcoinmagazine.com/feed refused: "
                        "https → http downgrade (status=301, url=https://bitcoinmagazine.com/.rss/full/)")),
    "netsec": ("2026-11-17T17:35:39Z", 140, "http_error: Not Found (status=404, url=https://www.reddit.com/r/netsec/.rss)"),
    "openzeppelin": ("2026-11-17T23:50:37Z", 139, ("parse_empty: parse_empty: 0 entries parsed from 290646 bytes (status=200, "
                     "url=https://blog.openzeppelin.com/rss.xml)")),
    "ex_voox_exchange": ("2026-11-20T14:54:27Z", 129, ("http_error: Forbidden (status=403, url=https://support.x.me/api/v2/"
                         "help_center/en-us/articles.json?sort_by=created_at&sort_order=desc)")),
    "doonsec": ("2026-12-02T15:04:22Z", 79, ("http_error: relay us-west-2: http_error: NOT FOUND (status=404, "
                "url=https://wechat.doonsec.com/rss.xml)")),
    "horizon3": ("2026-12-04T19:29:25Z", 70, "http_error: http_error: Forbidden (status=403, url=https://www.horizon3.ai/feed/)"),
}
X_PAUSED = {"last_run": "2026-12-09T01:04:22Z", "last_success": "2026-11-24T10:04:22Z", "consecutive_failures": 62,
            "last_error": "x_paused: the X data source unavailable (http_error/402); X is paused until it has credit again",
            "last_error_at": "2026-12-09T01:04:22Z"}


def ran(**more):
    return {"last_run": timeutil.iso(NOW - timedelta(minutes=1)), **more}


def counts(series, now=NOW):
    """The stored per-day counts, oldest 11-22 → `now`'s date."""
    ns = [int(n) for n in series.split()]
    out = {(FIRST + timedelta(days=i)).strftime("%Y-%m-%d"): n for i, n in enumerate(ns)}
    return {d: n for d, n in out.items() if d <= now.strftime("%Y-%m-%d")}


# doonsec was retired on 12-21 (registry.RETIRED_FEEDS): a disabled source is never "dead" — five are left. The tests
# replay 12-21, when the other five were enabled: netsec / ex_voox_exchange / horizon3 were retired on 12-22 and are
# put back as they were then (_as_of_1221), so the rules are judged on the day's data, not on later registry edits
RETIRED_1222 = ("netsec", "ex_voox_exchange", "horizon3")
ENABLED_DEAD = sorted(s for s in DEAD if s != "doonsec")


@pytest.fixture(autouse=True)
def _as_of_1221(monkeypatch):
    then = {sid: dataclasses.replace(BY_ID[sid], enabled=True) for sid in RETIRED_1222}
    monkeypatch.setattr(publish, "SOURCES", tuple(then.get(s.source_id, s) for s in publish.SOURCES))
    for sid, s in then.items():
        monkeypatch.setitem(BY_ID, sid, s)


def dead_states():
    return {sid: ran(last_success=ok, consecutive_failures=n, last_error=err) for sid, (ok, n, err) in DEAD.items()}


def kinds(rows):
    return {r["source_id"]: r["kind"] for r in rows}


def test_a_weekend_is_not_three_quiet_days_of_a_weekday_publisher():
    """The live Monday: of the 29, only tg_malwr is silent — nothing since Thursday 12-17, though it posts on Fridays
    and at weekends (its Saturday, Sunday and Monday were all empty). MSRC (Mon–Thu), CERT-FR, USN, the WeChat CERTs
    (weekdays) are on their rhythm."""
    got = publish.stalled_sources({sid: ran(days=counts(s)) for sid, s in DAYS.items()}, NOW)
    assert kinds(got) == {"tg_malwr": "silent"}
    # a source with no weekday it reliably publishes on has no rhythm to miss (and is not "silent")
    zeros = {d: 0 for d in counts(DAYS["unit42"])}
    assert publish.stalled_sources({"unit42": ran(days=zeros)}, NOW) == []
    (row,) = got
    assert row["days"] == Limits.SOURCE_SILENT_DAYS and row["span_days"] == 3 and row["usual_per_day"] >= 1


def test_a_weekday_publisher_quiet_for_three_of_its_own_days_is_silent():
    """Negative control on the same data: CERT-FR as of Wednesday 12-23 with nothing on Mon 12-21 … Wed — three of its
    publishing days. Its rhythm, not the calendar, decides: on Tuesday 12-22 (two publishing days) it is not."""
    wed = datetime(2026, 12, 23, 20, 0, tzinfo=UTC)
    quiet = counts(DAYS["cert_fr"]) | {"2026-12-22": 0, "2026-12-23": 0}
    st = {"cert_fr": {"last_run": timeutil.iso(wed - timedelta(minutes=1)), "days": quiet}}
    assert kinds(publish.stalled_sources(st, wed)) == {"cert_fr": "silent"}
    tue = datetime(2026, 12, 22, 20, 0, tzinfo=UTC)
    st = {"cert_fr": {"last_run": timeutil.iso(tue - timedelta(minutes=1)),
                      "days": {d: n for d, n in quiet.items() if d <= "2026-12-22"}}}
    assert publish.stalled_sources(st, tue) == []


def test_a_post_on_an_off_day_counts_as_activity():
    """stepsecurity rarely posts on Sundays — but did on 12-20. Its quiet span (Thu 12-17 … Mon) is not empty."""
    days = counts(DAYS["stepsecurity"])
    assert publish.stalled_sources({"stepsecurity": ran(days=days)}, NOW) == []
    assert kinds(publish.stalled_sources({"stepsecurity": ran(days=days | {"2026-12-20": 0})}, NOW)) == {"stepsecurity": "silent"}


def test_the_rhythm_comes_from_the_stored_weekdays():
    days = counts(DAYS["msrc"])
    assert publish._publishing_weekdays(days, NOW) == {0, 1, 2, 3}          # MSRC: Monday–Thursday; Fri 1 of 4
    assert publish._publishing_weekdays(counts(DAYS["cert_fr"]), NOW) == {0, 1, 2, 3, 4}
    # today (partial) is not evidence; with under SOURCE_RHYTHM_MIN_SAMPLES stored dates a weekday counts as one
    young = {d: n for d, n in days.items() if d >= "2026-12-08"}
    assert publish._publishing_weekdays(young, NOW) == set(range(7))
    assert publish._publishing_weekdays({**days, "2026-12-21": 50}, NOW) == publish._publishing_weekdays(days, NOW)
    # two empty Mondays are too few to say Monday is off — and this Monday's partial count is not a third sample
    assert 0 in publish._publishing_weekdays({"2026-12-07": 0, "2026-12-14": 0, "2026-12-21": 5}, NOW)


def test_a_feed_failing_for_weeks_is_dead_with_its_date_and_a_flap_is_not():
    states = dead_states() | {
        "x_security": X_PAUSED,                                                       # paused by its owner: not failing
        "sans_isc": ran(last_success=timeutil.iso(NOW - timedelta(hours=5)), consecutive_failures=4, last_error="parse_empty"),
        "cert_eu": ran(consecutive_failures=40, last_error="http_error: 502"),        # never succeeded: no date to judge by
        "risky": ran(last_success=timeutil.iso(NOW - timedelta(days=20)), consecutive_failures=0),   # not failing now
        "schneier": ran(last_success=timeutil.iso(NOW - timedelta(days=Limits.SOURCE_DEAD_DAYS, minutes=-5)),
                        consecutive_failures=30, last_error="http_error: 403"),        # just under the limit
    }
    assert not BY_ID["x_security"].enabled
    got = {r["source_id"]: r for r in publish.stalled_sources(states, NOW)}
    assert set(got) == set(ENABLED_DEAD) and {r["kind"] for r in got.values()} == {"dead"} and "doonsec" not in got
    assert got["bitcoinmagazine"]["since"] == "2026-11-14T17:52:57Z" and got["bitcoinmagazine"]["days"] == 36
    assert got["horizon3"]["days"] == 16 and got["netsec"]["error"].startswith("http_error: Not Found")
    # a dead source is also counted only once: not a silent one too (its days are all zero)
    one = {"horizon3": dead_states()["horizon3"] | {"days": counts(DAYS["cert_fr"])}}
    assert kinds(publish.stalled_sources(one, NOW)) == {"horizon3": "dead"}


def test_ops_lists_the_dead_once_with_dates_and_keeps_the_flaps_per_source():
    states = dead_states() | {"sans_isc": ran(last_success=timeutil.iso(NOW - timedelta(hours=5)), consecutive_failures=4,
                                              last_error="parse_empty", last_error_at=timeutil.iso(NOW))}
    rows = publish.stalled_sources(states, NOW)
    srcs = [{"source_id": sid, "name": BY_ID[sid].name, "status": "failing" if BY_ID[sid].enabled else "disabled",
             "last_error": st["last_error"]}
            for sid, st in states.items()] + [{"source_id": "x_security", "name": "X", "status": "disabled"}]
    items = ops.attention({"stalled_sources": rows, "sources": srcs})
    dead = [i for i in items if i["code"] == "source_stalled"]
    flaps = [i for i in items if i["code"] == "source_unhealthy"]
    assert len(dead) == 1 and dead[0]["level"] == "error"
    assert len(ENABLED_DEAD) == 5 and f"5 个信源连续失败超过 {Limits.SOURCE_DEAD_DAYS} 天" == dead[0]["title"]
    assert dead[0]["detail"].startswith("Bitcoin Magazine 自 2026-11-14 起") and "Horizon3.ai 自 2026-12-04 起" in dead[0]["detail"]
    assert [i["title"] for i in flaps] == [f"源 {BY_ID['sans_isc'].name} failing"]       # not the six again, not X


def test_a_dead_source_is_announced_once_per_failure_streak():
    store = MemoryStore()
    for sid, st in dead_states().items():
        store.put_source_state(sid, st)
    first = publish.announce_dead(store, NOW)
    assert sorted(r["source_id"] for r in first) == ENABLED_DEAD
    assert publish.announce_dead(store, NOW + timedelta(minutes=5)) == []                 # the next cycle: nothing new
    # horizon3 recovers, then dies again with a new last success; netsec is still dead — only horizon3 is announced
    store.put_source_state("horizon3", ran(last_success=timeutil.iso(NOW), consecutive_failures=0))
    assert publish.announce_dead(store, NOW + timedelta(minutes=10)) == []
    assert "horizon3" not in store.get_source_state(publish.DEAD_KEY)["sources"]
    later = NOW + timedelta(days=Limits.SOURCE_DEAD_DAYS + 1)
    store.put_source_state("horizon3", {"last_run": timeutil.iso(later - timedelta(minutes=1)), "consecutive_failures": 9,
                                        "last_success": timeutil.iso(NOW), "last_error": "http_error: 403"})
    for sid in DEAD:
        if sid != "horizon3":
            store.put_source_state(sid, {**store.get_source_state(sid), "last_run": timeutil.iso(later - timedelta(minutes=1))})
    assert [r["source_id"] for r in publish.announce_dead(store, later)] == ["horizon3"]
