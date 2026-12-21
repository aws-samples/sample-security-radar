"""Live 2026-12-08: CrowdStrike's feed gave one post a new guid on every fetch (「?p=186486」, an hour later 「?p=120586」).
The guid was the item's identity, so 2,657 stored reports were 32 articles — the Java4Shell post 168 times, each copy a
report of its event (516 reports under one title, 140 of them that one post)."""
from datetime import UTC, datetime

from radar import collect, fetch, pipeline
from radar.model import RawItem
from radar.registry import BY_ID

NOW = datetime(2026, 11, 20, 2, 24, tzinfo=UTC)
URL = "https://www.crowdstrike.com/en-us/blog/crowdstrike-helps-protect-against-java4shell-cve-2026-114938/"


def _entry(guid):
    return RawItem(source_id="crowdstrike", url=URL, title="Java4Shell (CVE-2026-114938): CrowdStrike Detects Exposure",
                   text="CrowdStrike detects exposure and post-exploitation activity.", published_at=NOW, guid=guid)


def _run(monkeypatch, guid, seen):
    monkeypatch.setattr(collect, "_fetch_parse", lambda s, st, now: (fetch.Response(200, ""), [_entry(guid)]))
    raws, _ = collect.collect(BY_ID["crowdstrike"], {"last_success": "2026-11-19T00:00:00Z"}, NOW, seen=seen)
    return raws


def test_a_feed_whose_guid_changes_every_fetch_hands_an_unchanged_post_over_once(monkeypatch):
    seen: dict[str, str] = {}
    assert len(_run(monkeypatch, "https://www.crowdstrike.com/?p=186486", seen)) == 1
    assert _run(monkeypatch, "https://www.crowdstrike.com/?p=120586", seen) == []


def test_its_post_is_one_report_whatever_guid_it_came_with(monkeypatch):
    src = BY_ID["crowdstrike"]
    [a] = _run(monkeypatch, "https://www.crowdstrike.com/?p=186486", None)
    [b] = _run(monkeypatch, "https://www.crowdstrike.com/?p=120586", None)
    assert pipeline.normalize(a, src, NOW).item_id == pipeline.normalize(b, src, NOW).item_id
    assert BY_ID["thehackernews"].guid_is_identity         # every other feed keeps its guid
