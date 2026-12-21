"""Live 2026-12-01: 20 ALAS2023 bulletins of 2025-06, handed over on the feed's first run (11-10) and clustered on
arrival, were merged by Ubuntu's USN-9303-1 (naming CVE-2024-52005 and CVE-2026-111760) with the 11-10 Git RCE event;
the survivor reached the team channel as a P0 "first reported 2025-06-11" with 18 CVEs (retracted).
  · pipeline.stale_on_arrival: an archive entry is context, opens no event and attaches to none;
  · pipeline._different_stories: two events first reported > MERGE_MAX_FIRST_GAP_DAYS apart are never merged."""
from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

from test_pipeline_replay import _raw

from radar import pipeline
from radar.limits import Limits
from radar.model import Event
from radar.store import MemoryStore

ROOT = Path(__file__).resolve().parents[1]
GIT_NEW = "CVE-2026-111760"
GIT_OLD = "CVE-2025-48384"   # 2025, as the live ALAS cluster held: one year from 2026, so the CVE-year rule lets it by


def _alas(when):
    return _raw("alas2023", "ALAS2023-2025-1014 (important): git",
                f"Git did not sanitize remote messages before displaying them ({GIT_OLD}).", when=when,
                url="https://alas.aws.amazon.com/AL2023/ALAS2023-2025-1014.html")


def _git_story(store):
    t = datetime(2026, 11, 11, tzinfo=UTC)
    pipeline.ingest([_raw("thehackernews", "Git Patches Flaw That Lets Malicious Repositories Execute Code During Recursive Clones",
                          f"A critical Git flaw, {GIT_NEW}, lets a malicious repository execute code during a recursive clone.",
                          when="2026-11-10T19:23:00Z")], store, t)


def _usn(store):
    t = datetime(2026, 12, 1, 18, tzinfo=UTC)
    pipeline.ingest([_raw("ubuntu_usn", "USN-9303-1: Git vulnerabilities",
                          f"Git displayed unsanitized remote messages ({GIT_OLD}). Recursive clones could execute code ({GIT_NEW}).",
                          when="2026-12-01T16:26:00Z")], store, t)


def test_an_archive_entry_is_context_and_opens_no_event():
    store = MemoryStore()
    pipeline.ingest([_alas("2025-06-10T21:22:00Z")], store, datetime(2026, 11, 10, 1, 25, tzinfo=UTC))
    [it] = [pipeline.Item.from_dict(v) for v in store.items.values()]
    assert it.extra.get("stale_on_arrival") and not it.eventful and store.events == {}


def test_a_report_seen_when_it_is_new_is_not_an_archive_entry():
    store = MemoryStore()
    pipeline.ingest([_alas("2026-11-09T21:22:00Z")], store, datetime(2026, 11, 10, 1, 25, tzinfo=UTC))
    [it] = [pipeline.Item.from_dict(v) for v in store.items.values()]
    assert not it.extra.get("stale_on_arrival")


def test_an_archive_entry_does_not_rewrite_a_current_events_first_report_or_cves():
    store = MemoryStore()
    _git_story(store)
    before = {e["event_id"]: (e["first_seen"], tuple(e["cves"])) for e in store.events.values()}
    pipeline.ingest([_raw("alas2023", "ALAS2023-2025-1014 (important): git", f"Git fix ({GIT_OLD}, {GIT_NEW}).",
                          when="2025-06-10T21:22:00Z")], store, datetime(2026, 11, 12, tzinfo=UTC))
    after = {e["event_id"]: (e["first_seen"], tuple(e["cves"])) for e in store.events.values()}
    assert after == before


def test_one_bulletin_does_not_merge_stories_first_reported_half_a_year_apart():
    """The old cluster here is a live 2025 event (fetched when new), so only the time gap can keep the two apart."""
    store = MemoryStore()
    pipeline.ingest([_alas("2025-06-10T21:22:00Z")], store, datetime(2025, 6, 11, tzinfo=UTC))
    _git_story(store)
    _usn(store)
    firsts = sorted(e["first_seen"][:7] for e in store.events.values())
    assert firsts == ["2025-06", "2026-11"]


def test_the_time_gap_rule_is_about_the_first_reports():
    def ev(first, cves=("CVE-2026-1",)):
        return Event(event_id=first, domain="vuln", title="t", first_seen=first, last_updated=first, item_ids=[], keys=[],
                     cves=list(cves))
    assert pipeline._different_stories(ev("2025-06-10T00:00:00Z"), ev("2026-11-10T00:00:00Z"), {"CVE-2026-1"})
    assert not pipeline._different_stories(ev("2026-10-10T00:00:00Z"), ev("2026-11-10T00:00:00Z"), {"CVE-2026-1"})
    # v1.6.34: two CVE events two months apart are two stories even when they share a CVE — they share one only because a
    # multi-CVE report lent it (the vCenter merge, 12-05 / 12-07); events found by name keep the half-year gap
    assert pipeline._different_stories(ev("2026-09-10T00:00:00Z"), ev("2026-11-10T00:00:00Z"), {"CVE-2026-1"})
    assert not pipeline._different_stories(ev("2026-09-10T00:00:00Z", ()), ev("2026-11-10T00:00:00Z", ()), set())
    assert Limits.MERGE_MAX_FIRST_GAP_DAYS == 180 and Limits.MERGE_MAX_CHAIN_GAP_DAYS == 60


def _script():
    sys.path.insert(0, str(ROOT / "scripts"))
    import recluster_web3
    return recluster_web3


def test_a_repair_leaves_archive_entries_out_and_moves_job_records_to_the_first_placed_report():
    rw = _script()
    old = Event(event_id="ev_old", domain="vuln", title="t", first_seen="2025-06-10T00:00:00Z",
                last_updated="2026-12-01T00:00:00Z", item_ids=["it_archive", "it_git"], keys=[])
    assert rw.respond_dest(old, {"it_git": "ev_git"}) == "ev_git"            # not None: the archive holds no event
    assert rw.respond_dest(old, {}) is None


def test_the_usd1_ticker_is_a_dollar_coin_not_one_dollar():
    """Live 2026-12-02: 「2782.4 万枚 USD1 从 Binance 黑客钱包转回」 read as $1, and the Binance theft's loss became $1.00."""
    from radar import signals
    assert signals.loss_amounts("余烬：2782.4 万枚 USD1 从 Binance 黑客钱包转回 Binance", None) == [27_824_000.0]
    assert signals.loss_amounts("USD1 stablecoin", None) == []                    # the ticker alone: no amount
    assert signals.loss_amounts("lost USD1.2M", None) == [1_200_000.0]
    assert signals.loss_amounts("Bitget Loses USD 351.6 Million", None) == [351_600_000.0]
