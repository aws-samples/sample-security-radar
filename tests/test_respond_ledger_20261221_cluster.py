"""The cluster judge's verdict ledger (__cluster_judge__#0..15), live 2026-12-21: 8,014 rows, shards 262–308 KB against
the 395 KB refusal, ERROR row_near_limit on every cycle (1,719 lines in 7 days), the daily max growing. A row stays as
long as both events are in the 60-day window, and 70 % of its bytes (why / quotes of non-'same' verdicts) are read by
no one. Rows here are real ledger rows (one of each shape), replicated to the live volume."""
from __future__ import annotations

import copy
import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta

from radar import cluster_judge as CJ
from radar import duplabels
from radar.limits import Limits
from radar.store import MemoryStore

NOW = "2026-12-21T13:25:08Z"
KEY = "__cluster_judge__"
# real rows read from the shards on 12-21 (a would-merge 'same', a plain 'same', a 'different', a grounding 'unsure')
WOULD_MERGE = {"verdict": "same", "why": "Both describe the same Mercado Bitcoin exchange hack with roughly $46M in stolen funds, around the same time.", "by": "global.anthropic.claude-haiku-5-5", "victim": "Mercado Bitcoin", "evidence_a": "has been hacked for over $46M", "evidence_b": "Mercado Bitcoin Attacker Holds $46 Million", "evidence": [{"kind": "loss", "detail": "损失 $46,000,000 vs $49,000,000（±15% 内）"}, {"kind": "time", "detail": "首见相隔 9.3 小时"}], "would_merge": True, "a": "ev_aa748415a317df4c", "b": "ev_55950af7d237ceae", "at": "2026-11-17T04:26:09Z", "since": "2026-11-02"}
SAME = {"verdict": "same", "why": "Both sides carry the identical headline, timestamp, and domain, so they describe the same Chrome zero-day patch.", "by": "global.anthropic.claude-haiku-5-5", "victim": "Chrome", "evidence_a": "Google patches eighth Chrome zero-day exploited in attacks this year", "evidence_b": "Google patches eighth Chrome zero-day exploited in attacks this year", "evidence": [{"kind": "time", "detail": "首见相隔 0.0 小时"}], "would_merge": False, "a": "ev_5228d74ed90846fe", "b": "ev_75adcd0830c12aa0", "at": "2026-11-18T13:32:34Z", "since": "2026-11-10"}
DIFFERENT = {"verdict": "different", "why": "Gnosis Safe (a $6.45M drain) and Kava Lend (a ~$3.8M hack) are different victims with different amounts and timelines.", "by": "global.anthropic.claude-haiku-5-5", "victim": "", "evidence_a": "Gnosis Safe Drained of $6.45M", "evidence_b": "Kava Lend loses roughly $3.8 million to hack", "evidence": [], "would_merge": False, "a": "ev_92b9aaed23310592", "b": "ev_a57e840bbc69a94d", "at": "2026-11-17T02:13:50Z", "since": "2026-11-14"}
UNSURE = {"verdict": "unsure", "why": "model said same; victim 'Drupal Commerce Core' not named on both sides", "by": "grounding", "victim": "Drupal Commerce Core", "evidence_a": "Drupal warns of critical Commerce Core flaw exploited", "evidence_b": "Drupal Commerce Core Vulnerability Exploited Against Online Stores", "evidence": [], "would_merge": False, "a": "ev_8e992c004f84b1cc", "b": "ev_412100f52d22c6bb", "at": "2026-11-17T03:51:20Z", "since": "2026-10-30"}
ERROR = {"verdict": "unsure", "why": "model incomplete", "by": "error", "would_merge": False, "evidence": [], "attempts": 2,
         "a": "ev_92b9aaed23310592", "b": "ev_aa748415a317df4c", "at": "2026-11-20T00:00:00Z", "since": "2026-11-14"}


def _ledger(n: int, days: int = 50) -> dict[str, dict]:
    """n rows in the live mix (30 % same — 6 % of them would merge —, 38 % different, 32 % unsure), `at` spread over
    the last `days` days, every row with its own event ids (the page / ops readers key on them)."""
    t0 = datetime(2026, 12, 21, 13, 25, 8, tzinfo=UTC)
    out = {}
    for i in range(n):
        k = i % 50
        base = WOULD_MERGE if k < 1 else SAME if k < 15 else DIFFERENT if k < 34 else UNSURE
        at = (t0 - timedelta(seconds=(i * 7919) % (days * 86400))).strftime("%Y-%m-%dT%H:%M:%SZ")
        out[hashlib.sha256(str(i).encode()).hexdigest()[:20]] = {**copy.deepcopy(base), "a": f"ev_a{i:07d}",
                                                                 "b": f"ev_b{i:07d}", "at": at}
    return out


def _shards(store: MemoryStore) -> list[int]:
    return [len(json.dumps(store.get_source_state(f"{KEY}#{i}")).encode()) for i in range(CJ.SHARDS)]


def test_a_live_volume_ledger_fits_well_under_the_cap_and_keeps_every_row(caplog):
    pairs = _ledger(8014)
    store = MemoryStore()
    with caplog.at_level(logging.WARNING):
        out = CJ.save(store, KEY, pairs, NOW)
    sizes = _shards(store)
    assert sizes == out["bytes"]                                    # the size it reports is what the store holds
    assert max(sizes) <= Limits.CLUSTER_SHARD_WARN_BYTES < Limits.ROW_WARN_BYTES   # no row_near_limit, no WARN
    assert out["dropped"] == 0 and len(CJ.load(store, KEY)) == 8014
    assert not [r for r in caplog.records if "cluster_judge_ledger_large" in r.getMessage()]


def test_old_rows_keep_what_their_readers_use_and_young_rows_stay_whole():
    pairs = {"old_same": WOULD_MERGE, "old_diff": DIFFERENT, "old_unsure": UNSURE, "old_err": ERROR,
             "young": {**DIFFERENT, "at": "2026-12-20T00:00:00Z"}}
    store = MemoryStore()
    CJ.save(store, KEY, copy.deepcopy(pairs), NOW)
    got = CJ.load(store, KEY)
    assert got["young"] == pairs["young"]
    assert got["old_diff"] == {"verdict": "different", "by": DIFFERENT["by"], "a": DIFFERENT["a"], "b": DIFFERENT["b"],
                               "at": DIFFERENT["at"]}
    assert set(got["old_unsure"]) == {"verdict", "by", "a", "b", "at"}
    assert got["old_same"] == {k: WOULD_MERGE[k] for k in ("verdict", "by", "a", "b", "at", "would_merge", "why", "victim",
                                                           "evidence")}
    assert got["old_err"]["attempts"] == 2 and got["old_err"]["why"] == "model incomplete"


def test_every_reader_gives_the_same_answer_on_the_compacted_ledger():
    pairs = _ledger(3000)
    store = MemoryStore()
    CJ.save(store, KEY, copy.deepcopy(pairs), NOW)
    got = CJ.load(store, KEY)
    full = {k: pairs[k] for k in got}
    ids = sorted({v[x] for v in pairs.values() for x in ("a", "b")})
    titles = {i: i for i in ids}
    assert all(CJ.possible_duplicates(i, got, titles) == CJ.possible_duplicates(i, full, titles) for i in ids[::7])
    fie = {e: (e if n % 3 else "x") for n, e in enumerate(ids)}             # some pairs merged since, some not
    recs = {e: {("db", e)} for n, e in enumerate(ids) if n % 2}
    assert CJ.truth_report(got, {}, fie, NOW, records=recs) == CJ.truth_report(full, {}, fie, NOW, records=recs)
    assert duplabels.report({}, got) == duplabels.report({}, full)
    from radar import ops
    facts = {"cluster_judge": got, "dup_labels": {}, "events": [{"event_id": i, "title": i} for i in ids]}
    assert ops._judge_merges(facts, titles) == ops._judge_merges({**facts, "cluster_judge": full}, titles)


def test_a_ledger_twice_the_live_size_is_bounded_and_drops_old_non_same_rows_first(caplog):
    pairs = _ledger(20000)
    store = MemoryStore()
    with caplog.at_level(logging.WARNING):
        out = CJ.save(store, KEY, pairs, NOW)
    assert max(_shards(store)) <= Limits.CLUSTER_SHARD_TARGET_BYTES
    got = CJ.load(store, KEY)
    lost = set(pairs) - set(got)
    assert out["dropped"] == len(lost) > 0
    assert all(pairs[k]["verdict"] != "same" for k in lost)              # the page's 'same' links survive
    for i in range(CJ.SHARDS):                                          # oldest went first, shard by shard
        sh = f"{KEY}#{i}"
        kept = [v["at"] for k, v in got.items() if v["verdict"] != "same" and CJ._shard(KEY, k) == sh]
        gone = [pairs[k]["at"] for k in lost if CJ._shard(KEY, k) == sh]
        assert not gone or min(kept) >= max(gone)
    warn = [r for r in caplog.records if "cluster_judge_ledger_large" in r.getMessage()]
    assert len(warn) == 1 and warn[0].levelno == logging.WARNING        # one WARN line a save, not an ERROR


def test_the_stored_shape_is_the_one_v1_6_74_reads():
    """Rollback: v1.6.74's load() reads key#0..15 → {"pairs": …} as plain JSON, and its readers index a / b directly."""
    store = MemoryStore()
    CJ.save(store, KEY, _ledger(500), NOW)
    for i in range(CJ.SHARDS):
        doc = store.get_source_state(f"{KEY}#{i}")
        assert set(doc) == {"pairs"}
        assert all({"a", "b", "verdict", "by", "at"} <= set(v) for v in doc["pairs"].values())


def test_a_young_shard_over_the_target_is_compacted_whole_before_anything_is_dropped():
    """A burst of verdicts inside COMPACT_DAYS (age compaction does nothing) is compacted, not dropped and re-judged."""
    pairs = _ledger(9000, days=Limits.CLUSTER_LEDGER_COMPACT_DAYS - 1)
    store = MemoryStore()
    out = CJ.save(store, KEY, pairs, NOW)
    got = CJ.load(store, KEY)
    assert max(_shards(store)) <= Limits.CLUSTER_SHARD_TARGET_BYTES and out["dropped"] == 0 and len(got) == 9000
    assert not any("evidence_a" in v for v in got.values())
