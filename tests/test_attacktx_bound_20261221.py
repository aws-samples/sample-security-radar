"""Integration v1.6.75: one attack tx's stored receipt is bounded (attacktx.compact). Live 12-21 the row
SRC#__attacktx__#ev_b235299c6cb5adfe was 342 KB of DynamoDB's 400 KB: one BSC receipt with 951 Transfer logs. One more
tx would have failed the write. Over Limits.ATTACKTX_LOGS_MAX_BYTES a receipt keeps only what the breakdown reads;
the published section is the same. Built from the zkLink Nova receipts of tests/fixtures/attacktx (44 transfers,
45 tokens), repeated to the live size."""
from __future__ import annotations

import copy
import hashlib
import json

from test_attacktx import NOW, ZKLINK, event, llama, run, tape

from radar import attacktx, timeutil
from radar.limits import Limits
from radar.model import Event
from radar.store import MemoryStore


def _big(case: dict) -> dict:
    """The zkLink case with each receipt's logs repeated to ~950: same tokens and addresses, 22× the amounts."""
    big = copy.deepcopy(case)
    for d in big["txs"].values():
        logs = d["receipt"]["logs"]
        d["receipt"]["logs"] = (logs * (950 // max(len(logs), 1) + 1))[:950]
    return big


def _size(x: object) -> int:
    return len(json.dumps(x, separators=(",", ":")))


def test_a_huge_receipt_keeps_what_the_breakdown_reads_and_the_section_is_unchanged():
    case, meta, _ = run(ZKLINK, tape())
    big = _big(case)
    before = attacktx.doc(big, meta)
    small = {**big, "txs": {h: {**d, "receipt": attacktx.compact(d["receipt"]) or d["receipt"]} for h, d in big["txs"].items()}}
    assert all("logs" not in d["receipt"] for d in small["txs"].values())       # every receipt here is over the bound
    assert attacktx.doc(small, meta) == before                                  # the page reads the same
    for d in small["txs"].values():
        assert _size(d["receipt"]) < Limits.ATTACKTX_LOGS_MAX_BYTES
    assert _size(big) > 250_000 and _size(small) < 40_000


def test_a_receipt_within_the_bound_is_stored_as_it_is():
    case, _, _ = run(ZKLINK, tape())
    for d in case["txs"].values():
        assert attacktx.compact(d["receipt"]) is None and "logs" in d["receipt"]


def test_the_kept_tokens_are_capped_most_moved_first(monkeypatch):
    case, meta, _ = run(ZKLINK, tape())
    monkeypatch.setattr(Limits, "ATTACKTX_LOGS_MAX_BYTES", 0)
    monkeypatch.setattr(Limits, "ATTACKTX_SUMMARY_TOKENS", 3)
    (h, d), *_ = sorted(case["txs"].items())
    small = attacktx.compact(d["receipt"])
    assert small is not None and len(small["moves"]["tokens"]) <= 3
    full = attacktx.breakdown(h, d["chain"], d["receipt"], d["t"], meta)
    cut = attacktx.breakdown(h, d["chain"], small, d["t"], meta)
    assert cut["tokens_total"] == full["tokens_total"] and cut["transfers"] == full["transfers"]
    assert [t["transfers"] for t in cut["tokens"]] == sorted((t["transfers"] for t in full["tokens"]), reverse=True)[:len(cut["tokens"])]


def test_the_station_compacts_a_stored_huge_receipt_without_a_call_and_writes_the_row(monkeypatch):
    case, meta, _ = run(ZKLINK, tape())
    monkeypatch.setattr(Limits, "ATTACKTX_CALLS_PER_CYCLE", 0)          # no budget: compacting needs no call
    monkeypatch.setattr(Limits, "ATTACKTX_PRICE_CALLS_PER_CYCLE", 0)
    store = MemoryStore()
    e = event(ZKLINK)
    store.put_event(Event(event_id=ZKLINK, domain="web3", title=e.title, first_seen=e.first_seen, last_updated=timeutil.iso(NOW),
                          item_ids=[], keys=[], tx=e.tx))
    big = _big(case)
    before = attacktx.doc(big, meta)
    big["digest"] = hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest()[:16]   # the page is current
    store.put_source_state(attacktx.TOKEN_KEY, meta)
    store.put_source_state(attacktx.case_key(ZKLINK), big)
    calls, puts, real = tape(), [], store.put_source_state
    monkeypatch.setattr(store, "put_source_state", lambda k, v: puts.append(k) or real(k, v))
    attacktx.cycle(store, NOW, calls, llama())
    assert puts == [attacktx.case_key(ZKLINK)]          # the page is unchanged, the smaller row is still written
    stored = store.get_source_state(attacktx.case_key(ZKLINK))
    assert all("moves" in d["receipt"] for d in stored["txs"].values())
    assert _size(stored) < 60_000 and attacktx.doc(stored, meta) == before
    assert calls.calls == []                                                    # compacted from what was stored


def test_a_receipt_read_over_the_bound_is_stored_compacted(monkeypatch):
    _, meta, full_doc = run(ZKLINK, tape())
    monkeypatch.setattr(Limits, "ATTACKTX_LOGS_MAX_BYTES", 0)        # every receipt is "huge"
    case, _, doc = run(ZKLINK, tape(), meta=dict(meta))
    assert all("logs" not in d["receipt"] and "moves" in d["receipt"] for d in case["txs"].values())
    assert doc == full_doc
