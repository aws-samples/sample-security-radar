"""R1.5 step 1 — DRY RUN: re-normalize stored items from their raw batches under today's rules, and show what would change.

Why (Neo 2026-11-18, 「把优先级提前」): an item's judgement (exploited / kev / poc, keys, domain, eventful) is made once, at
normalize, from the raw text — and only the first Limits.ITEM_TEXT_MAX characters are kept. A rule fixed later cannot
reach a sentence beyond them: Tenable's Java4Shell FAQ said 「not listed in … Known Exploited Vulnerabilities」 past the
cut, the old rule read it as exploited, and recompute kept believing it (repaired by hand). The raw batches keep the
whole text (raw/<day>/<slot>/<source>.jsonl), so the cure is to normalize them again.

By default this script writes NOTHING (only --apply-signals writes, and refuses while a cycle runs). It reads the raw batches of a window, re-normalizes each item it finds in the store, and
reports per field what would change; then, for every event holding a changed item, recomputes the event with the new
items and reports exploitation / severity / level / first report / CVE changes. Key changes are listed as "would
re-cluster" — membership is decided by a replay, not here. Step 2 (after Neo has read the report) writes per event.

  uv run python scripts/renormalize.py --since 2026-10-23 --report build/renormalize.json

Per event (12-22: a repair is audited and applied one event at a time, never as a blanket reclassify):

  uv run python scripts/renormalize.py --event ev_…            # dry run: each report before / after, the event's severity
  uv run python scripts/renormalize.py --event ev_… --apply    # writes that event's reports and the event, nothing else

--event re-normalizes only that event's reports from their own raw captures (the source's batches of the days the
report was seen) and rewrites their derived marks — signals, eventful, the digest / roundup flags — never keys or domain
(those re-cluster). It refuses when the event would become P0, or when the event has a notice row (someone was told
about it: the station's rules decide what follows, not a repair).
"""
from __future__ import annotations

import argparse
import collections
import copy
import json
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from radar import pipeline, region, timeutil
from radar.dynamo import DynamoStore
from radar.model import RawItem
from radar.registry import BY_ID

FIELDS = ("signals", "keys", "domain", "eventful", "entity", "digest", "roundup")
EVENT_FIELDS = ("exploitation", "severity", "level", "first_seen", "cves")


def _view(it) -> dict:
    return {"signals": {k: it.signals.get(k) for k in ("exploited", "kev", "poc", "amount_usd")},
            "keys": sorted(it.keys), "domain": it.domain, "eventful": it.eventful, "entity": it.entity,
            "published_at": it.published_at, "digest": bool(it.extra.get("digest")),
            "roundup": bool(it.extra.get("roundup"))}


def _slot_time(key: str) -> datetime:
    slot = key.split("/")[2]
    return timeutil.parse(slot) or datetime.now(UTC)


def wait_for_gap(is_running: Callable[[], bool], budget_s: float, poll_s: float = 5.0,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> bool:
    """True once no cycle is running, within budget_s seconds (0 = check once). 12-08: cycles start every 5 minutes and a
    full one runs ~13, so the gaps are 30 s – 4 min while this script's read takes 20+ — a check made only at write time
    (the old behaviour) refused every run. The write itself takes seconds, so waiting for a gap after the read is enough."""
    end = clock() + budget_s
    while is_running():
        if clock() >= end:
            return False
        sleep(poll_s)
    return True


MARKS = ("signals", "eventful", "digest", "roundup")     # what --event rewrites (keys / domain re-cluster: not here)
SEVERITY_FIELDS = ("severity", "level", "exploitation", "title", "amount_usd_latest")


def _pick(old, captures: list[tuple[str, RawItem]]):
    """The capture whose normalized text and title ARE the stored ones (as main(): another capture's difference would be
    a content change, not a rule change), normalized, or None."""
    for key, r in captures:
        new = pipeline.normalize(r, BY_ID[r.source_id], _slot_time(key))
        if new.text == old.text and r.title[:300] == old.title:
            return new
    return None


def event_plan(ev, stored: list, captures: dict[str, list[tuple[str, RawItem]]], notice_rows: dict[str, dict],
               now: datetime) -> dict:
    """One event's repair, computed and not written: each report's derived marks before / after (re-normalized from
    its own raw capture), the event recomputed from the stored and from the patched reports, and why it would be
    refused. `notice_rows`: the event's notify rows (notify_station.state_key → row), empty when nobody was told."""
    rows, patched = [], {}
    for old in stored:
        new = _pick(old, captures.get(old.item_id) or [])
        if new is None:
            rows.append({"item": old.item_id, "title": old.title[:90], "capture": "none matching the stored text"})
            continue
        a_, b_ = _view(old), _view(new)
        diff = {f: [a_[f], b_[f]] for f in MARKS if a_[f] != b_[f]}
        rows.append({"item": old.item_id, "title": old.title[:90], "changes": diff})
        if diff:
            p = copy.deepcopy(old)
            p.signals, p.eventful = dict(new.signals), new.eventful
            # the flags follow today's rule both ways (normalize sets them only when true)
            p.extra = {**{k: v for k, v in old.extra.items() if k not in ("digest", "roundup")},
                       **{k: True for k in ("digest", "roundup") if new.extra.get(k)},
                       "renormalized_at": timeutil.iso(now)}
            patched[old.item_id] = p
    before = pipeline.recompute(copy.deepcopy(ev), stored, now)
    after = pipeline.recompute(copy.deepcopy(ev), [patched.get(i.item_id, i) for i in stored], now)
    event = {f: [getattr(ev, f), getattr(before, f), getattr(after, f)] for f in SEVERITY_FIELDS}
    refused = None
    if after.severity == "P0":
        refused = {"error": "would_become_p0", "message": "the repair would make the event P0 — that is the station's "
                   "decision, not a repair's", "actual": after.severity, "limit": "P1 or lower"}
    elif notice_rows:
        refused = {"error": "event_has_notices", "message": "a subscriber was told about this event; a repair must not "
                   "change what the station tells them", "actual": sorted(notice_rows), "limit": "no notify row"}
    return {"event_id": ev.event_id, "items": rows, "event": event, "patched": patched, "after": after,
            "refused": refused, "writes": bool(patched) and refused is None}


def apply_plan(store, plan: dict, now: datetime) -> int:
    """Write one event_plan: its patched reports, then the event (timeline: what changed, and 「repaired」). Returns
    the number of reports written; a refused or empty plan writes nothing."""
    if not plan["writes"]:      # refused, or no report's marks change
        return 0
    for p in plan["patched"].values():
        store.put_item(p)
    was = store.get_event(plan["event_id"])
    ev = plan["after"]
    at = timeutil.iso(now)
    ev.timeline = sorted([*(was.timeline if was else []), *pipeline._timeline_diff(was, ev, at, None),
                          {"at": at, "kind": "repaired", "from": None, "to": ev.level, "item_id": None}],
                         key=lambda t: t["at"])
    store.put_event(ev)
    return len(plan["patched"])


def notice_rows(store, event_id: str) -> dict[str, dict] | None:
    """The event's notify rows, for every subscription the station's status row lists; None when that row lists none
    (the check could not run — never read as 「nobody was told」)."""
    from radar import notify_station
    subs = sorted(store.get_source_state(notify_station.STATUS_KEY).get("subscriptions") or {})
    if not subs:
        return None
    got = store.get_source_states([notify_station.state_key(event_id, s) for s in subs])
    return {k: v for k, v in got.items() if v}


def _captures(s3, bucket: str, items: list) -> dict[str, list[tuple[str, RawItem]]]:
    """Each report's raw captures: its source's batches of the days it was published, first fetched and last fetched."""
    want = {it.item_id: it for it in items}
    out: dict[str, list[tuple[str, RawItem]]] = {}
    for day, sid in sorted({(d[:10], it.source_id) for it in items
                            for d in (it.published_at, it.fetched_at, it.extra.get("first_fetched_at") or "") if d}):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"raw/{day}/"):
            for o in page.get("Contents", []):
                if not o["Key"].endswith(f"/{sid}.jsonl"):
                    continue
                body = s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read().decode("utf-8", "replace")
                for line in body.splitlines():
                    try:
                        r = RawItem.from_dict(json.loads(line))
                    except (ValueError, TypeError, KeyError):
                        continue
                    if r.source_id not in BY_ID:
                        continue
                    iid = pipeline.normalize(r, BY_ID[r.source_id], _slot_time(o["Key"])).item_id
                    if iid in want:
                        out.setdefault(iid, []).append((o["Key"], r))
    return out


def main_event(a, sess, out, store) -> int:
    s3 = sess.client("s3")
    bucket = next(v for k, v in out.items() if "Raw" in k and "Bucket" in k)
    ev = store.get_event(a.event)
    if ev is None:
        print(f"no such event: {a.event}", file=sys.stderr)
        return 1
    stored = store.get_items(ev.item_ids)
    rows = notice_rows(store, ev.event_id)
    if rows is None:
        print("refusing: the notify status row lists no subscription, so the event's notices cannot be checked",
              file=sys.stderr)
        return 2
    now = datetime.now(UTC)
    plan = event_plan(ev, stored, _captures(s3, bucket, stored), rows, now)
    for r in plan["items"]:
        print(f"report {r['item']}  {r['title']}\n        {r.get('capture') or json.dumps(r['changes'], ensure_ascii=False)}")
    for f, (stored_v, before_v, after_v) in plan["event"].items():
        print(f"event  {f:18s} stored {stored_v!s:40.40s} recomputed {before_v!s:40.40s} after {after_v!s:.40s}")
    report = {k: plan[k] for k in ("event_id", "items", "event", "refused", "writes")}
    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text(json.dumps(report, ensure_ascii=False, indent=1, default=str))
    if plan["refused"]:
        print(f"refused: {json.dumps(plan['refused'], ensure_ascii=False)}", file=sys.stderr)
        return 3
    if not a.apply:
        print(f"dry run — nothing written ({len(plan['patched'])} reports would be; add --apply) · report {a.report}")
        return 0
    if not plan["writes"]:
        print("nothing to write: no report's marks change")
        return 0
    sfn = sess.client("stepfunctions")
    def running() -> bool:
        return bool(sfn.list_executions(stateMachineArn=out["StateMachineArn"], statusFilter="RUNNING")["executions"])
    if not wait_for_gap(running, a.wait_gap):
        print("refusing: a cycle is running — Process is the single writer; nothing written", file=sys.stderr)
        return 2
    now_ev = store.get_event(ev.event_id)
    if now_ev is None or now_ev.item_ids != ev.item_ids or now_ev.last_updated != ev.last_updated:
        print("refusing: the event changed since it was read; run again", file=sys.stderr)
        return 2
    n = apply_plan(store, plan, now)
    after_rows = notice_rows(store, ev.event_id)
    print(f"applied: {n} reports and {ev.event_id} · notify rows {'unchanged' if after_rows == rows else 'CHANGED'}. "
          "Next: a full publish.")
    return 0 if after_rows == rows else 4


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", help="YYYY-MM-DD, first raw day (a window run)")
    ap.add_argument("--event", help="one event: re-normalize its reports only (dry run unless --apply)")
    ap.add_argument("--apply", action="store_true", help="with --event: write that event's reports and the event")
    ap.add_argument("--until", default=None, help="YYYY-MM-DD, last raw day (default today)")
    ap.add_argument("--report", default=None, help="default build/renormalize.json (--event: build/renormalize-<event>.json)")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--recluster-plan", action="store_true",
                    help="step 2, batch 2 (dry run): re-cluster, in memory, the reports of every event whose keys change, "
                         "and report how each live event would end up (intact / split / merged)")
    ap.add_argument("--apply-signals", action="store_true",
                    help="step 2, batch 1: write the judgement fields only (signals, digest / roundup flags) of changed items "
                         "and the recomputed events — keys and domain stay (no re-clustering); refuses while a cycle runs")
    ap.add_argument("--wait-gap", type=float, default=0.0, metavar="SECONDS",
                    help="with --apply-signals: after the read, wait up to SECONDS for a gap between cycles before writing "
                         "(default 0 = check once and refuse)")
    a = ap.parse_args()
    if bool(a.event) == bool(a.since):
        ap.error("give either --since (a window) or --event (one event)")
    if a.apply and not a.event:
        ap.error("--apply goes with --event (a window writes with --apply-signals)")
    a.report = a.report or str(ROOT / "build" / (f"renormalize-{a.event}.json" if a.event else "renormalize.json"))
    out = json.loads((ROOT / "build" / "outputs.json").read_text())["SecurityRadar"]
    sess = boto3.Session(region_name=region.name())
    store = DynamoStore(sess.resource("dynamodb").Table(out["TableName"]))
    if a.event:
        return main_event(a, sess, out, store)
    s3 = sess.client("s3")
    bucket = next(v for k, v in out.items() if "Raw" in k and "Bucket" in k)

    days = sorted(p["Prefix"].split("/")[1] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="raw/", Delimiter="/") for p in page.get("CommonPrefixes", []))
    days = [d for d in days if d >= a.since and (a.until is None or d <= a.until)]
    keys_ = [o["Key"] for d in days for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"raw/{d}/")
             for o in page.get("Contents", [])]
    print(f"raw days {days[0] if days else '-'} … {days[-1] if days else '-'}: {len(keys_)} batches", file=sys.stderr)

    def load(key: str) -> list[tuple[str, RawItem]]:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8", "replace")
        rows = []
        for line in body.splitlines():
            if line.strip():
                try:
                    rows.append((key, RawItem.from_dict(json.loads(line))))
                except (ValueError, TypeError, KeyError):
                    continue
        return rows

    raws: dict[str, tuple[str, RawItem]] = {}
    with ThreadPoolExecutor(a.workers) as ex:
        for rows in ex.map(load, keys_):
            for key, r in rows:
                src = BY_ID.get(r.source_id)
                if src is None:
                    continue
                it = pipeline.normalize(r, src, _slot_time(key))
                raws.setdefault(it.item_id, []).append((key, r))     # every capture: the one matching the stored text wins
    print(f"raw items: {len(raws)}", file=sys.stderr)

    stored: dict[str, object] = {}
    ids = sorted(raws)
    for i in range(0, len(ids), 100):
        for it in store.get_items(ids[i:i + 100]):
            stored[it.item_id] = it
    field_changes: collections.Counter[str] = collections.Counter()
    unmatched = 0
    matched: dict[str, tuple[str, RawItem]] = {}
    exploited_flips: list[dict] = []
    changed_items: dict[str, object] = {}
    for iid, old in stored.items():
        # the capture whose text IS the stored one (a feed revises an entry; Google News reuses a guid): comparing another
        # capture would report a rule change that is a content change (the first full run: Chrome, gn_0day)
        pick = next(((k, r) for k, r in raws[iid]
                     if pipeline.normalize(r, BY_ID[r.source_id], _slot_time(k)).text == old.text
                     and r.title[:300] == old.title), None)
        if pick is None:
            unmatched += 1
            continue
        key, r = pick
        matched[iid] = (key, r)
        new = pipeline.normalize(r, BY_ID[r.source_id], _slot_time(key))
        # identity, capture time and the FIRST publication time are not judgements: a source that revises (MSRC) gives a
        # later date in a later capture, and the stored item keeps the first one (the 1-day trial moved 95 first reports)
        new.item_id, new.fetched_at, new.published_at = old.item_id, old.fetched_at, old.published_at
        new.extra = {**old.extra, **{k: v for k, v in new.extra.items() if k in ("digest", "roundup")}}
        a_, b_ = _view(old), _view(new)
        diff = [f for f in FIELDS if a_[f] != b_[f]]
        if not diff:
            continue
        for f in diff:
            field_changes[f] += 1
        if a_["signals"]["exploited"] != b_["signals"]["exploited"]:
            exploited_flips.append({"item": iid, "source": old.source_id, "title": old.title[:90],
                                    "from": a_["signals"]["exploited"], "to": b_["signals"]["exploited"],
                                    "stored_chars": len(old.text), "raw_chars": len(r.text or "")})
        changed_items[iid] = new

    since = timeutil.iso(timeutil.parse(a.since + "T00:00:00Z"))
    events = store.events_updated_since(since)
    owner = {i: e for e in events for i in e.item_ids}
    touched = {owner[i].event_id: owner[i] for i in changed_items if i in owner}
    now = datetime.now(UTC)
    event_changes = []
    for eid, ev in sorted(touched.items()):
        items = [changed_items.get(it.item_id, it) for it in store.get_items(ev.item_ids)]
        old_items = store.get_items(ev.item_ids)
        before = pipeline.recompute(copy.deepcopy(ev), old_items, now)
        after = pipeline.recompute(copy.deepcopy(ev), items, now)
        d = {f: [getattr(before, f), getattr(after, f)] for f in EVENT_FIELDS if getattr(before, f) != getattr(after, f)}
        rekey = any(set(changed_items[i].keys) != set(next(o for o in old_items if o.item_id == i).keys)
                    for i in ev.item_ids if i in changed_items)
        if d or rekey:
            event_changes.append({"event_id": eid, "domain": ev.domain, "title": ev.title[:80], "items": len(ev.item_ids),
                                  "changes": d, "would_recluster": rekey})

    # batch 1: the judgement fields only — keys / domain changes re-cluster and wait for their own replay
    patched: dict[str, object] = {}
    for iid, new in changed_items.items():
        old = stored[iid]
        flags = {k: new.extra.get(k) for k in ("digest", "roundup")}
        if new.signals != old.signals or any(bool(old.extra.get(k)) != bool(v) for k, v in flags.items()):
            p = copy.deepcopy(old)
            p.signals = dict(new.signals)
            p.extra = {**old.extra, **{k: v for k, v in flags.items() if v is not None},
                       "renormalized_at": timeutil.iso(now)}
            patched[iid] = p
    sig_events = {owner[i].event_id: owner[i] for i in patched if i in owner}
    signal_changes, writes = [], []
    for eid, ev in sorted(sig_events.items()):
        old_items = store.get_items(ev.item_ids)
        before = pipeline.recompute(copy.deepcopy(ev), old_items, now)
        after = pipeline.recompute(copy.deepcopy(ev), [patched.get(i.item_id, i) for i in old_items], now)
        d = {f: [getattr(before, f), getattr(after, f)] for f in EVENT_FIELDS if getattr(before, f) != getattr(after, f)}
        if d:      # an event the patch does not move is not rewritten (its timeline stays clean)
            signal_changes.append({"event_id": eid, "title": ev.title[:80], "changes": d})
            writes.append(after)
    if a.apply_signals:
        sfn = sess.client("stepfunctions")
        def running() -> bool:
            return bool(sfn.list_executions(stateMachineArn=out["StateMachineArn"], statusFilter="RUNNING")["executions"])
        if not wait_for_gap(running, a.wait_gap):
            print(f"refusing: a cycle was running for all of --wait-gap {a.wait_gap:.0f}s — Process is the single writer; "
                  "nothing written", file=sys.stderr)
            return 2
        for p in patched.values():
            store.put_item(p)
        for ev in writes:
            ev.timeline = [*(ev.timeline or []), {"at": timeutil.iso(now), "kind": "repaired", "from": None, "to": ev.level,
                                                  "item_id": None}]
            store.put_event(ev)
        print(f"applied: {len(patched)} items, {len(writes)} events. Next: a full publish.", file=sys.stderr)

    plan = None
    if a.recluster_plan:
        from radar.store import MemoryStore
        moving = [c["event_id"] for c in event_changes if c["would_recluster"]]
        evs = {e.event_id: e for e in events if e.event_id in set(moving)}
        covered = {eid: ev for eid, ev in evs.items() if all(i in matched for i in ev.item_ids)}
        mem = MemoryStore()
        raws_in = sorted((matched[i][1] for ev in covered.values() for i in ev.item_ids),
                         key=lambda r: r.published_at or now)
        pipeline.ingest(raws_in, mem, now)
        where = {i: eid for eid, e in mem.events.items() for i in e["item_ids"]}
        outcome = collections.Counter()
        rows = []
        for eid, ev in sorted(covered.items()):
            dest = collections.Counter(where.get(i, "-") for i in ev.item_ids)
            # a new event holding this event's items together with another live event's items ⇒ merged
            others = {owner[i].event_id for d_ in dest for i in (mem.events.get(d_) or {}).get("item_ids", [])
                      if i in owner and owner[i].event_id != eid}
            kind = "intact" if len(dest) == 1 and not others else ("split" if len(dest) > 1 else "merged")
            outcome[kind] += 1
            if kind != "intact":
                rows.append({"event_id": eid, "title": ev.title[:80], "items": len(ev.item_ids), "outcome": kind,
                             "into": dict(dest.most_common(4)), "with": sorted(others)[:4]})
        plan = {"events": len(moving), "fully_covered": len(covered), "outcome": dict(outcome), "changes": rows}
        print(f"recluster plan: {len(covered)}/{len(moving)} events covered by raw · {dict(outcome)}")

    sev = collections.Counter(f"{c['changes']['severity'][0]}→{c['changes']['severity'][1]}"
                              for c in event_changes if "severity" in c["changes"])
    report = {"generated_at": timeutil.iso(now), "window": {"since": a.since, "until": a.until or "today", "raw_days": len(days),
              "batches": len(keys_)}, "raw_items": len(raws), "stored_items_found": len(stored),
              "items_changed": len(changed_items), "items_without_matching_capture": unmatched, "field_changes": dict(field_changes),
              "exploited_flips": exploited_flips, "events_touched": len(touched), "event_changes": event_changes,
              "severity_moves": dict(sev),
              "recluster_plan": plan,
              "signals_batch": {"items": len(patched), "events": len(sig_events), "event_changes": signal_changes,
                                "applied": bool(a.apply_signals)},
              "not_covered": "events first seen before the oldest raw day keep their items as stored"}
    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text(json.dumps(report, ensure_ascii=False, indent=1))
    print(json.dumps({k: report[k] for k in ("window", "raw_items", "stored_items_found", "items_changed",
                                             "items_without_matching_capture", "field_changes",
                                             "events_touched", "severity_moves")}, ensure_ascii=False))
    print(f"signals batch: {len(patched)} items, {len(sig_events)} events, {len(signal_changes)} with event changes"
          f"{' (APPLIED)' if a.apply_signals else ' (dry run)'}")
    print(f"exploited flips: {len(exploited_flips)} · events with changes: {len(event_changes)} "
          f"(would re-cluster: {sum(c['would_recluster'] for c in event_changes)}) · report {a.report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
