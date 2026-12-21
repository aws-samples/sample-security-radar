"""Take one source's stored copies out of their events (moves.drop_copies) — dry run by default.

  AWS_PROFILE=<profile> uv run python scripts/drop_copies.py --source crowdstrike [--apply]

A copy is a report of the same source and canonical URL as an earlier one in the same event (12-08: CrowdStrike's feed
gave a post a new guid per fetch — 2,657 reports of 32 posts). --apply refuses while a cycle is running (Process is the
single writer), writes every affected event row to build/backups/ first (the undo), then recomputes each event from the
reports it keeps. Copies stay stored, marked item.extra["duplicate_of"]. Follow with a full publish.
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from radar import moves, region
from radar.dynamo import DynamoStore
from radar.registry import BY_ID

SEGMENTS = 16


def source_item_ids(table, source_id: str) -> set[str]:
    """Every stored report of the source (a parallel scan of the item rows; a repair tool's query, not a cycle's)."""
    def seg(i: int) -> set[str]:
        out, kw = set(), {"Segment": i, "TotalSegments": SEGMENTS, "ProjectionExpression": "pk, d",
                          "FilterExpression": "begins_with(pk, :p) AND sk = :m",
                          "ExpressionAttributeValues": {":p": "ITEM#", ":m": "META"}}
        while True:
            r = table.scan(**kw)
            out |= {x["pk"][5:] for x in r["Items"] if json.loads(x["d"]).get("source_id") == source_id}
            if "LastEvaluatedKey" not in r:
                return out
            kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
    with ThreadPoolExecutor(SEGMENTS) as ex:
        return set().union(*ex.map(seg, range(SEGMENTS)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True)
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    if args.source not in BY_ID:
        ap.error(f"unknown source {args.source!r}")
    out = json.loads((ROOT / "build" / "outputs.json").read_text())["SecurityRadar"]
    sess = boto3.Session(region_name=region.name())
    table = sess.resource("dynamodb").Table(out["TableName"])
    store = DynamoStore(table)
    mine = source_item_ids(table, args.source)
    evs = [e for e in store.events_updated_since("2000-01-01T00:00:00Z") if mine & set(e.item_ids)]
    plan = [(e, moves.copies_in(store.get_items(e.item_ids))) for e in evs]
    plan = [(e, c) for e, c in plan if c]
    total = sum(len(c) for _, c in plan)
    for e, c in sorted(plan, key=lambda p: -len(p[1])):
        print(f"{e.event_id}  {len(e.item_ids):4d} → {len(e.item_ids) - len(c):4d}  {e.severity}  {e.title[:70]}")
    print(f"{args.source}: {len(mine)} stored reports, {total} copies in {len(plan)} events")
    if not args.apply:
        print("dry run — nothing written (add --apply)")
        return 0
    running = sess.client("stepfunctions").list_executions(stateMachineArn=out["StateMachineArn"],
                                                           statusFilter="RUNNING")["executions"]
    if running:
        print(f"refusing: a cycle is running ({running[0]['name']}) — Process is the single writer", file=sys.stderr)
        return 2
    now = datetime.now(UTC)
    bak = ROOT / "build" / "backups" / f"drop-copies-{args.source}-{now:%Y%m%dT%H%M%SZ}.jsonl.gz"
    bak.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(bak, "wt") as f:          # the undo: the event rows as they were
        for e, _ in plan:
            f.write(json.dumps(e.to_dict(), ensure_ascii=False) + "\n")
    print(f"backup: {bak} ({len(plan)} events)")
    done = sum(len(moves.drop_copies(store, e, now)) for e, _ in plan)
    print(f"applied: {done} copies taken out of {len(plan)} events. Next: a full publish.")
    return 0 if done == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
