"""Re-cluster recent events with the current pipeline (repair after a clustering fix, e.g. commit 1799544).
Web3 by default; `--domain vuln` (2026-10-31: an Arista + Collabora event merged under the pre-10-27 rules) re-plays
vulnerability events without re-keying (their keys are CVEs / URLs, unchanged by the free-text rules).

  AWS_PROFILE=<profile> uv run python scripts/recluster_web3.py --since 2026-10-26            # dry run: print the plan
  AWS_PROFILE=<profile> uv run python scripts/recluster_web3.py --since 2026-10-26 --apply    # write it

What it does: takes every web3 event updated since --since, re-keys their stored items with the current free-text rules
(pipeline.web3_text_keys — items keep their strong keys), replays them in arrival order through pipeline.attach into a
scratch MemoryStore, and writes back only the difference: changed/new events, removed events, their key-index rows.
Event ids are deterministic (seeded by the first item), so an event whose story did not change keeps its id and
timeline. A removed event's respond state (AWS job records) moves to the event that now holds its first item.
Run it between cycles (it refuses while a Step Functions cycle is running) and follow with a full publish.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import boto3
from boto3.dynamodb.conditions import Key

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from radar import keys, pipeline, publish, region, removals, respond, signals, timeutil
from radar.dynamo import DynamoStore
from radar.model import Event, Item, RawItem
from radar.registry import BY_ID
from radar.store import MemoryStore

TEXT_PREFIXES = ("tok:", "tt:")


def reclassify(it: Item) -> Item:
    """--reclassify: is the report still eventful under today's rules? The same pipeline.normalize the collector runs,
    on the report's own title / text / links / structured fields; only `eventful` is taken back (id, times, keys, pin
    stay — keys follow rekey / reextract). Neo 2026-11-17: BitMine's unrealised loss, a whale's closed position and
    Dunamu's Q3 result were stored as eventful under the old "loss" rule; replayed as context they open no event and
    their events leave the site (radar.removals). A tweet's tier comes from its author handle, which is not stored:
    it is judged by the incident rule alone (the rule that changed) — eventful only while its text is still an incident."""
    if BY_ID[it.source_id].parser == "twitterapi":
        it.eventful = it.eventful and signals.web3_incident(f"{it.title}\n{it.text}")
        return it
    raw = RawItem(source_id=it.source_id, url=it.url, title=it.title, text=it.text,
                  published_at=timeutil.parse(it.published_at), links=list(it.links), extra=dict(it.extra))
    it.eventful = pipeline.normalize(raw, BY_ID[it.source_id], timeutil.parse(it.fetched_at) or timeutil.now()).eventful
    if pipeline.stale_on_arrival(it):                  # as ingest decides it: an archive entry stays on its own
        it.eventful = False
        it.extra["stale_on_arrival"] = True
    return it


def rekey(it: Item) -> Item:
    """Stored keys were computed by the old rules: recompute the name-derived ones (structured victim ent:, or the
    free-text tok:/tt: of an item without one), keep every other key — same branches as pipeline.normalize."""
    if BY_ID[it.source_id].parser == "twitterapi":      # C4 F1: a tweet's cited article is now a key of its own
        it.keys = sorted(set(it.keys) | set(pipeline.cited_article_keys(it.links)))
    # ae4445c: tx forms the extractor learned later (Phalcon path links) — same call as pipeline.normalize; tx found
    # earlier (incl. DeFiHackLabs PoC attack_tx) are kept
    have = {t["hash"] for t in it.extra.get("tx") or []}
    new = [t for t in keys.tx_refs(f"{it.title}\n{it.text}\n" + "\n".join(it.links)) if t["hash"] not in have]
    if new:
        it.extra = {**it.extra, "tx": [*(it.extra.get("tx") or []), *new]}
        it.keys = sorted(set(it.keys) | {f"tx:{t['hash']}" for t in new})
    if it.domain == "incident" and signals.security_event(it.title) and "amount_usd" not in it.extra \
            and not signals.is_roundup_report(it.title):
        # same as normalize: an incident report's headline loss is an amt: key too (The Block's 「French bank Crédit
        # Mutuel Arkéa exploited for over $133 million」 must meet the web3 Arkéa event)
        it.keys = sorted({k for k in it.keys if not k.startswith("amt:")}
                         | set(pipeline.amount_keys(signals.loss_amounts(it.title, None))))
    if BY_ID[it.source_id].parser == "rolie":         # d609505: one CSAF advisory keys all its own CVEs (no ≤ 3 cap)
        it.keys = sorted(set(it.keys) | {f"cve:{c}" for c in it.extra.get("cves") or []})
    if it.domain != "web3":
        # same as normalize: outside web3 the free-text keys are the headline's named tokens (keys.named_tokens) —
        # recomputed, so a rule change there (an advisory number's prefix is no name) reaches stored items
        it.keys = sorted({k for k in it.keys if not k.startswith("tok:")} | {f"tok:{t}" for t in keys.named_tokens(it.title)})
        return it
    reextract(it)
    kept = [k for k in it.keys if not k.startswith((*TEXT_PREFIXES, "ent:"))]
    if it.entity:
        ent = keys.entity_key(it.entity)
        it.keys = sorted(set(kept) | ({f"ent:{ent}"} if ent else set()))
    else:
        it.keys = sorted(set(kept) | set(pipeline.web3_text_keys(it.title, f"{it.title}\n{it.text}")))
    return it


def reextract(it: Item) -> None:
    """A prose report's loss figure under the current rules (2026-11-04: signals.loss_amount — the stated loss, not the
    largest number: PANews' 「…资产规模达2350亿美元」 had stored $235B), the same call as pipeline.normalize, plus its amt:
    keys. A hack database's structured amount is never touched. History points equal to the old value follow it."""
    if it.extra.get("amount_usd") is not None:        # structured: the figure stays, it only gains its amt: key
        it.keys = sorted({k for k in it.keys if not k.startswith("amt:")}
                         | set(pipeline.amount_keys([float(it.extra["amount_usd"])])))
        return
    if "amount_usd" in it.extra or not signals.web3_incident(f"{it.title}\n{it.text}"):
        return
    old, new = it.signals.get("amount_usd"), signals.loss_amount(it.title, it.text)
    if new != old:
        it.signals = {**it.signals, "amount_usd": new}
        hist = it.extra.get("amount_history") or []
        it.extra = {**it.extra, "amount_history": [{**p, "value": new} if p.get("value") == old else p for p in hist
                                                   if new is not None or p.get("value") != old]}
    title_keys = [] if signals.is_roundup_report(it.title) else pipeline.amount_keys(signals.loss_amounts(it.title, None))
    it.keys = sorted({k for k in it.keys if not k.startswith("amt:")} | set(title_keys))   # same rule as normalize


def replay(items: list[Item], now) -> MemoryStore:
    mem = MemoryStore()
    res = pipeline.IngestResult()
    for it in sorted(items, key=lambda i: (i.fetched_at, i.published_at, i.item_id)):
        mem.put_item(it)
        pipeline.attach(it, mem, it.fetched_at, now, res)
    return mem


def adopt(old: dict[str, Event], new: dict[str, Event], by_id: dict[str, Item], now, leave_context: bool = False) -> None:
    """Items the replay leaves unattached keep their story: a context-only report (or one revised into one after it
    attached — live: Odaily's 「Specter：已冻结币安黑客资金…」) can only attach through hard links on replay, but it was
    in an event, so it goes to the new event holding most of that event's items. Never drop a report."""
    placed = {i for ev in new.values() for i in ev.item_ids}
    # … except an archive entry (pipeline.stale_on_arrival): it is left out on purpose — attached, it rewrites a current
    # event's first report and CVE list (12-01: 20 ALAS2023 bulletins of 2025-06 in the Git RCE event)
    archive = {i for oev in old.values() for i in oev.item_ids if i in by_id and by_id[i].extra.get("stale_on_arrival")}
    if archive - placed:
        print(f"  {len(archive - placed)} archive item(s) (stale on arrival) left unattached")
    placed |= archive
    for oev in old.values():
        orphans = [i for i in oev.item_ids if i not in placed and i in by_id]
        # --leave-context: a context report today's rules attach nowhere stays out, as the live cycle leaves a new one
        # (12-09: ev_3920146e28fed33e — 283 of 354 market reports chained in before the 12-08 own-page fix; adopted,
        # their lent keys stay indexed and the event kept growing). Stored, in no event; eventful orphans still adopted.
        if leave_context and (ctx := [i for i in orphans if not by_id[i].eventful]):
            print(f"  {len(ctx)} context report(s) of {oev.event_id} attach nowhere today — left out (--leave-context)")
            placed |= set(ctx)
            orphans = [i for i in orphans if by_id[i].eventful]
        if not orphans:
            continue
        home = max(new.values(), key=lambda ev: len(set(ev.item_ids) & set(oev.item_ids)), default=None)
        if home is None or not set(home.item_ids) & set(oev.item_ids):
            print(f"  ! {len(orphans)} item(s) of {oev.event_id} have no successor event — left unattached")
            continue
        its = [by_id[i] for i in home.item_ids + orphans if i in by_id]
        new[home.event_id] = pipeline.recompute(home, its, now)
        placed |= set(orphans)


def fold_strays(new: dict[str, Event], by_id: dict[str, Item], now, old: dict[str, Event] | None = None) -> None:
    """Targeted repair only: a one-report event without a CVE that the replay split off (2026-10-31: SecurityWeek's
    "Attackers Exploit Third Arista VCO Zero-Day" — no CVE, no shared token) rejoins the largest successor, as it
    was in the repaired event. Never applied to a domain-wide replay (there a one-report event is a real event)."""
    strays = [eid for eid, ev in new.items() if len(ev.item_ids) == 1 and not ev.cves]
    rest = [ev for eid, ev in new.items() if eid not in strays]
    if not rest:
        return
    home = max(rest, key=lambda ev: len(ev.item_ids))
    # only a stray that shares a key with its new home (2026-11-04 dry run: eleven unrelated events passed together —
    # GMO, PrimeFinance, Cysic … — all folded into Binance). An unrelated stray stays its own event.
    # only a stray that was in home's old event ("as it was") or shares a key with it (2026-11-04 dry run: eleven
    # unrelated events passed together — GMO, PrimeFinance, Cysic … — were all folded into Binance)
    was_with = {i for ev in (old or {}).values() if set(ev.item_ids) & set(home.item_ids) for i in ev.item_ids}
    strays = [eid for eid in strays if set(new[eid].item_ids) & was_with
              or set(new[eid].keys) & set(home.keys) - {k for k in home.keys if k.startswith("url:")}]
    for eid in strays:
        ids = home.item_ids + new.pop(eid).item_ids
        home = pipeline.recompute(home, [by_id[i] for i in ids if i in by_id], now)
    new[home.event_id] = home


def keep_ids(old: dict[str, Event], new: dict[str, Event]) -> list[tuple[str, str]]:
    """Targeted repair only: a repaired event's id stays with the story its page and notices were about — the part
    whose title is the event's title, else the part holding most of its reports (ties: the earliest first report).
    If another part holds the id (it was seeded by its first report), the two swap ids. Ids are seeded by an event's
    first report, and a split moves that report to whichever story it belongs to:
      · 12-03 dry run, CyberConnect (72 reports, a Lark P0 thread): its first report was a merged-in OpenJDK story, the
        id would have been removed and the thread told the story moved to OpenJDK;
      · Gonka AI (40): the id stayed on a 6-report Abraxas story, and Gonka's page, threads and job records with it;
      · React RSC (180): React keeps the id with 34 reports — the title subscribers saw — and PHP2Shell its own 145.
    Returns the renames as (replay id, written id); `new` is renamed in place."""
    import dataclasses
    renamed: list[tuple[str, str]] = []
    for oid, was in old.items():
        mine = set(was.item_ids)
        taken = {to for _, to in renamed}
        parts = [e for e in new.values() if mine & set(e.item_ids)
                 and (e.event_id == oid or (e.event_id not in old and e.event_id not in taken))]
        if not parts:
            continue
        titled = [e for e in parts if e.title == was.title]
        owner = titled[0] if len(titled) == 1 else min(parts, key=lambda e: (-len(mine & set(e.item_ids)), e.first_seen))
        if owner.event_id == oid:
            continue
        rid, holder = owner.event_id, new.pop(oid, None)
        new[oid] = dataclasses.replace(new.pop(rid), event_id=oid)
        renamed.append((rid, oid))
        if holder is not None:          # the part the seed gave the id to takes the owner's replay id
            new[rid] = dataclasses.replace(holder, event_id=rid)
            renamed.append((oid, rid))
    return renamed


def respond_dest(was: Event, owner: dict[str, str]) -> str | None:
    """Where a removed event's respond state (AWS job records) goes: the event now holding the first of its reports
    that is still placed. Not simply its first report — an archive entry left unattached holds no event (12-02 dry run:
    the Git event's first report was a 2025 ALAS2023 bulletin, and its job records would have been dropped)."""
    return next((owner[i] for i in was.item_ids if i in owner), None)


def respond_returns(new: dict[str, Event], states: dict[str, dict]) -> dict[str, list[str]]:
    """Kept events whose respond state (AWS job records) was folded in from an event this replay re-creates: kept id →
    the re-created ids. Live 2026-12-03: PHP2Shell (ev_9d36…) was merged into a React RSC event before the 180-day rule;
    the replay splits them and PHP2Shell gets its id back, but the React event keeps its id — so the removal rule never
    fires and PHP2Shell's Continuum findings, PRs and Security Agent review would stay on the React page. merge_states
    keeps no per-origin split, so where it goes is the reviewer's call (--respond-to / --respond-stay), never a guess."""
    out = {}
    for eid, st in states.items():
        back = [m for m in (st or {}).get("merged_from") or [] if m in new and m != eid]
        if eid in new and back:
            out[eid] = back
    return out


def respond_decisions(args_to: list[str], args_stay: list[str], returns: dict[str, list[str]]) -> tuple[dict[str, str], list[str]]:
    """(--respond-to KEPT=DEST moves, ids still undecided). DEST must be one of the ids the replay re-creates."""
    moves = {}
    for x in args_to:
        kept, _, dest = x.partition("=")
        if kept not in returns or dest not in returns[kept]:
            raise SystemExit(f"--respond-to {x}: {kept} has no respond state from {dest or '?'} in this replay "
                             f"(choices: {returns})")
        moves[kept] = dest
    return moves, [k for k in returns if k not in moves and k not in args_stay]


def split_kind(was: Event, new: dict[str, Event]) -> str:
    """What replaying one event alone under today's rules does to it (--audit):
    'same' — one story, its id kept; 'reseed' — the same reports under a new id (the first report changed: an archive
    left unattached, a re-dated item) — not wrong, and repairing it would break links and notify threads, so it is left;
    'split' — today's rules see ≥ 2 stories of ≥ Limits.AUDIT_SPLIT_MIN_ITEMS reports each (the 12-03 React RSC event
    held PHP2Shell: 34 + 145 reports, first reports 320 days apart) — a per-event repair to review."""
    from radar.limits import Limits
    big = [e for e in new.values() if len(e.item_ids) >= Limits.AUDIT_SPLIT_MIN_ITEMS]
    if len(big) >= 2:
        return "split"
    return "same" if was.event_id in new else "reseed"


def replay_one(store, was: Event, now) -> dict[str, Event]:
    """The --event replay of one event (no --split): its reports re-keyed, replayed, adopted, strays folded back."""
    items = [rekey(i) for i in store.get_items(was.item_ids)]
    by_id = {i.item_id: i for i in items}
    new = {eid: Event.from_dict(d) for eid, d in replay(items, now).events.items()}
    adopt({was.event_id: was}, new, by_id, now)
    fold_strays(new, by_id, now, {was.event_id: was})
    return new


def queue_pages(store, ids, at: str) -> None:
    """The next publish rewrites these pages, even outside the listing (publish.build): a repaired event's old page is
    still linked from sent messages, and a full publish rebuilds only the listing (live 12-03: 8 of 44 repaired events
    kept a pre-repair page). Added to the publish ledger, never replacing what a deferred run left there."""
    led = store.get_source_state(publish.PENDING_KEY)
    store.put_source_state(publish.PENDING_KEY, {**led, "ids": sorted(set(led.get("ids") or []) | set(ids)), "at": at})


def _tx(ev: Event) -> list[str]:
    return sorted(t["hash"] for t in ev.tx or [])


def changed_events(old: dict[str, Event], new: dict[str, Event]) -> list[str]:
    """Events the repair must write: new, or a different membership, or a tx the re-key found (304a847: a tx-only
    change was never written — the Binance P0 kept tx = []), or a headline amount the re-extraction moved
    (2026-11-04: the $235B bank balance sheet), or CVE keys the re-key added (2026-11-06: CSAF advisories with 4 CVEs)."""
    return [eid for eid, ev in new.items() if eid not in old or sorted(ev.item_ids) != sorted(old[eid].item_ids)
            or _tx(ev) != _tx(old[eid]) or ev.amount_usd_latest != old[eid].amount_usd_latest
            or ev.cves != old[eid].cves]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", required=True, help="YYYY-MM-DD: web3 events updated since then are re-clustered")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--domain", default="web3", choices=["web3", "vuln", "incident"])
    ap.add_argument("--dump", metavar="PATH", help="write the stored items of these events as gzip JSON lines, in replay "
                    "order, and stop — the clustering corpus (tests/fixtures/cluster_golden, scripts/cluster_eval.py)")
    ap.add_argument("--min-items", type=int, default=1, help="with --dump: only events with at least this many items")
    ap.add_argument("--event", action="append", default=[],
                    help="repair only these events (repeatable); a domain-wide replay re-seeds unrelated events' ids")
    ap.add_argument("--reclassify", action="store_true",
                    help="with --event: judge each report's eventful flag again with today's rules (a non-incident "
                         "stored as one under an old rule then opens no event)")
    ap.add_argument("--split", action="store_true",
                    help="with --event: the event holds several stories — keep every one-report event the replay splits "
                         "off (the default folds them back into the largest, which is right for a story that lost a report)")
    ap.add_argument("--leave-context", action="store_true",
                    help="with --event: context-only reports the replay attaches nowhere are left out of every event "
                         "(the default adopts them into the largest successor, which keeps a soup's lent keys indexed)")
    ap.add_argument("--respond-to", action="append", default=[], metavar="KEPT=DEST",
                    help="a kept event's respond state came from DEST, which the replay re-creates: move it there")
    ap.add_argument("--respond-stay", action="append", default=[], metavar="KEPT",
                    help="… or leave it on the kept event")
    ap.add_argument("--audit", action="store_true",
                    help="read-only: replay each event updated since --since (≥ --min-items reports) alone and list the "
                         "ones today's rules split (and the ones they would only re-seed)")
    args = ap.parse_args()
    out = json.loads((ROOT / "build" / "outputs.json").read_text())["SecurityRadar"]
    sess = boto3.Session(region_name=region.name())
    if args.apply:
        sfn = sess.client("stepfunctions")
        running = sfn.list_executions(stateMachineArn=out["StateMachineArn"], statusFilter="RUNNING")["executions"]
        if running:
            print(f"refusing: a cycle is running ({running[0]['name']}) — Process is the single writer", file=sys.stderr)
            return 2
    table = sess.resource("dynamodb").Table(out["TableName"])
    store = DynamoStore(table)
    if args.event:
        old = {e.event_id: e for e in (store.get_event(x) for x in args.event) if e}
    else:
        old = {e.event_id: e for e in store.events_updated_since(f"{args.since}T00:00:00Z") if e.domain == args.domain}
    if args.audit:
        now, counts = timeutil.now(), {"same": 0, "reseed": 0, "split": 0}
        old = {e.event_id: e for e in store.events_updated_since(f"{args.since}T00:00:00Z")} if not args.event else old
        for was in sorted((e for e in old.values() if len(e.item_ids) >= args.min_items), key=lambda e: -len(e.item_ids)):
            new = replay_one(store, was, now)
            kind = split_kind(was, new)
            counts[kind] += 1
            if kind != "same":
                parts = ", ".join(f"{e.event_id} {len(e.item_ids)}" for e in sorted(new.values(), key=lambda e: -len(e.item_ids))[:5])
                print(f"{kind:6} {was.event_id} {was.domain:8} {was.severity} {len(was.item_ids):4d}  {was.title[:50]}  → {parts}")
        print(f"audited {sum(counts.values())}: {counts} (read-only; repair a split with --domain D --event ID)")
        return 0
    if args.dump:
        keep = [e for e in old.values() if len(e.item_ids) >= args.min_items]
        stored = sorted(store.get_items(sorted({i for e in keep for i in e.item_ids})),
                        key=lambda i: (i.fetched_at, i.published_at, i.item_id))
        import gzip
        with gzip.open(args.dump, "wt", encoding="utf-8") as f:
            for it in stored:
                f.write(json.dumps(it.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
        print(f"{args.domain}: {len(keep)} events, {len(stored)} items → {args.dump}")
        return 0
    items = [rekey(i) for i in store.get_items(sorted({i for e in old.values() for i in e.item_ids}))]
    if args.reclassify:
        if not args.event and args.apply:
            # a domain-wide dry run lists what would change; writing it is a separate, reviewed decision per event
            print("refusing: --reclassify --apply needs --event (a domain-wide re-judgement is a separate decision)",
                  file=sys.stderr)
            return 2
        flips = [(i.item_id, i.title) for i in items if i.eventful and not reclassify(i).eventful]
        for iid, title in flips:
            print(f"  reclassify {iid}: eventful → context  {title[:70]}")
    now = timeutil.now()
    mem = replay(items, now)
    new = {eid: Event.from_dict(d) for eid, d in mem.events.items()}
    adopt(old, new, {i.item_id: i for i in items}, now, leave_context=args.leave_context and bool(args.event))
    if args.event and not args.split:
        fold_strays(new, {i.item_id: i for i in items}, now, old)
    if args.event:
        for frm, to in keep_ids(old, new):
            print(f"  replay {frm} written as {to}: an id stays with the story its page and notices were about")

    changed = changed_events(old, new)
    removed = [eid for eid in old if eid not in new]
    print(f"{args.domain} events since {args.since}: {len(old)} → {len(new)}  (changed/new {len(changed)}, removed {len(removed)})")
    root_owner = {i: eid for eid, ev in new.items() for i in ev.item_ids}
    for eid in sorted(changed, key=lambda e: -len(new[e].item_ids)):
        ev, was = new[eid], old.get(eid)
        tag = "NEW " if was is None else f"was {len(was.item_ids):2d}"
        gained = sorted(set(_tx(ev)) - set(_tx(was) if was else []))
        was = old.get(eid)
        if was and was.amount_usd_latest != ev.amount_usd_latest:
            print(f"  {eid} amount {was.amount_usd_latest} → {ev.amount_usd_latest}")
        print(f"  {eid} {tag} → {len(ev.item_ids):2d} items  {ev.severity} {ev.level}  first={ev.first_seen[:16]}  {ev.title[:60]}"
              + (f"  +tx {', '.join(h[:10] for h in gained)}" if gained else ""))
    moves, stranded = {}, []
    for eid in removed:
        # the event holding the first of its reports that is still placed (an archive entry left unattached — 12-02,
        # the Git event's first report was an ALAS2023 bulletin of 2025 — holds no event, and its AWS job records
        # would have been dropped: lost records can re-run paid jobs)
        dest = respond_dest(old[eid], root_owner)
        resp = store.get_response(eid)
        print(f"  {eid} removed ({len(old[eid].item_ids)} items){'; respond state → ' + str(dest) if resp else ''}  {old[eid].title[:50]}")
        if resp and dest:
            moves[eid] = (dest, resp)
        elif resp:
            stranded.append(eid)
    if stranded:
        print(f"  ! respond state of {stranded} has no event to move to — nothing written (never drop job records)")
        return 1
    returns = respond_returns(new, {eid: store.get_response(eid) for eid in old if eid in new})
    for kept, back in returns.items():
        print(f"  {kept} kept; its respond state was merged from {back}, which this replay re-creates")
    back_moves, undecided = respond_decisions(args.respond_to, args.respond_stay, returns)
    if undecided:
        print(f"  ! decide where the respond state of {undecided} goes: --respond-to KEPT=DEST or --respond-stay KEPT"
              " — nothing written")
        return 1
    if not args.apply:
        print("dry run — nothing written (add --apply)")
        return 0

    at = timeutil.iso(now)
    for eid in changed:
        ev = new[eid]
        was = old.get(eid)
        ev.timeline = (was.timeline if was else []) + [{"at": at, "kind": "repaired", "from": None, "to": ev.level, "item_id": None}]
        store.put_event(ev)
    for it in items:   # re-keyed items, so the next cycle matches with the new keys too
        store.put_item(it)
    for eid in removed:
        store.delete_event(eid)
    # their search rows and detail pages leave the site at the next publish (radar.removals)
    removals.record(store, [(eid, old[eid].first_seen[:7], root_owner.get(old[eid].item_ids[0]) if old[eid].item_ids else None)
                            for eid in removed], at)
    for eid, (dest, resp) in moves.items():
        store.put_response(dest, respond.merge_states(dest, store.get_response(dest), eid, resp))
        store.delete_response(eid)
    for kept, dest in back_moves.items():
        store.put_response(dest, respond.merge_states(dest, store.get_response(dest), kept, store.get_response(kept)))
        store.delete_response(kept)
        print(f"  respond state {kept} → {dest}")
    # key index: drop every row of the touched events, write the new ones
    stale = 0
    for eid in set(changed) | set(removed):
        for k in (old[eid].keys if eid in old else []):
            table.delete_item(Key={"pk": f"KEY#{k}", "sk": f"EVENT#{eid}"})
            stale += 1
    for eid in changed:
        store.add_keys(eid, new[eid].keys)
    left = [r for eid in removed for k in old[eid].keys
            for r in table.query(KeyConditionExpression=Key("pk").eq(f"KEY#{k}"))["Items"] if r["sk"] == f"EVENT#{eid}"]
    queue_pages(store, changed, at)
    print(f"applied: {len(changed)} events written, {len(removed)} removed, {stale} index rows dropped "
          f"(left pointing at removed events: {len(left)}). Next: a full publish.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
