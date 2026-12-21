"""Move one report from an event to another — the repair that did not exist (roadmap R1.2, audit 02 Q5).

Merging two events and re-clustering a whole domain were the only repairs; a single report in the wrong event (a
Mercado follow-up on the Binance page) could only be fixed by changing a rule and replaying everything. This module
moves it, with three guarantees:

- both events are recomputed from the reports they now hold;
- an event's keys are exactly the keys its reports lend it (pipeline._lent_keys, the attach rules) — the keys the moved report
  lent its old event leave with it, index rows included, so the next report of that story no longer finds the old event;
- the report is pinned (item.extra["event_pin"]): a later revision of it, or a replay, attaches it to the pinned event
  (pipeline.attach), not to wherever the rules would send it.

Run between cycles (scripts/move_item.py refuses while one is running) and follow with a full publish.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from radar import keys, pipeline, removals, respond, timeutil
from radar.model import Event, Item
from radar.store import Store

PIN = "event_pin"


class MoveError(ValueError):
    def __init__(self, error: str, message: str, actual: Any, limit: Any) -> None:
        super().__init__(f"{error}: {message} (actual {actual!r}, expected {limit!r})")
        self.detail = {"error": error, "message": message, "actual": actual, "limit": limit}


def event_keys(items: list[Item], ev: Event | None = None) -> list[str]:
    """The keys these reports lend `ev` (recomputed from them) under the same rules attach applies (pipeline._lent_keys:
    no digest's url / dg: in an incident, no amt: but the event's loss). Without `ev`: every key they index (12-21
    merge-guard review: a repair rebuilt with indexed_keys and gave a moved event back a digest's or a side story's key)."""
    if ev is None:
        return sorted({k for i in items for k in pipeline.indexed_keys(i)})
    return sorted({k for i in items for k in pipeline._lent_keys(i, ev, items)})


def _rewrite(store: Store, ev: Event, was: Event | None, item_ids: list[str], now: datetime, moved: str) -> Event:
    """The event as its reports now make it; index rows follow the keys (stale ones dropped, new ones added)."""
    at = timeutil.iso(now)
    items = store.get_items(item_ids)
    new = pipeline.recompute(Event.from_dict(ev.to_dict()), items, now)
    new.keys = event_keys(items, new)
    new.timeline = sorted([*(was.timeline if was else []), *pipeline._timeline_diff(was, new, at, moved),
                           {"at": at, "kind": "repaired", "from": None, "to": new.level, "item_id": moved}],
                          key=lambda t: t["at"])
    store.put_event(new)
    store.remove_keys(new.event_id, sorted(set(was.keys if was else []) - set(new.keys)))
    store.add_keys(new.event_id, new.keys)
    return new


def move_item(store: Store, item_id: str, src_id: str, dst_id: str | None, now: datetime) -> dict[str, Any]:
    """dst_id None = the report opens an event of its own. Returns {"from", "to", "removed"} (removed: the source
    event held nothing else and is gone; its respond state and its site pages follow the report)."""
    item, src = store.get_item(item_id), store.get_event(src_id)
    if item is None or src is None or item_id not in src.item_ids:
        raise MoveError("item_not_in_event", "the report is not held by the source event", item_id, src_id)
    if dst_id == src_id:
        raise MoveError("same_event", "source and destination are the same event", dst_id, "another event, or none")
    dst = store.get_event(dst_id) if dst_id else None
    if dst_id and dst is None:
        raise MoveError("destination_missing", "the destination event does not exist", dst_id, "an existing event id")
    if dst is None:
        seed = next((k for k in item.keys if k.startswith(pipeline._STRONG[:4])), item.item_id)
        dst_id, salt = keys.event_id(f"{seed}#moved"), item.item_id
        while store.get_event(dst_id) is not None:
            dst_id, salt = keys.event_id(f"{seed}#moved#{salt}"), salt + "#"
        dst = Event(event_id=dst_id, domain=item.domain, title=item.title, first_seen=item.published_at,
                    last_updated=item.published_at, item_ids=[], keys=[])
    at = timeutil.iso(now)
    item.extra = {**item.extra, PIN: dst.event_id}
    store.put_item(item)
    rest = [i for i in src.item_ids if i != item_id]
    if rest:
        _rewrite(store, src, src, rest, now, item_id)
    else:
        if (gone := store.get_response(src_id)) is not None:
            store.put_response(dst.event_id, respond.merge_states(dst.event_id, store.get_response(dst.event_id), src_id, gone))
            store.delete_response(src_id)
        store.delete_event(src_id)
        store.remove_keys(src_id, src.keys)
        removals.record(store, [(src_id, src.first_seen[:7], dst.event_id)], at)
    _rewrite(store, dst, store.get_event(dst.event_id), [*dst.item_ids, item_id], now, item_id)
    return {"from": src_id, "to": dst.event_id, "removed": not rest}


class _Without:
    """The store as it would answer if one report had not lent its event any key: the event is found only through
    keys its OTHER reports contribute. Without this every report finds its own event through its own index rows."""

    def __init__(self, store: Store, event_id: str, solo: set[str]) -> None:
        self._store, self._eid, self._solo = store, event_id, solo

    def event_ids_for_key(self, key: str) -> list[str]:
        return [e for e in self._store.event_ids_for_key(key) if not (e == self._eid and key in self._solo)]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)


def misplaced_candidates(store: Store, evs: list[Event], limit: int = 200) -> list[dict[str, Any]]:
    """Reports the CURRENT rules would not put where they sit: asked where it belongs when its event is known only
    through its other reports (find_events), the answer is another event ("elsewhere") or none ("rejected": nothing
    the other reports say attaches it). Pinned reports are a human's decision and are skipped. One index read per key
    per report — a repair tool's query, not a per-cycle check. `limit` caps the list, and the result says so (never a
    silent truncation)."""
    out: list[dict[str, Any]] = []
    for ev in sorted(evs, key=lambda e: (-len(e.item_ids), e.event_id)):
        if len(ev.item_ids) < 2:
            continue
        items = store.get_items(ev.item_ids)
        holders: dict[str, int] = {}
        for it in items:
            for k in set(pipeline.indexed_keys(it)):
                holders[k] = holders.get(k, 0) + 1
        for it in items:
            if it.extra.get(PIN):
                continue
            solo = {k for k in pipeline.indexed_keys(it) if holders[k] == 1}
            best, _ = pipeline.find_events(it, _Without(store, ev.event_id, solo))  # type: ignore[arg-type]
            if best == ev.event_id or (best is None and not it.eventful):
                continue
            if len(out) >= limit:
                out.append({"truncated": True, "limit": limit})
                return out
            out.append({"item_id": it.item_id, "title": it.title, "event_id": ev.event_id, "event_title": ev.title,
                        "kind": "elsewhere" if best else "rejected", "to": best})
    return out


def detach_thread(store: Store, event_id: str, sub_id: str, now: datetime, carried_from: str,
                  apply: bool = False) -> dict[str, Any]:
    """One notify row's thread let go (notify.detach), when that thread was opened for ANOTHER event's notice and a merge
    carried it here: the event's next message then opens a thread of its own, and the old notice is never edited.
    `carried_from`: the event the notice was sent for — it must be in the removal ledger as merged into `event_id`, and
    the row must hold that event's thread (its own row, kept with its `moved:` correction), else nothing is changed.
    Dry run unless `apply`. Returns {"key", "before", "after", "written"}."""
    from radar import notify, notify_station  # station modules: not imported by the cluster code above
    key = notify_station.state_key(event_id, sub_id)
    row = store.get_source_state(key)
    if not row or not row.get("thread"):
        raise MoveError("no_thread", "the event has no notify row with a thread for this subscription", key, "a row with a thread")
    if (store.get_source_state(removals.REMOVED_KEY).get(carried_from) or {}).get("to") != event_id:
        raise MoveError("not_carried", "the removal ledger does not say that event was merged into this one", carried_from,
                        f"merged into {event_id}")
    old = store.get_source_state(notify_station.state_key(carried_from, sub_id))
    if (old or {}).get("thread") != row["thread"]:
        raise MoveError("thread_not_carried", "the row's thread is not the one the absorbed event's notice opened",
                        bool(old), "the same thread")
    after = notify.detach(row, None, timeutil.iso(now), f"carried_from:{carried_from}")
    if apply:
        store.put_source_state(key, after)
    return {"key": key, "before": row, "after": after, "written": apply}


DUP = "duplicate_of"


def copies_in(items: list[Item]) -> dict[str, str]:
    """{copy item_id: kept item_id} — reports of one source with one canonical URL in one event; the earliest fetched
    is kept. Live 2026-12-08: CrowdStrike's feed gave a post a new guid on every fetch, so one post became up to 168
    reports of its event (registry.UNSTABLE_GUID_FEEDS stops new ones; this removes the stored ones). A source whose
    entries share one page by design (url_is_identity False) has no copies: its URL is not its identity."""
    from radar.registry import BY_ID
    seen: dict[tuple[str, str], str] = {}
    out: dict[str, str] = {}
    kept: list[Item] = []
    for it in sorted(items, key=lambda i: (i.fetched_at, i.item_id)):
        # a reissued-id source (Google News, Telegram): its URL changes too, so title + text + time (pipeline.copy_of)
        if orig := pipeline.copy_of(it, kept):
            out[it.item_id] = out.get(orig, orig)
            continue
        kept.append(it)
        src = BY_ID.get(it.source_id)
        if not it.canonical_url or src is None or not src.url_is_identity:
            continue
        k = (it.source_id, it.canonical_url)
        if k in seen:
            out[it.item_id] = seen[k]
        else:
            seen[k] = it.item_id
    return out


def drop_copies(store: Store, ev: Event, now: datetime) -> dict[str, str]:
    """Take an event's copies out of it (copies_in) and recompute it from the reports it keeps. A copy is not deleted:
    it stays stored, marked item.extra["duplicate_of"], so the repair can be undone and audited. Returns the copies."""
    items = store.get_items(ev.item_ids)
    copies = copies_in(items)
    if not copies:
        return {}
    for it in items:
        if it.item_id in copies:
            it.extra = {**it.extra, DUP: copies[it.item_id]}
            store.put_item(it)
    keep = [i for i in ev.item_ids if i not in copies]
    _rewrite(store, ev, ev, keep, now, next(iter(copies)))
    return copies
