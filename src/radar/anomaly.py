"""An event that changes shape within one cycle is reported, whatever caused it (roadmap R0.1).

Live 2026-11-12 03:58Z: one newsletter's links merged the Binance theft (540 reports) into a vulnerability event — the
site's top event was a 703-item "P0 vuln" for eleven hours and nothing said so. Clustering rules fix causes one at a
time; this compares each touched event with what it was at the start of the cycle and with the events it absorbed.

Pure: `scan` takes snapshots and returns rows; the process station records them (`record`), #/ops shows the fresh ones
(`recent`, rule event_anomaly), and the owner gets them through the ops push. No rule here changes an event.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from radar import timeutil
from radar.limits import Limits
from radar.model import Event

KEY = "__event_anomalies__"
MEMO_KEY = "__event_anomaly_memo__"   # per event: the losses it alarmed on and the day it last alarmed per kind


def snap(ev: Event) -> dict[str, Any]:
    """What `scan` compares — small, so a cycle keeps one per touched event."""
    return {"event_id": ev.event_id, "domain": ev.domain, "items": len(ev.item_ids), "cves": len(ev.cves),
            "loss": ev.amount_usd_latest, "title": ev.title, "severity": ev.severity}


def _row(kind: str, level: str, ev: Event, at: str, actual: str, limit: str, message: str, **more: Any) -> dict[str, Any]:
    return {"kind": kind, "level": level, "event_id": ev.event_id, "title": ev.title[:120], "at": at,
            "actual": actual, "limit": limit, "message": message, **more}


def scan(before: dict[str, dict[str, Any]], absorbed: dict[str, list[dict[str, Any]]],
         get_event: Callable[[str], Event | None], at: str) -> list[dict[str, Any]]:
    """before: snapshot of each touched event as the cycle found it (absent = created this cycle);
    absorbed: snapshots of the events merged into it this cycle. One row per (event, kind)."""
    out: list[dict[str, Any]] = []
    for eid in sorted(set(before) | set(absorbed)):
        ev = get_event(eid)
        if ev is None:           # absorbed in turn later in the cycle: its survivor carries the report
            continue
        for a in absorbed.get(eid, []):
            if a["domain"] != ev.domain:
                out.append(_row("absorbed_other_domain", "error", ev, at, f"{a['domain']} → {ev.domain}", "same domain",
                                f"absorbed a {a['domain']} event ({a['items']} reports): {a['title'][:80]}",
                                absorbed=a["event_id"]))
            if a["items"] >= Limits.ANOMALY_ABSORBED_ITEMS:
                out.append(_row("absorbed_large_event", "error", ev, at, f"{a['items']} reports",
                                f"< {Limits.ANOMALY_ABSORBED_ITEMS}",
                                f"absorbed an established event: {a['title'][:80]}", absorbed=a["event_id"]))
        b = before.get(eid)
        if b is None:
            continue
        n, m = b["items"], len(ev.item_ids)
        jumped = m - n >= Limits.ANOMALY_ITEMS_ADDED or (n >= Limits.ANOMALY_GROWTH_MIN_ITEMS and m >= 2 * n)
        # an absorbed large event already explains the growth: one row for one cause
        if jumped and not any(r["event_id"] == eid and r["kind"] == "absorbed_large_event" for r in out):
            out.append(_row("items_jump", "warn", ev, at, f"{n} → {m}", f"+{Limits.ANOMALY_ITEMS_ADDED}",
                            "reports grew sharply in one cycle"))
        # an event with no CVE that gains its advisory's CVE list is learning what it is, not glue: 12-08..15, six CISA
        # ICS advisories (an RSS entry, then its CSAF record) went 0 → 5–10 and raised the alarm six times
        if b["cves"]:   # noqa: SIM102 — nested so the CVE-jump condition stays one line (mutation M1191's anchor)
            if len(ev.cves) - b["cves"] >= Limits.ANOMALY_CVES_ADDED:
                out.append(_row("cves_jump", "warn", ev, at, f"{b['cves']} → {len(ev.cves)}", f"+{Limits.ANOMALY_CVES_ADDED}",
                                "CVEs grew sharply in one cycle"))
        x, y = b["loss"], ev.amount_usd_latest
        if x and y and max(x, y) / min(x, y) >= Limits.ANOMALY_LOSS_RATIO:
            # from / to / p0_flip: what `record` needs to tell a new figure from the event flipping back to a known one
            out.append(_row("loss_changed", "error", ev, at, f"${x:,.0f} → ${y:,.0f}", f"×{Limits.ANOMALY_LOSS_RATIO}",
                            "headline loss changed by an order of magnitude in one cycle", **{"from": x, "to": y},
                            p0_flip=(b.get("severity") == "P0") != (ev.severity == "P0")))
    return out


def _known(v: float | None, losses: list[float]) -> bool:
    return bool(v) and any(max(v, k) / min(v, k) < Limits.ANOMALY_KNOWN_RATIO for k in losses if k)


def record(store: Any, found: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """Keep this cycle's rows for #/ops and return the ones that should raise the alarm (the process station logs only
    those: the EventAnomaly alarm counts that log line).

    Live 12-07..21: 29 alarmed cycles; five were an event re-reporting itself — Drift $285M ↔ $27,790, UXLINK
    $115M ↔ $7.43M (47 h apart), a yearly tally $9B → $3.5M → $8B, Kaspa twice in five hours. So a row is a repeat, kept
    on the page but not alarmed, when this event already alarmed on this kind today (UTC), or when it is a loss
    flipping back between figures it alarmed on before (within ×ANOMALY_KNOWN_RATIO) without crossing P0. A repeat
    folds into the event's row still on the page (`repeats`), else it is kept marked `repeat`."""
    if not found:
        return []
    floor = timeutil.iso(now - timedelta(hours=Limits.ANOMALY_SHOW_HOURS))
    rows = [r for r in (store.get_source_state(KEY).get("rows") or []) if r.get("at", "") >= floor]
    memo: dict[str, dict[str, Any]] = store.get_source_state(MEMO_KEY).get("events") or {}
    loud = []
    for r in found:
        m = memo.setdefault(r["event_id"], {"losses": [], "fired": {}})
        day = r["at"][:10]
        again = m["fired"].get(r["kind"]) == day
        back = r["kind"] == "loss_changed" and not r.get("p0_flip") \
            and _known(r.get("from"), m["losses"]) and _known(r.get("to"), m["losses"])
        for v in (r.get("from"), r.get("to")):
            if v and not _known(v, m["losses"]):
                m["losses"] = (m["losses"] + [v])[-Limits.ANOMALY_LOSSES_KEPT:]
        m["at"] = r["at"]
        if not (again or back):
            m["fired"][r["kind"]] = day
            loud.append(r)
            rows.append(r)
            continue
        prev = next((p for p in reversed(rows) if p["event_id"] == r["event_id"] and p["kind"] == r["kind"]), None)
        if prev is None:
            rows.append({**r, "repeat": True})
        else:
            prev.update(repeats=prev.get("repeats", 0) + 1, last_at=r["at"], last_actual=r["actual"])
    since = timeutil.iso(now - timedelta(days=Limits.ANOMALY_MEMORY_DAYS))
    memo = dict(sorted(((k, v) for k, v in memo.items() if v.get("at", "") >= since),
                       key=lambda kv: kv[1]["at"])[-Limits.ANOMALY_MEMORY_MAX:])
    store.put_source_state(KEY, {"rows": sorted(rows, key=lambda r: r["at"])[-Limits.ANOMALY_MAX:]})
    store.put_source_state(MEMO_KEY, {"events": memo})
    return loud


def recent(store: Any, now: datetime) -> list[dict[str, Any]]:
    floor = timeutil.iso(now - timedelta(hours=Limits.ANOMALY_SHOW_HOURS))
    return [r for r in (store.get_source_state(KEY).get("rows") or []) if r.get("at", "") >= floor]
