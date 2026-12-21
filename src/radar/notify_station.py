"""Notify station (P3): its own Lambda, after Publish — so every link in a message points at a page that is written,
and WAF plans / verdicts of this cycle are already there (research/action/03 B1). It runs whether or not a Security
Agent space exists (the old push lived inside Respond, behind SA_AGENT_SPACE_ID).

State (research/action/03 B2, B5, B6):
- one row per (event, subscription), `__notify__#<event_id>#<sub_id>` = {keys, thread}, written RIGHT AFTER each send —
  a timeout or a crash after a send never repeats it, and no single row grows with the number of events or subscribers;
- rows are never pruned to a window: an event that drops to P2 and comes back keeps its keys and its thread;
- `__notify_status__` = what #/ops shows: top-level status, invalid subscriptions, per-subscription status. Rewritten
  whole every run, so a passing Secrets Manager error does not stay on the page forever (B3).

Single writer: reserved concurrency 1 (infra/stack.py NotifyFn) and the cycle's overlap rule (handlers.plan).
"""

from __future__ import annotations

import http.client
import json
import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from radar import (
    awsfix,
    decisions,
    digest,
    fetch,
    latency,
    notify,
    publish,
    removals,
    respond,
    retitle,
    timeutil,
)
from radar.limits import Limits
from radar.model import SEVERITY_ORDER

log = logging.getLogger(__name__)

STATE_PREFIX = "__notify__#"
STATUS_KEY = "__notify_status__"
# the pre-P3 single row {event_id: {channel: {keys, thread}}} (handlers._notify, up to the 400 KB item limit). Nothing
# reads it since the per-(event, subscription) rows; deleted on the first run that finds it, never re-created.
LEGACY_STATE_KEY = "__notify__"
# which subscriptions have had their baseline run: {sub_id: iso}. Its own row — it lived in the status row, which the
# station's error paths rewrite whole: one cycle with an unreadable secret erased every flag, and the next good cycle
# "baselined" again, recording a P0 that had arrived in between as sent without sending it (audit 04 §4.1).
BASELINED_KEY = "__notify_baselined__"


LEDGER_ID = "__p0_sent__"   # state_key(LEDGER_ID, sub): the P0s a subscription sent (notify.gate G3 reads it)
DIGEST_ID = "__digest__"   # the digest's push row: state_key(DIGEST_ID, sub) — keys `digest:<day>`, no thread


def state_key(event_id: str, sub_id: str) -> str:
    return f"{STATE_PREFIX}{event_id}#{sub_id}"


def views(store: Any, now: datetime) -> tuple[list[dict[str, Any]], list[str]]:
    """(event views to consider, ids held back because their page is not written yet). Most severe first, then oldest.
    A page publish deferred (time budget, publish.PENDING_KEY) is not linked to until a later run writes it."""
    pending = set(store.get_source_state(publish.PENDING_KEY).get("ids") or [])
    # the window and severities are the decision table's (N_NOTIFY_WINDOW) — the event page reads the same rule
    since = decisions.window_start("notify", "N_NOTIFY_WINDOW", now)
    evs = [e for e in store.events_updated_since(since) if decisions.notify_due(e.severity, e.last_updated, now)]
    evs.sort(key=lambda e: (-SEVERITY_ORDER[e.severity], e.first_seen, e.event_id))
    fixes = store.get_source_state(retitle.KEY)
    mit = store.get_source_state("__mitigate__").get("events") or {}
    aws = awsfix.load(store) if any(e.domain == "vuln" and e.cves for e in evs) else {}
    out, held = [], []
    for e in evs:
        if e.event_id in pending:
            held.append(e.event_id)
            continue
        resp = publish._response(e, store, now)
        # the public summary row: the retitled title (an operator's sourced fix) is the one subscribers see
        row = publish._summary(e, {"title_override": retitle.public(fixes.get(e.event_id), e.title),
                                   "impact": respond.impact(resp),
                                   # AWS's own fix status, one line (radar.awsfix: public data, AWS's own page)
                                   "aws_fix_line": (af := (awsfix.for_event(e.cves, aws) or {}) if e.domain == "vuln"
                                                    else {}).get("line"),
                                   "aws_fix_url": af.get("url") if af.get("line") else None,
                                   # the rule that made it P0, as the pipeline wrote it on that change (station only)
                                   "p0_path": notify.p0_path_of(e.timeline)})
        prs = [i["pr_url"] for i in (resp or {}).get("issues") or [] if i.get("pr_url")]
        v = notify.view(row, bool((mit.get(e.event_id) or {}).get("plans")), prs)
        # when the event became what it is now (Event.escalated_at): the push latency is measured from there — an event
        # first reported days ago and raised to P0 an hour ago was pushed an hour late, not days late
        v["became_at"] = max(e.first_seen or "", e.escalated_at or "")
        v["why_now"] = notify.why_now(e.timeline, e.first_seen, v.get("p0_path"), e.domain)
        if e.severity == "P0":     # gate G11: an old story made P0 by a merge / repair / recompute is not announced
            ids = notify.evidence_to_read(e.timeline, e.first_seen, e.domain)
            change = next((t for t in reversed(e.timeline) if t.get("kind") == "severity_change" and t.get("to") == "P0"), {})
            ev_ok = {i.item_id: notify.fresh_evidence(i.published_at, i.signals, change.get("at"))
                     for i in (store.get_items(ids) if ids else [])}
            v["p0_cause"] = notify.p0_cause(e.timeline, e.first_seen, e.domain, ev_ok)
        out.append(v)
    return out, held


def moved(store: Any, now: datetime) -> dict[str, str | None]:
    """Events removed in the last NOTIFY_FOLLOW_HOURS → where their story is now: the last successor of the merge chain,
    or None (withdrawn, nothing took it over). An id that exists again (a replay re-created it) is not "removed"."""
    led = store.get_source_state(removals.REMOVED_KEY)
    floor = timeutil.iso(now - timedelta(hours=Limits.NOTIFY_FOLLOW_HOURS))
    out: dict[str, str | None] = {}
    for eid, r in led.items():
        if (r.get("at") or "") < floor or store.get_event(eid) is not None:
            continue
        to, hops = r.get("to"), 0
        while to in led and store.get_event(to) is None and hops < 5:     # a successor that was merged away in turn
            to, hops = led[to].get("to"), hops + 1
        out[eid] = to if to and store.get_event(to) is not None else None
    return out


def enrich(store: Any, ledger: list[dict[str, Any]], seen: dict[str, Any]) -> list[dict[str, Any]]:
    """The ledger as gate G3 reads it. A row written before decision 2026-12-21 has no domain (`d`), and a theft's row
    then often no names either (live: the 12-01 theft notice was recorded `names: []`, so the same theft on 12-21 matched
    nothing). Such a row WITHOUT CVEs (a vulnerability row has one — gate G10) takes the domain and victim names its event
    has now, when the event still exists; nothing is written back. A row whose event is gone keeps what it recorded: its
    CVEs (any age) and its names (72 h). `seen`: event id → Event | None, shared by the subscriptions of one run."""
    out = []
    for r in ledger:
        if "d" in r or r.get("cves") or not r.get("e"):
            out.append(r)
            continue
        if r["e"] not in seen:
            seen[r["e"]] = store.get_event(r["e"])
        e = seen[r["e"]]
        out.append(r if e is None else {**r, "d": e.domain, "names": sorted(
            {*(r.get("names") or []), *(n.lower() for n in e.entities if len(n) >= 3)})[:20]})
    return out


def follow(store: Any, cfg: dict[str, Any], s: Any, vs: list[dict[str, Any]], site_url: str, now: datetime,
           recent: list[dict[str, Any]], senders: dict[str, Callable[..., str]], time_left: Callable[[], float] | None,
           sent_n: int) -> tuple[int, int, dict[str, Any] | None]:
    """Keep the P0 notices this Slack subscription sent current (Neo 2026-11-18: 「只要发现就立即推送，后面持续更新」;
    「AWS 修复了就更新原内容」): within Limits.NOTIFY_EDIT_DAYS of the send, a notice whose rendering changed — the 🟧 AWS line
    appeared, a title or summary was corrected — is edited in place (after the same send gate; nobody is notified), and a
    vulnerability that turns out exploited gets one thread reply (that one does notify). A deleted notice is left alone.
    Returns (edits, replies, error)."""
    edits, replies = 0, 0
    since = timeutil.iso(now - timedelta(days=Limits.NOTIFY_EDIT_DAYS))
    by_id = {v["event_id"]: v for v in vs if v.get("severity") == "P0"}
    keys_ = {state_key(e, s.id): e for e in by_id}
    rows = store.get_source_states(list(keys_)) if keys_ else {}
    update = senders.get("slack_update", notify.update_slack)
    for k, row in sorted(rows.items()):
        if "p0" not in (row.get("keys") or []) or not row.get("thread") or row.get("gone") or \
                (row.get("sent_at") or "") < since:
            continue
        # a thread let go (notify.detach) or telling another story: its notice is not this event's to edit
        if row.get("detached") or not notify.thread_tells(row, by_id[keys_[k]]):
            continue
        if _out_of_budget(sent_n + replies, time_left):
            break
        # an edit of a notice already out is not a new announcement: G11 (old story) does not apply to it
        v = {**notify.for_subscriber(s, by_id[keys_[k]]), "p0_cause": None}
        m = next((x for x in notify.plan(v, {}, site_url) if x["key"] == "p0"), None)
        if m is None:
            continue
        if notify.rendered(m) != row.get("rendered") and not notify.gate(m, v, site_url, recent):
            try:
                update(cfg, s, m, row["thread"])
                row = {**row, "rendered": notify.rendered(m), "edited_at": timeutil.iso(now)}
                edits += 1
            except SEND_ERRORS as ex:
                if "message_not_found" in str(ex):     # deleted in the channel (withdrawn by hand): never touched again
                    row = {**row, "gone": True}
                else:
                    return edits, replies, {"error": "edit_failed", "message": _safe(ex)}
            store.put_source_state(k, row)
        rep = notify.exploited_reply(v, f"{site_url.rstrip('/')}/#/events/{v['event_id']}")
        if rep and "exploited" not in (row.get("keys") or []) and not row.get("gone") and notify.wanted(s.filters, rep):
            try:
                senders[s.channel](cfg, s, {**rep, "view": v}, row["thread"], {})
                replies += 1
            except SEND_ERRORS as ex:
                return edits, replies, {"error": "send_failed", "message": _safe(ex)}
            store.put_source_state(k, notify.record(row, "exploited", None))
    return edits, replies, None


def correction(eid: str, to: str | None, title: str | None, site_url: str) -> dict[str, str]:
    """The one message a subscriber gets in the thread of an event that no longer exists (roadmap R4.3)."""
    link = f"{site_url.rstrip('/')}/#/events/{to}" if to else site_url.rstrip("/") + "/"
    if to is None:
        text = "更正：这条推送对应的事件已撤下（与其他事件重复，或不再成立）。此前的链接不再有效。"
    else:
        text = f"更正：这条推送对应的事件已并入{f'「{title}」' if title else '另一个事件'}，后续更新在那里。\n{link}"
    # kind: a subscription's `kinds` filter decides whether it hears corrections (Neo 2026-11-17, the team channel: only
    # a withdrawal — a P0 that was wrong — gets its one line; a merge is silent there, the survivor stays quiet anyway)
    return {"key": f"moved:{to or 'withdrawn'}", "kind": "merged" if to else "withdrawn", "text": text, "link": link}


# what a send may raise without being a bug: urllib errors are OSError, in-band API errors ValueError, a refused redirect
# fetch.FetchError (a plain Exception — it once escaped run() and crashed the station for every later subscription)
# http.client.HTTPException: InvalidURL / RemoteDisconnected / BadStatusLine are not OSError — one bad subscriber
# must cost its own delivery, never the whole Notify run (security review, 2026-11)
SEND_ERRORS = (OSError, ValueError, KeyError, fetch.FetchError, http.client.HTTPException)


def _out_of_budget(sent_n: int, time_left: Callable[[], float] | None) -> str | None:
    """Why this subscription sends nothing more this run ("cap" / "time"), or None. One rule for messages and corrections."""
    if sent_n >= Limits.NOTIFY_MAX_PER_CYCLE:
        return "cap"
    if time_left is not None and time_left() < Limits.NOTIFY_RESERVE_S:
        return "time"
    return None


def _safe(ex: BaseException) -> str:
    """A send failure as it may be stored and shown on #/ops: never the target. A FetchError's text carries the URL it
    was fetching and, for a refused redirect, where it pointed — a webhook URL is often a bearer secret (audit 04 §4.8).
    urllib's HTTPError / URLError and the adapters' own ValueErrors ("slack: channel_not_found") carry no address."""
    if isinstance(ex, fetch.FetchError):
        return f"{ex.code} (status={ex.status})"
    return f"{type(ex).__name__}: {ex}"[:300]


def _size(row: dict[str, Any]) -> int:
    return len(json.dumps(row).encode())


def run(store: Any, cfg: dict[str, Any], now: datetime, site_url: str,
        senders: dict[str, Callable[..., str]] | None = None,
        time_left: Callable[[], float] | None = None) -> dict[str, Any]:
    """One run: parse subscriptions, match, send, record. Returns (and stores) the status ledger."""
    senders = senders if senders is not None else notify.SENDERS
    nowi = timeutil.iso(now)
    blocked: list[dict[str, Any]] = []     # notices the send gate refused this run (shown on #/ops)
    prev = (store.get_source_state(STATUS_KEY).get("subscriptions") or {})
    based = store.get_source_state(BASELINED_KEY)
    based_before = dict(based)       # compared at the end: the row is written only when it changed
    # read-merged once: flags written by a run before this row existed are still in the status row
    based.update({sid: row.get("at") or nowi for sid, row in prev.items() if row.get("baselined") and sid not in based})
    conf = notify.parse_config(cfg)
    subs: dict[str, dict[str, Any]] = {}
    status: dict[str, Any] = {"at": nowi, "rollout": conf.rollout, "invalid": conf.invalid, "subscriptions": subs}
    if store.get_source_state(LEGACY_STATE_KEY):
        store.delete_source_state(LEGACY_STATE_KEY)
    for sid in conf.disabled:
        # like a gated one: no baseline kept, so re-enabling baselines then instead of replaying every fact of the pause
        subs[sid] = {"status": "disabled", "at": nowi, "baselined": False}
        based.pop(sid, None)
    if not conf.subscriptions:
        status["status"] = "legacy_config" if conf.legacy else ("invalid" if conf.invalid else "not_configured")
        store.put_source_state(STATUS_KEY, status)
        if based != based_before:
            store.put_source_state(BASELINED_KEY, based)
        return status
    vs, held = views(store, now)
    status.update(status="ok", held_unpublished=held)
    # per event, what this run decided — the event page's 「响应决策」 notify row reads it (radar.decisions._notify_row)
    events: dict[str, dict[str, Any]] = {i: {"held": True} for i in held}
    events.update({v["event_id"]: {"matched": 0, "has_message": bool(notify.plan(v, {}, site_url)), "pending": 0,
                                   "failed": 0} for v in vs})
    status["events"] = events
    active = []
    for s in conf.subscriptions:
        if notify.gated(s, conf.rollout):
            # visibly held back — never shown as ok (degradation §1); keeps no baseline, so opening the rollout
            # baselines it then (no replay of a week of events into a new subscriber)
            subs[s.id] = {"status": "gated_by_rollout", "channel": s.channel, "at": nowi, "sent": 0, "baselined": False}
            based.pop(s.id, None)
        else:
            active.append(s)
            # placeholder until its turn: the status row is written after every subscription, and a run killed
            # mid-way must not drop a later subscription's baseline (it would then swallow its pending facts)
            subs[s.id] = {"status": "not_reached", "channel": s.channel, "at": nowi, "sent": 0,
                          "baselined": s.id in based}
    # each subscription matches and is told from its own view: a self-service one never sees the operator's verdict / PRs
    hits = {s.id: [w for w in (notify.for_subscriber(s, v) for v in vs) if notify.matches(s.filters, w)] for s in active}
    rows = store.get_source_states([state_key(v["event_id"], s.id) for s in active for v in hits[s.id]])
    # R4.3: pushes follow the story. An event a subscriber was told about and that has since been merged away or
    # withdrawn gets one correction in its thread; what was already said about it (the P0 notice) counts for the
    # survivor, whose later messages then continue in that thread instead of opening a second one.
    gone = moved(store, now)
    old_rows = store.get_source_states([state_key(e, s.id) for s in active for e in gone]) if gone else {}
    titles = {v["event_id"]: v["title"] for v in vs}
    # R4.4: today's digest, once per opted-in subscription (notify.wants_digest); None ⇒ nothing to send today
    dmsg = notify.digest_message(store.get_source_state(digest.KEY), digest.day_key(now), site_url)
    cache: dict[str, Any] = {}    # per-run adapter cache (one Lark tenant token per run)
    events_seen: dict[str, Any] = {}   # enrich's per-run cache: ledger event id → its event (or None)
    pushed: list[list[Any]] = []  # latency samples of this run's P0 pushes
    for s in active:
        baseline = s.id not in based
        sent_n, err, stopped = 0, None, None
        after: dict[str, dict[str, Any]] = {}
        for eid, to in ([] if baseline else sorted(gone.items())):
            ko = state_key(eid, s.id)
            was = old_rows.get(ko) or {}
            m = correction(eid, to, titles.get(to or ""), site_url)
            if was.get("gone") and to and "p0" in (was.get("keys") or []):
                # its notice was deleted in the channel by hand: no correction under it, and the story it told is not
                # told again under the survivor's id (decision 2026-12-21) — the survivor is marked told and gone too,
                # without the thread (nothing may reply under a deleted message) or the standing (no updates follow)
                ks = state_key(to, s.id)
                surv = rows.get(ks) or store.get_source_state(ks) or {}
                if "p0" not in (surv.get("keys") or []):
                    surv = {**notify.record(surv, "p0", None), "gone": True}
                    store.put_source_state(ks, surv)
                    rows[ks] = surv
                continue
            if not was.get("keys") or m["key"] in was["keys"] or was.get("gone"):
                continue      # never told about it, already corrected, or its notice was deleted in the channel by hand
            if to and "p0" in was["keys"]:
                # before the send, and whether or not it succeeds: the survivor must not announce itself as a new P0
                ks = state_key(to, s.id)
                surv = rows.get(ks) or store.get_source_state(ks) or {}
                if "p0" not in (surv.get("keys") or []):
                    # with what the old notice said about loss and level: the survivor then updates only on a change
                    said = [k for k in was["keys"] if k == notify.STANDING or k.startswith(("loss:", "level:"))]
                    surv = notify.record(surv, "p0", was.get("thread"), said)
                    # … and the story that thread tells (none recorded: the event it was sent for, no names to judge by)
                    surv = {**surv, "story": was.get("story") or {"e": eid, "names": []}}
                    store.put_source_state(ks, surv)
                    rows[ks] = surv
            # a row that recorded `p0` without sending it — a baseline, or a backfill marker (「rule change backfill, not
            # pushed」, no thread, no sent_at): it keeps the survivor quiet (above), but there is no notice to correct,
            # and a correction would be the first message this subscriber ever got about the story
            quiet = "p0" in (was.get("keys") or []) and not was.get("thread") and not was.get("sent_at")
            if not notify.wanted(s.filters, m):             # recorded as handled: not re-checked every run
                quiet = True       # (not sent either: the subscription does not take this kind)
            if quiet:
                store.put_source_state(ko, notify.record(was, m["key"], was.get("thread")))
                continue
            stopped = _out_of_budget(sent_n, time_left)
            if stopped:
                break
            try:
                senders[s.channel](cfg, s, {**m, "view": {"event_id": eid, "merged_into": to}}, was.get("thread"), cache)
            except SEND_ERRORS as ex:
                err = {"error": "send_failed", "message": _safe(ex)}
                break
            store.put_source_state(ko, notify.record(was, m["key"], None))
            sent_n += 1
        kl = state_key(LEDGER_ID, s.id)
        ledger = list((store.get_source_state(kl) or {}).get("rows") or [])
        since = timeutil.iso(now - timedelta(hours=Limits.NOTIFY_P0_DEDUP_HOURS))
        recent = [r for r in ledger if (r.get("at") or "") >= since]     # the window the edit path (follow) reads
        told: list[dict[str, Any]] | None = None     # the ledger as gate G3 reads it (enrich), built on the first P0
        for v in ([] if err or stopped else hits[s.id]):
            k = state_key(v["event_id"], s.id)
            mine = rows.get(k) or {}
            msgs = [m for m in notify.plan(v, mine, site_url) if notify.wanted(s.filters, m)]   # R4.4: kinds filter
            if not msgs:
                continue
            if baseline:     # the first run of a subscription records what exists — it does not replay a week
                for m in msgs:
                    mine = notify.record(mine, m["key"], None, m.get("also"))
                store.put_source_state(k, mine)
                after[k] = mine
                continue
            for m in msgs:
                stopped = _out_of_budget(sent_n, time_left)
                if stopped:
                    break
                # refuse BEFORE sending: a row that could not be stored would make the message repeat every run
                if (n := _size(notify.record(mine, m["key"], "x" * 64, m.get("also")))) > Limits.NOTIFY_STATE_ROW_MAX_BYTES:
                    err = {"error": "state_row_too_large", "message": "push state row would exceed the limit",
                           "actual": n, "limit": Limits.NOTIFY_STATE_ROW_MAX_BYTES, "event_id": v["event_id"]}
                    break
                # the send gate (notify.gate): a notice that fails any rule is not sent, never retried, and named on
                # #/ops — "blocked" must look unlike "sent" (degradation leaves a trace). No `also`: a blocked P0
                # opens no thread, so no update can follow it
                if m["key"] == "p0" and told is None:     # once per subscription, only when a P0 is about to go out
                    told = enrich(store, ledger, events_seen)
                if probs := notify.gate(m, v, site_url, told or [], nowi):
                    hold = notify.held(probs)
                    if not hold:       # a held notice is NOT recorded: next run checks it again and sends once it passes
                        mine = notify.record(mine, m["key"], None)
                        store.put_source_state(k, mine)
                        after[k] = mine
                    blocked.append({"subscription": s.id, "event_id": v["event_id"], "key": m["key"],
                                    "problems": probs[:3], **({"held": True} if hold else {})})
                    if hold:   # a held P0 is never silent: its event's status row names who holds it and why, uncut
                        events[v["event_id"]].setdefault("held_by", {})[s.id] = sorted(p["error"] for p in probs)
                    continue
                if mine.get("thread") and not notify.thread_tells(mine, v):
                    # the thread tells another story (a merge carried it here): open a new one — said once, on the row
                    log.warning(json.dumps({"station": "notify", "degraded": "thread_of_another_story",
                                            "event_id": v["event_id"], "subscription": s.id, "key": m["key"],
                                            "story": mine.get("story")}, ensure_ascii=False))
                    mine = notify.detach(mine, v, nowi, "another_story")
                    store.put_source_state(k, mine)
                try:
                    thread = senders[s.channel](cfg, s, {**m, "view": v}, mine.get("thread"), cache)
                # urllib errors are OSError; in-band API errors ValueError; a refused redirect (a webhook answering
                # 3xx: its allowlist is empty) is fetch.FetchError — a plain Exception, which escaped run() and
                # crashed the station for every later subscription, every cycle
                except SEND_ERRORS as ex:
                    err = {"error": "send_failed", "message": _safe(ex)}
                    break
                mine = notify.record(mine, m["key"], thread, m.get("also"))
                if m["key"] == "p0":    # what it said (a later change edits it) and whether it already said "exploited"
                    # … and what it was about: a thread is tied to the story it was sent for (notify.thread_tells)
                    mine = {**mine, "rendered": notify.rendered(m), "sent_at": nowi, "story": notify.story(v)}
                    if notify.exploited_reply(v, "") is not None:
                        mine = notify.record(mine, "exploited", None)
                store.put_source_state(k, mine)   # right after the send: at most once, even if the run dies next
                if m["key"] == "p0":   # gate G3's memory: CVEs and victim names of what this subscription announced
                    recent.append(notify.ledger_entry(v, nowi))
                    entry = recent[-1]
                    # stored as read plus this send: an old row is never rewritten with what its event says today
                    ledger, told = notify.ledger_add(ledger, entry), notify.ledger_add(told or [], entry)
                    store.put_source_state(kl, {"rows": ledger})
                if m["key"] == "p0" and (lag := latency.minutes(v.get("became_at") or v.get("first_seen") or "", now)) is not None:
                    pushed.append(["P0", lag])    # became P0 → this push (roadmap R0.5 / R8.8)
                after[k] = mine
                sent_n += 1
            if err or stopped:
                break
        if dmsg and not (err or stopped) and notify.wants_digest(s.filters):
            kd = state_key(DIGEST_ID, s.id)
            drow = store.get_source_state(kd)
            if dmsg["key"] not in (drow.get("keys") or []):
                if not baseline and not (stopped := _out_of_budget(sent_n, time_left)):
                    try:   # top level, never a thread: a digest is not about one event
                        senders[s.channel](cfg, s, {**dmsg, "view": {"event_id": DIGEST_ID}}, None, cache)
                        sent_n += 1
                    except SEND_ERRORS as ex:
                        err = {"error": "send_failed", "message": _safe(ex)}
                if not err and not stopped:   # baseline: today's digest counts as seen — the next one is sent
                    store.put_source_state(kd, {"keys": [dmsg["key"]]})   # only the latest day matters: one key, no growth
        if s.channel == "slack_channel" and not (err or stopped or baseline):
            n_edit, n_reply, ferr = follow(store, cfg, s, vs, site_url, now, recent, senders, time_left, sent_n)
            sent_n += n_reply
            if n_edit:
                status.setdefault("edited", {})[s.id] = n_edit
            err = err or ferr
        for v in hits[s.id]:                      # what is still unsent for this subscription, per event
            row = events[v["event_id"]]
            row["matched"] += 1
            k = state_key(v["event_id"], s.id)
            # only what this subscription takes (its kinds filter): an alarm-only DM matches every event and wants none
            # of their messages — counted unfiltered, it showed 16 events 「pending」 for ever (health sweep 2026-12-21)
            if [m for m in notify.plan(v, after.get(k, rows.get(k) or {}), site_url) if notify.wanted(s.filters, m)]:
                if err:
                    row["failed"] += 1
                    row.setdefault("errors", []).append(f"{s.id}: {err.get('error')}")
                else:
                    row["pending"] += 1
        subs[s.id] = {"status": "error" if err else ("baseline" if baseline else "ok"), "channel": s.channel,
                      "at": nowi, "sent": sent_n, "baselined": True, "matched": len(hits[s.id]),
                      **({"stopped": stopped} if stopped else {}), **({"error": err} if err else {})}
        if s.id not in based:
            based[s.id] = nowi
            store.put_source_state(BASELINED_KEY, based)  # before the status row: a timeout must not lose the flag
            based_before = dict(based)
        store.put_source_state(STATUS_KEY, status)    # per subscription: a timeout keeps what already happened
    if blocked:
        status["blocked"] = blocked[-20:]
    if any(r.get("status") == "error" for r in subs.values()):
        status["status"] = "degraded"
    store.put_source_state(STATUS_KEY, status)
    latency.record(store, pushed, now, latency.PUSH_KEY, latency.PUSH_HOURS)
    if based != based_before:
        store.put_source_state(BASELINED_KEY, based)
    return status
