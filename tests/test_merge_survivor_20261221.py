"""A merge keeps the story's id (live 2026-12-21, a team-channel 「new P0」 for the 52-day-old Binance theft).

An FBI article on a North Korean front company (CITA Lab) cited the FBI's tweet — which a context report of the same
alert had lent the Binance event — and Chainalysis's yearly theft report, whose page a 7-day-old bucket of 「loss」
articles held (an Anthropic forecast, yearly tallies, a 10-K). The bucket scored higher (it shares 「North Korean」,
「FBI」, 「TraderTraitor」 — the Binance event is found by name only through its victim), so the Binance theft was
absorbed INTO it: the survivor kept the bucket's id and the bucket's escalation of that morning, read 「fresh」, became
P0 and went out under an id the channel had never been sent. The older event survives now (pipeline._survivor)."""
from datetime import UTC, datetime

from test_pipeline_replay import _binance_open_event, _raw

from radar import notify, notify_station, pipeline, publish, registry, timeutil
from radar.store import MemoryStore

FBI_TWEET = "https://x.com/FBICyberBranch/status/2133683793214992854"
CHAINALYSIS = "https://www.chainalysis.com/blog/2027-crypto-crime-report-stolen-funds/"
BUCKET = "ev_63102f644aff105e"        # the live bucket's id
NOW = datetime(2026, 12, 21, 8, 35, 27, tzinfo=UTC)
SUB = {"id": "web3-p0", "owner": True, "channel": "slack_channel", "target": "C-W3",
       "filters": {"severity": ["P0"], "domain": ["web3"]}}
CFG = {"slack_bot_token": "xoxb-test", "rollout": "owner_only", "subscriptions": [SUB]}


def _put(store, raw, pin):
    """A stored report placed where the live one sat (event_pin: the same pipeline.attach, no re-matching)."""
    at = timeutil.iso(raw.published_at)
    it = pipeline.normalize(raw, registry.BY_ID[raw.source_id], raw.published_at)
    it.extra["event_pin"] = pin
    store.put_item(it)
    pipeline.attach(it, store, at, raw.published_at, pipeline.IngestResult())


def _world():
    """The Binance theft (10-29, stale by 12-21, P1) and the bucket of 「loss」 articles (12-14 … 12-21, escalated at
    08:29 that morning), as they stood when the FBI article arrived."""
    store = MemoryStore()
    _binance_open_event(store)
    [bid] = list(store.events)
    _put(store, _raw("unchained", "North Korean Hackers Hid Behind Sham Employer ‘CITA Lab’ to Hit Crypto Firms, FBI Says",
                     "North Korea’s TraderTraitor hackers posed as a blockchain infrastructure company called CITA Lab, "
                     "the FBI said.", when="2026-12-18T19:15:00Z", links=[FBI_TWEET]), bid)
    for src, title, text, when, url in [
        ("beincrypto", "Morgan Stanley Sees Anthropic Stock Up 44% Despite an Expected $20 Billion Loss in 2027",
         "The same note has Anthropic losing about $20 billion in 2027.", "2026-12-14T21:00:00Z", None),
        ("chainalysis_blog", "Crypto Theft Tops $10 Billion Amid Rising Nation-State and AI Threats",
         "Crypto theft hit a record $10 billion in 2026. North Korean hackers, tracked by the FBI as TraderTraitor, led.",
         "2026-12-17T14:00:00Z", CHAINALYSIS),
        ("gn_crypto_hack", "Crypto Theft Tops $10 Billion in Worst Year on Record, North Korea-Linked Attacks Account for 80%",
         "Crypto Theft Tops $10 Billion in Worst Year on Record, North Korea-Linked Attacks Account for 80% BigGo Finance",
         "2026-12-21T05:35:00Z", None),
        ("cryptonews", "Forward Industries confirms $548M loss in audited 10-K as Solana treasury halves",
         ("Forward Industries (NASDAQ: FWDI), a Solana treasury company, confirmed a $548 million net loss for fiscal "
          "2026 in its audited annual report."), "2026-12-21T08:29:09Z", None)]:
        _put(store, _raw(src, title, text, url=url, when=when), BUCKET)
    # the names the bucket held on 12-21, lent by its tallies under that day's rules (a tally is a digest since, and
    # lends none): the world as the bridging report met it, whatever the tally rule says now
    held = ["tok:fbi", "tok:korea", "tok:korean", "tok:north", "tok:tradertraitor", "tt:korean", "tt:north",
            "url:https://chainalysis.com/blog/2027-crypto-crime-report-stolen-funds"]
    bucket = store.get_event(BUCKET)
    bucket.keys = sorted(set(bucket.keys) | set(held))
    store.put_event(bucket)
    store.add_keys(BUCKET, held)
    # … and the FBI tweet the context report had lent the Binance event on 12-18 (it lends none since the merge guards)
    b = store.get_event(bid)
    b.keys = sorted(set(b.keys) | {"xs:2133683793214992854"})
    store.put_event(b)
    store.add_keys(bid, ["xs:2133683793214992854"])
    b = store.get_event(bid)
    store.put_event(pipeline.recompute(b, store.get_items(b.item_ids), NOW))
    return store, bid


BRIDGE = _raw("cryptonews", "FBI says North Korean front CITA Lab hacked crypto DevOps staff through fake job tests",
              "The FBI said on Thursday that North Korean hackers ran a fake blockchain company, CITA Lab, to infect crypto "
              "firms’ DevOps engineers. The bureau attributes the campaign to TraderTraitor. Chainalysis puts suspected "
              "North Korea-linked theft at nearly $8 billion. The largest theft was the $6.4 billion Binance hack on "
              "October 29. The CITA Lab alert does not link the two.",
              when="2026-12-21T08:29:23Z", links=[FBI_TWEET, CHAINALYSIS.rstrip("/")])


def test_the_world_is_the_live_one():
    store, bid = _world()
    assert store.get_event(bid).severity == "P1"                    # 52 days old: impact P0, not fresh
    bucket = store.get_event(BUCKET)
    assert bucket.first_seen > store.get_event(bid).first_seen and bucket.escalated_at == "2026-12-21T08:29:09Z"
    it = pipeline.normalize(BRIDGE, registry.BY_ID["cryptonews"], NOW)
    assert pipeline.find_events(it, store)[1] == []                 # since the merge guards nothing is merged: a
    # nameless bucket 46 days younger, joined by links only (pipeline._unproved_web3_merge)


def test_the_older_event_survives_a_merge_and_a_merge_alone_does_not_make_an_old_story_fresh():
    store, bid = _world()
    pipeline.ingest([BRIDGE], store, NOW)
    assert {bid, BUCKET} <= set(store.events)                       # since the merge guards: no merge at all
    ev = store.get_event(bid)
    assert ev.severity == "P1" and ev.escalated_at != "2026-12-21T08:29:09Z"
    assert not any(t["kind"] == "merged" for t in ev.timeline)
    # the survivor rule itself: test_merge_guards_20261221.py::test_a_late_follow_up_merges_under_the_theft_id_and_stays_p1


def test_the_channel_hears_no_new_p0_for_the_old_story(monkeypatch):
    store, _bid = _world()
    monkeypatch.setattr(publish, "_response", lambda e, s, now: None)
    sent = []

    def sender(cfg, sub, msg, thread, cache):
        sent.append((sub.id, msg["view"]["event_id"], msg["key"]))
        return thread or "T"
    senders = {c: sender for c in notify.CHANNELS}
    empty = MemoryStore()                                            # the subscription existed before the merge
    notify_station.run(empty, CFG, NOW, "https://site", senders)
    store.put_source_state(notify_station.BASELINED_KEY, empty.get_source_state(notify_station.BASELINED_KEY))
    pipeline.ingest([BRIDGE], store, NOW)
    notify_station.run(store, CFG, NOW, "https://site", senders)
    assert [m for m in sent if m[2] == "p0"] == []


def test_a_never_notified_story_that_a_merge_raises_is_still_a_fresh_p0():
    """Not weakened: two events nobody was told about, joined by a report whose evidence raises the union (T1 + T2 ⇒
    V2) — P0 now, under the older event's id (the report matches the younger first: it names Moonwell)."""
    t1, t2 = "0x" + "a1" * 32, "0x" + "b2" * 32
    store = MemoryStore()
    pipeline.ingest([_raw("theblock", "Attacker drains $3.1 million from a lending pool on Base",
                          f"Attack transaction https://basescan.org/tx/{t1}; $3.1 million drained.",
                          when="2026-12-19T10:00:00Z")], store, datetime(2026, 12, 19, 11, tzinfo=UTC))
    now = datetime(2026, 12, 21, 9, tzinfo=UTC)
    pipeline.ingest([_raw("cointelegraph", "Moonwell exploited for $12.4 million in oracle attack",
                          f"Moonwell lost $12.4 million; exploit tx https://basescan.org/tx/{t2}.",
                          when="2026-12-21T07:00:00Z")], store, now)
    older = min(store.events.values(), key=lambda e: e["first_seen"])["event_id"]
    text = (f"Chainalysis says the Moonwell exploit (https://basescan.org/tx/{t2}) and the earlier Base lending pool "
            f"drain (https://basescan.org/tx/{t1}) are one attack on Moonwell.")
    pipeline.ingest([_raw("chainalysis_blog", "Moonwell exploit: Chainalysis links the $12.4 million Moonwell drain to "
                          "the earlier Base pool attack", text, when="2026-12-21T08:30:00Z")], store, now)
    [ev] = store.events.values()
    assert ev["event_id"] == older and ev["severity"] == "P0" and len(ev["item_ids"]) == 3


def test_ties_keep_the_larger_event_then_the_lower_id():
    from radar.model import Event
    store = MemoryStore()
    for eid, n in (("ev_b", 1), ("ev_a", 1), ("ev_c", 3)):
        store.put_event(Event(event_id=eid, domain="web3", title=eid, first_seen="2026-12-01T00:00:00Z",
                              last_updated="2026-12-01T00:00:00Z", item_ids=[f"it_{eid}_{i}" for i in range(n)], keys=[]))
    assert pipeline._survivor(store, ["ev_b", "ev_a", "ev_c"]) == ("ev_c", ["ev_b", "ev_a"])
    assert pipeline._survivor(store, ["ev_b", "ev_a"]) == ("ev_a", ["ev_b"])
