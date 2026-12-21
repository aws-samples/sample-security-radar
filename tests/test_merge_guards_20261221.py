"""Merge guards after the 12-21 Binance re-push (decision 2026-12-21): what a report may lend its event, and which two
events one report may not merge.

Live 2026-12-21: a 7-day-old bucket of 「loss」 articles (an Anthropic forecast, yearly theft tallies, a 10-K) absorbed
the 52-day-old Binance theft through one FBI article's two links — the FBI's tweet, which a context-only report had lent
the Binance event on 12-18, and the Chainalysis yearly tally's page, which the tally had lent the bucket. Each rule here
is built from the live reports (titles, texts, links, dates as stored)."""
from dataclasses import replace
from datetime import UTC, datetime

from test_pipeline_replay import _binance_open_event, _raw

from radar import pipeline, registry
from radar.model import Event
from radar.store import MemoryStore

FBI_TWEET = "https://x.com/FBICyberBranch/status/2133683793214992854"
FBI_XS = "xs:2133683793214992854"
CHAINALYSIS = "https://www.chainalysis.com/blog/2027-crypto-crime-report-stolen-funds/"
CHAINALYSIS_KEY = "url:https://chainalysis.com/blog/2027-crypto-crime-report-stolen-funds"
NOW = datetime(2026, 12, 21, 8, 35, 27, tzinfo=UTC)

# it_f87af9a8f7abb846 — context-only; joined the Binance theft through Unchained's own 「related」 links
CONTEXT = _raw("unchained", "North Korean Hackers Hid Behind Sham Employer ‘CITA Lab’ to Hit Crypto Firms, FBI Says",
               "North Korea’s TraderTraitor hackers posed as a blockchain infrastructure company called CITA Lab , "
               "recruiting engineers at crypto firms and handing them rigged coding tests whose malware opened the way to "
               "their employers’ crypto, the FBI said in a public service announcement on Thursday.",
               url="https://unchainedcrypto.com/north-korean-hackers-hid-behind-sham-employer-cita-lab-to-hit-crypto-firms-fbi-says/",
               when="2026-12-18T19:15:00Z",
               links=["https://ic3.gov/PSA/2026/PSA261217", FBI_TWEET,
                      "https://unchainedcrypto.com/court-order-lets-doj-lock-up-1-2-billion-of-north-koreas-stolen-binance-crypto",
                      "https://unchainedcrypto.com/north-korean-hackers-hid-behind-sham-employer-cita-lab-to-hit-crypto-firms-fbi-says"])
# it_fbd30654d74f6187 — the yearly tally (a digest since 9f2b4e6)
TALLY = _raw("chainalysis_blog", "Crypto Theft Tops $10 Billion Amid Rising Nation-State and AI Threats",
             "Summary Crypto theft hit a record $10 billion in 2026. Losses more than doubled year over year, fueled by "
             "major… The post Crypto Theft Tops $10 Billion Amid Rising Nation-State and AI Threats appeared first on "
             "Chainalysis .", url=CHAINALYSIS, when="2026-12-17T14:00:00Z", links=[CHAINALYSIS.rstrip("/")])
# it_ab0c7203b27ad70e — the bridge
BRIDGE = _raw("cryptonews", "FBI says North Korean front CITA Lab hacked crypto DevOps staff through fake job tests",
              "The FBI said on Thursday, December 17, that North Korean hackers ran a fake blockchain company, CITA Lab, to "
              "infect crypto firms’ DevOps engineers with malware through job interviews and code tests. The alert names "
              "no victims and gives no company count or dollar figure. Chainalysis puts suspected North Korea-linked theft "
              "at nearly $8 billion. The largest theft was the $6.4 billion Binance hack on October 29.",
              url="https://cryptonews.com/news/fbi-cita-lab-tradertraitor-devops-malware/", when="2026-12-21T08:29:23Z",
              links=[FBI_TWEET, CHAINALYSIS.rstrip("/")])


def _item(raw):
    return pipeline.normalize(raw, registry.BY_ID[raw.source_id], raw.published_at)


def _put(store, raw, pin):
    """A stored report placed where the live one sat (event_pin: the same ingest and attach, no re-matching)."""
    raw = replace(raw, extra={**raw.extra, "event_pin": pin})
    pipeline.ingest([raw], store, raw.published_at)
    return store.get_item(_item(raw).item_id)


def _binance():
    store = MemoryStore()
    _binance_open_event(store)
    [bid] = list(store.events)
    return store, bid


def _hold(store, eid, held):
    """Keys an event held live under the rules of its day (the world as the next report met it)."""
    ev = store.get_event(eid)
    ev.keys = sorted(set(ev.keys) | set(held))
    store.put_event(ev)
    store.add_keys(eid, held)


# ---------------------------------------------------------------- 1. a context report lends nothing it cites

def test_a_context_report_lends_its_event_none_of_the_pages_it_cites():
    store, bid = _binance()
    it = _put(store, CONTEXT, bid)
    assert not it.eventful and FBI_XS in it.keys                       # it holds the tweet, as stored
    ev = store.get_event(bid)
    assert it.item_id in ev.item_ids                                   # listed under the event …
    assert FBI_XS not in ev.keys and bid not in store.event_ids_for_key(FBI_XS)      # … lends it no door that proves
    assert bid in store.event_ids_for_key(FBI_XS + "#cited")           # … only one that finds it
    later = _item(BRIDGE)
    assert bid in pipeline.find_events(later, store)[0:1] and pipeline.find_events(later, store)[1] == []
    assert f"url:{it.canonical_url}#ctx" in ev.keys                    # its own page still finds it (a relay)


def test_a_context_tweet_lends_neither_the_tweet_nor_the_article_it_cites():
    """lookonchain's context tweet (it_07a738d708e13577) quoting its earlier post; an article link is the url: case."""
    store, bid = _binance()
    article = "https://theblock.co/post/379001/binance-hacker-dumps-altcoins-for-eth"
    tweet = _raw("x_security", "Attention! The Binance hacker is now dumping $PEPE, $UNI, $LINK, and other tokens "
                 "on-chain for $ETH.", "Attention! The Binance hacker is now dumping $PEPE, $UNI, $LINK, and other tokens "
                 "on-chain for $ETH.", url="https://x.com/lookonchain/status/2115938836757037428", author="lookonchain",
                 extra={"x_status": "2115938836757037428"}, when="2026-10-29T22:48:25Z",
                 links=["https://x.com/lookonchain/status/2115932070858158190", article])
    it = _put(store, tweet, bid)
    assert not it.eventful and {"xs:2115932070858158190", f"url:{article}"} <= set(it.keys)   # it holds both, as stored
    ev = store.get_event(bid)
    assert "xs:2115932070858158190" not in ev.keys and f"url:{article}" not in ev.keys
    assert {"xs:2115932070858158190#cited", f"url:{article}#cited"} <= set(ev.keys)
    assert "xs:2115938836757037428" in ev.keys                         # the tweet itself is still found


# ---------------------------------------------------------------- 2. digests

def test_a_digest_listed_under_an_incident_lends_it_nothing():
    store, bid = _binance()
    it = _put(store, TALLY, bid)
    assert pipeline.is_digest(it)
    ev = store.get_event(bid)
    assert it.item_id in ev.item_ids
    assert CHAINALYSIS_KEY not in ev.keys and not any(k.startswith("dg:") for k in ev.keys)


def test_a_digest_still_gathers_its_own_kind():
    store = MemoryStore()
    pipeline.ingest([TALLY], store, NOW)
    [ev] = store.events.values()
    assert any(k.startswith("dg:loss-tally") for k in ev["keys"]) and CHAINALYSIS_KEY in ev["keys"]


def test_an_incident_report_does_not_join_an_event_of_digests():
    store = MemoryStore()
    pipeline.ingest([TALLY], store, NOW)
    [tally] = list(store.events)
    pipeline.ingest([BRIDGE], store, NOW)
    assert len(store.events) == 2 and store.get_event(tally).item_ids == [_item(TALLY).item_id]


def test_an_incident_event_holding_an_old_digest_key_still_takes_its_reports():
    """An event that a digest lent dg: under the old rules is not an event of digests (_digest_event)."""
    store, bid = _binance()
    _hold(store, bid, ["dg:loss-tally:2026-11"])
    t = datetime(2026, 11, 2, tzinfo=UTC)
    pipeline.ingest([_raw("theblock", "Binance hack: $250K of stolen funds deposited to Gate, 2 accounts frozen",
                          "Binance hack: $250K of stolen funds deposited to Gate, 2 accounts frozen",
                          when="2026-11-01T23:59:00Z")], store, t)
    assert len(store.get_event(bid).item_ids) == 3


def test_a_digest_is_not_the_bridge_of_two_events():
    """Two Binance events each hold the page of TRM's yearly tally (a tweet citing it); the tally arriving finds both."""
    page = "https://unchainedcrypto.com/trm-2026-crypto-hack-losses-near-9-billion"
    store = MemoryStore()
    for eid in ("ev_a", "ev_b"):
        store.put_event(Event(event_id=eid, domain="web3", title="Binance hack follow-up", first_seen="2026-12-14T00:00:00Z",
                              last_updated="2026-12-14T00:00:00Z", item_ids=[f"it_{eid}"], keys=[f"url:{page}", f"tok:{eid}"]))
        store.add_keys(eid, [f"url:{page}"])
    it = _item(_raw("unchained", "TRM: 2026 crypto hack losses near $9 billion", "TRM: 2026 crypto hack losses near $9 billion",
                    url=page, when="2026-12-15T09:00:00Z"))
    assert pipeline.is_digest(it) and it.eventful and f"url:{page}" in pipeline._lookup_keys(it)
    top, merge = pipeline.find_events(it, store)
    assert top in ("ev_a", "ev_b") and merge == []


# ---------------------------------------------------------------- 3. web3 merges without proof

def _bucket_world():
    """The Binance theft (10-29) and the bucket (12-14 …), each holding what it held live on 12-21."""
    store, bid = _binance()
    bucket = "ev_63102f644aff105e"
    for src, title, text, when in [
        ("beincrypto", "Morgan Stanley Sees Anthropic Stock Up 44% Despite an Expected $20 Billion Loss in 2027",
         "The same note has Anthropic losing about $20 billion in 2027.", "2026-12-14T21:00:00Z"),
        ("cryptonews", "Forward Industries confirms $548M loss in audited 10-K as Solana treasury halves",
         ("Forward Industries (NASDAQ: FWDI), a Solana treasury company, confirmed a $548 million net loss for fiscal "
          "2026 in its audited annual report."), "2026-12-21T08:29:09Z")]:
        _put(store, _raw(src, title, text, when=when), bucket)
    _hold(store, bid, [FBI_XS])
    _hold(store, bucket, [CHAINALYSIS_KEY, "tok:fbi", "tok:korean", "tok:north", "tok:tradertraitor"])
    b = store.get_event(bid)
    store.put_event(pipeline.recompute(b, store.get_items(b.item_ids), NOW))     # 52 days old by 12-21: P1
    return store, bid, bucket


def test_a_nameless_bucket_weeks_younger_is_not_merged_with_the_theft():
    store, bid, bucket = _bucket_world()
    it = _item(BRIDGE)
    top, merge = pipeline.find_events(it, store)
    assert {top} | set(merge) != {bid, bucket}
    pipeline.ingest([BRIDGE], store, NOW)
    assert {bid, bucket} <= set(store.events) and store.get_event(bid).severity == "P1"


def test_a_bucket_that_mentions_the_victim_weeks_later_is_still_not_the_theft():
    """A nameless event 46 days younger that states no loss of its own and names the victim in its headline (one report
    is not enough to make Binance its victim: headline_victims), joined by links only, is not the theft — past
    MERGE_NAMELESS_GAP_DAYS a nameless event is some other story's bucket, whatever it mentions."""
    store, bid = _binance()
    b = store.get_event(bid)
    store.put_event(pipeline.recompute(b, store.get_items(b.item_ids), NOW))
    bucket = "ev_bucket"
    _put(store, _raw("cryptonews", "Wallet Linked to Binance Hack Sells Another $38 Million in Ether",
                     "Wallet Linked to Binance Hack Sells Another $38 Million in Ether", when="2026-12-14T21:00:00Z"), bucket)
    _hold(store, bid, [FBI_XS])
    _hold(store, bucket, [CHAINALYSIS_KEY])
    assert not store.get_event(bucket).entities and not store.get_event(bucket).amount_usd_latest
    assert pipeline.find_events(_item(BRIDGE), store)[1] == []


def _follow_up_world(third):
    """Binance (10-29) and, 46 days later, an event of reports naming Binance in their headlines (real follow-up titles)."""
    store, bid = _binance()
    later = "ev_later"
    for n, title in enumerate(["Address Linked to Binance Hack Moves 11,898 Ether Worth $16.3 Million",
                               "Wallet Linked to Binance Hack Sells Another $38 Million in Ether",
                               "【被标记为攻击币安的黑客的地址转出 1.4 万枚 ETH，价值约 1910 万美元】", third]):
        _put(store, _raw("theblock", title, title, url=f"https://theblock.co/post/38{n}/binance-follow-up-{n}",
                         when=f"2026-12-14T0{n}:00:00Z"), later)
    first = "https://cointelegraph.com/news/binance-hack-attacker-moves-another-40m"
    _hold(store, bid, [f"url:{first}"])
    bridge = _raw("decrypt", "Binance hacker keeps laundering stolen funds, sleuths tie December moves to October theft",
                  "The wallets that moved $38 million in December belong to the Binance attacker, analysts said.",
                  when="2026-12-15T10:00:00Z", links=[first, "https://theblock.co/post/380/binance-follow-up-0"])
    return store, bid, later, _item(bridge)


def test_a_late_follow_up_of_the_same_theft_still_merges():
    store, bid, later, it = _follow_up_world("Address Linked to Binance Hack Moves 4,210 Ether Worth $12.1 Million")
    assert store.get_event(later).entities and not store.get_event(later).amount_usd_latest and it.eventful
    top, merge = pipeline.find_events(it, store)
    assert {top, *merge} == {bid, later}


def test_a_late_follow_up_merges_under_the_theft_id_and_stays_p1():
    """The survivor rule (pipeline._survivor) on a merge the guards allow: the follow-ups' event is matched first (the
    bridge cites two of its reports), the 46-day-old theft survives, and the union is not a fresh P0."""
    store, bid, later, _it = _follow_up_world("Address Linked to Binance Hack Moves 4,210 Ether Worth $12.1 Million")
    b = store.get_event(bid)
    store.put_event(pipeline.recompute(b, store.get_items(b.item_ids), datetime(2026, 12, 15, 10, 30, tzinfo=UTC)))
    bridge = _raw("decrypt", "Binance hacker keeps laundering stolen funds, sleuths tie December moves to October theft",
                  "The wallets that moved $38 million in December belong to the Binance attacker, analysts said.",
                  when="2026-12-15T10:00:00Z",
                  links=["https://cointelegraph.com/news/binance-hack-attacker-moves-another-40m",
                         "https://theblock.co/post/380/binance-follow-up-0", "https://theblock.co/post/381/binance-follow-up-1"])
    assert pipeline.find_events(_item(bridge), store) == (later, [bid])
    pipeline.ingest([bridge], store, datetime(2026, 12, 15, 10, 30, tzinfo=UTC))
    assert list(store.events) == [bid] and store.get_event(bid).severity == "P1"


def test_the_same_victim_weeks_later_with_another_loss_is_another_theft():
    store, bid, later, it = _follow_up_world("Binance hot wallet hacked again, $43.7 million drained")
    assert store.get_event(later).entities and store.get_event(later).amount_usd_latest
    top, merge = pipeline.find_events(it, store)
    assert {top, *merge} != {bid, later}


def _moonwell_world():
    """A nameless report of a Base pool drain (12-19) and, two days later, Moonwell's hack-database record (named)."""
    t1, t2 = "0x" + "a1" * 32, "0x" + "b2" * 32
    store = MemoryStore()
    pipeline.ingest([_raw("theblock", "Attacker drains $13.1 million from a lending pool on Base",
                          f"Attack transaction https://basescan.org/tx/{t1}; $13.1 million drained.",
                          url="https://theblock.co/post/1/base-pool-drain", when="2026-12-19T10:00:00Z")],
                    store, datetime(2026, 12, 19, 11, tzinfo=UTC))
    named = "ev_moonwell"
    _put(store, _raw("defillama_hacks", "Moonwell — Oracle Manipulation", f"exploit tx https://basescan.org/tx/{t2}",
                     url="https://defillama.com/hacks#Moonwell", when="2026-12-21T06:00:00Z",
                     extra={"entity": "Moonwell", "amount_usd": 12_400_000}), named)
    _put(store, _raw("cointelegraph", "Moonwell exploited for $12.4 million in oracle attack",
                     "Moonwell lost $12.4 million.", url="https://cointelegraph.com/news/moonwell-exploited",
                     when="2026-12-21T07:00:00Z"), named)
    assert store.get_event(named).entities and not next(e for e in store.events.values() if e["event_id"] != named)["entities"]
    return store, named, t1, t2


def test_a_nameless_older_event_does_not_absorb_a_named_one_through_links_alone():
    store, _named, _t1, _t2 = _moonwell_world()
    links = ["https://theblock.co/post/1/base-pool-drain", "https://cointelegraph.com/news/moonwell-exploited"]
    it = _item(_raw("chainalysis_blog", "Moonwell exploit: Chainalysis links the $12.4 million Moonwell drain to the "
                    "earlier Base pool attack", "Chainalysis says the two are one attack on Moonwell.",
                    when="2026-12-21T08:30:00Z", links=links))
    _top, merge = pipeline.find_events(it, store)
    assert merge == []


def test_the_attack_transaction_on_both_sides_proves_one_theft():
    store, _named, t1, t2 = _moonwell_world()
    it = _item(_raw("chainalysis_blog", "Moonwell exploit: Chainalysis links the $12.4 million Moonwell drain to the "
                    "earlier Base pool attack", f"The Moonwell exploit (https://basescan.org/tx/{t2}) and the Base pool "
                    f"drain (https://basescan.org/tx/{t1}) are one attack on Moonwell.", when="2026-12-21T08:30:00Z"))
    top, merge = pipeline.find_events(it, store)
    assert len({top, *merge}) == 2
