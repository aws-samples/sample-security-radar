"""Merge guards after the 12-21 Binance re-push (decision 2026-12-21), part 3: an event naming a victim and one naming
none are one story only when the nameless one names that victim too (or the attack tx ties them). Live reports."""
from datetime import UTC, datetime

from test_merge_guards_20261221 import _item, _put
from test_pipeline_replay import _raw

from radar import pipeline
from radar.store import MemoryStore

CYBER_TWEET = "https://x.com/BuildOnCyber/status/2124207519581327394"
XMR1_ARTICLE = ("https://www.theblock.co/news/defi/2026-11-20-wagyus-xmr1-wrapped-monero-plunges-99-after-13-million-hack-"
                "founder-promises-refunds-444747")


def test_a_theft_naming_no_victim_is_not_merged_into_another_victims_exploit_by_links():
    """Live 2026-11-22: Wagyu's XMR1 theft on Hyperliquid (11-20, $13M; no victim the radar names) and the Cyber bridge
    exploit (11-21, $1.1M, CyberConnect) became one event, which reached P0."""
    store = MemoryStore()
    xmr1, cyber = "ev_xmr1", "ev_cyber"
    _put(store, _raw("theblock", "Wagyu’s XMR1 wrapped Monero plunges 99% after $13 million hack as founder promises refunds",
                     "Wagyu’s founder pledged refunds after an attacker sold XMR1 Wrapped Monero tokens in a $13 million "
                     "exploit.", url=XMR1_ARTICLE, when="2026-11-20T16:11:00Z"), xmr1)
    _put(store, _raw("decrypt", "Wrapped Monero Token Collapses 99% After $13 Million Hack Blamed on Web Host",
                     "Wagyu’s XMR1 token fell more than 99% after an attacker moved 5.2 million tokens out of its deployer "
                     "account and sold a fraction of them for $13.5 million.",
                     url="https://decrypt.co/383732/wrapped-monero-token-collapses-99-after-13-million-hack-blamed-on-web-host",
                     when="2026-11-20T17:41:00Z"), xmr1)
    _put(store, _raw("defillama_hacks", "CyberConnect — Private Key Compromised", "CyberConnect Key Compromise Private Key "
                     "Compromised on Solana", url="https://defillama.com/hacks#CyberConnect", when="2026-11-21T00:00:00Z",
                     extra={"entity": "CyberConnect", "amount_usd": 1_100_000}), cyber)
    _put(store, _raw("slowmist_hacked", "Cyber Bridge — Unknown", "On November 21, 2026, Cyber’s cross-chain bridge "
                     "experienced an anomaly: approximately 5.213 million CYBER tokens were unexpectedly minted on Solana.",
                     url="https://hacked.slowmist.io/#2026-11-21-Cyber", when="2026-11-21T00:00:00Z",
                     links=[CYBER_TWEET], extra={"entity": "Cyber Bridge"}), cyber)
    assert store.get_event(cyber).entities and not store.get_event(xmr1).entities
    it = _item(_raw("w3igg", "Cyber bridge exploited for almost $1 million",
                    "An attacker minted 5.2 million unbacked CYBER tokens on Solana through Cyber's bridge and sold them.",
                    when="2026-11-22T07:25:00Z", links=[CYBER_TWEET, XMR1_ARTICLE]))
    top, merge = pipeline.find_events(it, store)
    assert top == cyber and merge == []


def test_a_nameless_report_whose_headline_names_the_victim_still_joins_it():
    """Live 2026-12-07: The Defiant's 「Bebop Says $5.24 Million Frozen After Dec. 5 Exploit」 (its body never says Bebop,
    so it holds no name key — only its headline names the victim) and the Bebop records, bridged by Cryptopolitan."""
    store = MemoryStore()
    bebop = "ev_bebop"
    defiant = "https://thedefiant.io/news/hacks/bebop-says-5-24-million-frozen-after-dec-5-exploit"
    pipeline.ingest([_raw("thedefiant", "Bebop Says $5.24 Million Frozen After Dec. 5 Exploit",
                          "The trading platform said the attack affected two market makers but did not expose user wallets "
                          "or token approvals.... Read the full story at The Defiant", url=defiant,
                          when="2026-12-06T21:29:09Z")], store, datetime(2026, 12, 6, 22, tzinfo=UTC))
    # the hack databases' records, collected after it (dated by the incident)
    _put(store, _raw("slowmist_hacked", "Bebop — Smart Contract Vulnerability", "On December 5, 2026, an attacker exploited "
                     "how Bebop’s settlement contract validates signatures.", url="https://hacked.slowmist.io/#2026-12-05-Bebop",
                     when="2026-12-05T00:00:00Z", links=["https://x.com/bebop_dex/status/2129674584764891244"],
                     extra={"entity": "Bebop", "amount_usd": 5_300_000}), bebop)
    [other] = [e for e in store.events if e != bebop]
    assert not store.get_event(other).entities
    assert not any(k.startswith("tok:bebop") for k in store.get_event(other).keys)     # the headline is all it says
    it = _item(_raw("cryptopolitan", "Bebop freezes 99% of stolen crypto, but recovery remains uncertain",
                    "Bebop said $5.24 million of the roughly $5.3 million stolen from two of its market makers on December "
                    "5 had been frozen.", url="https://www.cryptopolitan.com/bebop-freezes-99-of-stolen-crypto/",
                    when="2026-12-07T09:56:21Z",
                    links=["https://x.com/bebop_dex/status/2129674584764891244", defiant]))
    top, merge = pipeline.find_events(it, store)
    assert {top, *merge} == {bebop, other}



def test_the_web3_guards_leave_vulnerability_events_alone():
    """A 2026 PoC repo keyed only by its nickname is the 2021 Log4j event's (_names_its_cve, 12-03 audit), named vendor
    or not, weeks apart or not."""
    from radar.model import Event
    log4j = Event(event_id="ev_log4j", domain="vuln", title="CVE-2021-44228 Apache Log4j2", first_seen="2021-12-10T00:00:00Z",
                  last_updated="2021-12-10T00:00:00Z", item_ids=[], keys=["cve:CVE-2021-44228"], entities=["Apache"])
    repo = Event(event_id="ev_repo", domain="vuln", title="log4shell-scanner exploit", first_seen="2026-11-20T00:00:00Z",
                 last_updated="2026-11-20T00:00:00Z", item_ids=[], keys=["tok:log4shell"])
    assert not pipeline._unproved_web3_merge(log4j, repo, False)


def test_a_page_only_a_context_report_cites_proves_no_merge():
    """The FBI's tweet reaches the Binance theft only through the context report that cited it (#cited). A report citing
    the tweet and two pages of the later Binance follow-ups' event joins that event and merges nothing; one citing the
    tweet and the later event once finds Binance first (older) — and still merges nothing."""
    from test_merge_guards_20261221 import CONTEXT, FBI_TWEET, _follow_up_world
    store, bid, later, _it = _follow_up_world("Address Linked to Binance Hack Moves 4,210 Ether Worth $12.1 Million")
    _put(store, CONTEXT, bid)
    pages = ["https://theblock.co/post/380/binance-follow-up-0", "https://theblock.co/post/381/binance-follow-up-1"]
    for links, top in (([FBI_TWEET, *pages], later), ([FBI_TWEET, pages[0]], bid)):
        it = _item(_raw("decrypt", "North Korean hackers behind the CITA Lab front move another $38 million in stolen ETH",
                        "Wallets tied to North Korean hackers moved $38 million in ETH on Friday, the FBI said.",
                        when="2026-12-18T21:00:00Z", links=links))
        assert it.eventful and pipeline.find_events(it, store) == (top, [])


def test_two_nameless_events_of_one_theft_still_merge_through_links():
    """Two outlets' first XMR1 reports (11-20) in two events; Cointelegraph's report citing both joins them."""
    store = MemoryStore()
    _put(store, _raw("theblock", "Wagyu’s XMR1 wrapped Monero plunges 99% after $13 million hack as founder promises refunds",
                     "Wagyu’s founder pledged refunds after an attacker sold XMR1 Wrapped Monero tokens in a $13 million "
                     "exploit.", url=XMR1_ARTICLE, when="2026-11-20T16:11:00Z"), "ev_a")
    decrypt = "https://decrypt.co/383732/wrapped-monero-token-collapses-99-after-13-million-hack-blamed-on-web-host"
    _put(store, _raw("decrypt", "Wrapped Monero Token Collapses 99% After $13 Million Hack Blamed on Web Host",
                     "Wagyu’s XMR1 token fell more than 99% after an attacker moved 5.2 million tokens out of its deployer "
                     "account and sold a fraction of them for $13.5 million.", url=decrypt, when="2026-11-20T17:41:00Z"), "ev_b")
    assert not store.get_event("ev_a").entities and not store.get_event("ev_b").entities
    it = _item(_raw("cointelegraph", "Wrapped Monero token crashes 99.8% amid suspected $13.5M exploit",
                    "XMR1 lost 99.8% after an attacker sold tokens minted from Wagyu's deployer account.",
                    when="2026-11-20T19:37:00Z", links=[XMR1_ARTICLE, decrypt]))
    top, merge = pipeline.find_events(it, store)
    assert {top, *merge} == {"ev_a", "ev_b"}
