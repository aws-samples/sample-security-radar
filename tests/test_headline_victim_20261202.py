"""Live 2026-12-01: the 11-20 Binance theft event, built from news only, had no named victim, so find_events rule (a)
never applied; single shared body words pulled in an HTX OTC refund, an Unlock DAO attack and "Trump-linked token
holders lost $5.6B" — the Unlock report made it "confirmed", P1 → P0, and a P0 reached the team channel 11 days after
the theft (retracted). pipeline.headline_victims: the exchange that names most of an event's headlines is its victim."""
from __future__ import annotations

from datetime import UTC, datetime

from test_pipeline_replay import _raw, _web3_events

from radar import pipeline, registry
from radar.limits import Limits
from radar.store import MemoryStore

T0 = datetime(2026, 11, 20, 12, tzinfo=UTC)
BODY = "Funds were swapped on OTC desks and through THORChain; Elliptic and Arkham traced the wallets."


def _news(source, title, when, body=BODY):
    raw = _raw(source, title, f"{title}. {body}", when=when)
    assert pipeline.normalize(raw, registry.BY_ID[source], T0).eventful, title
    return raw


def _binance_news_event(store):
    """Three news reports of the Binance theft, none carrying a structured victim (no DeFiLlama / SlowMist record)."""
    pipeline.ingest([_news("cointelegraph", "Binance hackers move $594M in stolen ETH through THORChain", "2026-11-20T09:00:00Z"),
                     _news("theblock", "Binance hack: attacker launders another $149M via coinjoin", "2026-11-20T11:00:00Z"),
                     _news("panews", "币安被盗事件关联地址约16分钟内转出约19.7万枚ETH，价值约3.46亿美元", "2026-11-20T12:00:00Z")],
                    store, T0)


def test_the_exchange_most_headlines_name_becomes_the_victim():
    store = MemoryStore()
    _binance_news_event(store)
    [ev] = _web3_events(store)
    assert ev["entities"] == ["binance"]


def test_a_report_sharing_only_a_body_word_stays_out_of_the_victims_event():
    """The HTX OTC refund shared tok:otc with Binance coverage and joined it (live 11-23)."""
    store = MemoryStore()
    _binance_news_event(store)
    t = datetime(2026, 11, 23, 4, tzinfo=UTC)
    pipeline.ingest([_news("techflowpost", "火币 OTC 协助商家追回误转资金，累计挽回商家损失超百万美元", "2026-11-23T03:48:00Z",
                           body="火币 HTX 协助一名 OTC 商家追回因转账失误转出的 8,361 USDT。")], store, t)
    evs = _web3_events(store)
    assert len(evs) == 2 and len(evs[0]["item_ids"]) == 3


def test_a_follow_up_naming_the_victim_still_joins():
    store = MemoryStore()
    _binance_news_event(store)
    t = datetime(2026, 11, 22, 21, tzinfo=UTC)                     # inside the ENTITY_WINDOW_DAYS name window
    pipeline.ingest([_news("decrypt", "North Korea moves $247 million of Binance hack loot through Bitcoin mixers",
                           "2026-11-22T20:36:00Z")], store, t)
    [ev] = _web3_events(store)
    assert len(ev["item_ids"]) == 4


def _items(titles, entity=None):
    out = []
    for n, title in enumerate(titles):
        raw = _raw("cointelegraph", title, title, when=f"2026-11-20T1{n}:00:00Z",
                   extra={"entity": entity} if entity and n == 0 else None)
        out.append(pipeline.normalize(raw, registry.BY_ID["cointelegraph"], T0))
    return out


def test_one_headline_naming_an_exchange_as_a_destination_does_not_make_it_the_victim():
    """「…hacker deposits funds to Binance」 names where the money went (the single-headline variant of this rule merged
    the UXLINK and Drift hackers' events through Binance)."""
    items = _items(["UXLINK hacker moves $5M stolen ETH to Tornado", "UXLINK exploiter bridges $3M stolen funds",
                    "UXLINK hacker deposits $2M stolen funds to Binance", "UXLINK attacker swaps $1M stolen USDT"])
    assert pipeline.headline_victims(items) == []


def test_a_structured_victim_wins_and_a_tie_names_nobody():
    assert pipeline.headline_victims(_items(["Binance hack: $40M more stolen"] * 3, entity="Bybit")) == ["Bybit"]
    tie = _items(["Binance and OKX hacked, $40M stolen", "Binance and OKX hack: $10M more stolen", "OKX, Binance hacked: $5M stolen"])
    assert all(i.eventful for i in tie) and pipeline.headline_victims(tie) == []


def test_too_few_headlines_name_nobody():
    two = _items(["Binance hacked, $40M stolen", "Binance hack: $10M more stolen"])
    assert Limits.HEADLINE_VICTIM_MIN_REPORTS == 3 and pipeline.headline_victims(two) == []
