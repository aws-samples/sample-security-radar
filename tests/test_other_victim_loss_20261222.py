"""A loss that belongs to someone else (12-22; left open by the v1.6.75 integration): a report that dates its story by
another victim's theft — 「after the $1.5B Bybit hack」, 「继 Bybit 被盗 14 亿美元之后」 — gave that figure to its own
event. Fixtures are stored reports (fixtures/web3/other_victim_items_20261222.json, texts cut to their first sentences):
- ev_2d65c14213016eba, one report, read $292M: 「Mantle Proposes 30K $ETH Loan to Aave After $292M Kelp Exploit」;
- the THORChain vote story read Bybit's $1.5B as its loss (P1) — while an event whose headlines are about Bybit keeps it;
- a T1 tweet in the Mercado Bitcoin event: 「Days after the $6.3B Binance hot-wallet drain, a second major exchange …」 made
  the $49M theft a $6.3B one beside a single other report."""
import json
from datetime import UTC, datetime
from pathlib import Path

from radar import pipeline, signals
from radar.model import Event, Item

NOW = datetime(2026, 12, 22, tzinfo=UTC)
ROWS = json.loads((Path(__file__).parent / "fixtures" / "web3" / "other_victim_items_20261222.json").read_text())
MANTLE, THOR, THOR_TG, THOR_GN, BYBIT = ("it_8cd1d911af9c02c1", "it_12da82f9343f5ccd", "it_836c4ba70f868b6e",
                                        "it_ea3630235df38295", "it_92e1f95e1a2fc2ba")
TWEET, MERCADO = "it_ecee995a156c6bb8", "it_ae0e1174f0129ef0"


def _item(iid: str) -> Item:
    d = dict(ROWS[iid])
    pts = d.pop("pts")
    return Item.from_dict({**d, "canonical_url": d["url"], "content_hash": "x", "links": [], "keys": [],
                           "extra": {"amount_history": pts}})


def _event(*ids: str) -> Event:
    items = [_item(i) for i in ids]
    ev = Event(event_id="ev_00000000000022a0", domain="web3", title="", first_seen=items[0].published_at,
               last_updated=items[0].published_at, item_ids=list(ids), keys=[])
    return pipeline.recompute(ev, items, NOW)


def test_the_figure_of_the_theft_a_headline_dates_itself_by_is_not_its_events_loss():
    ev = _event(MANTLE)
    assert ev.amount_usd_latest is None and [p["kind"] for p in ev.amount_history] == ["context"]
    assert ev.amount_history[0]["value"] == 292_000_000


def test_a_story_told_after_another_victims_theft_is_not_that_theft():
    ev = _event(THOR, THOR_TG, THOR_GN)          # the tg copy says it in its body only: 「EXCLUSIVE:」 is its headline
    assert ev.amount_usd_latest is None and ev.severity == "P2"
    assert {p["kind"] for p in ev.amount_history} == {"context"}


def test_an_event_whose_headlines_are_about_that_victim_keeps_the_figure():
    ev = _event(THOR, THOR_TG, THOR_GN, BYBIT)   # 「Bybit Adopts Zero-Trust Model After $1.4B Ether Hack」: Bybit's story
    assert ev.amount_usd_latest == 1_500_000_000 and ev.severity == "P1"
    assert {p["kind"] for p in ev.amount_history} == {"loss"}


def test_a_tweet_recalling_binances_theft_does_not_make_mercados_49m_a_6_3b_theft():
    ev = _event(TWEET, MERCADO)
    assert ev.amount_usd_latest == 40_000_000
    assert [(p["value"], p["kind"]) for p in ev.amount_history] == [(6_300_000_000, "context"), (40_000_000, "loss")]


def test_the_wordings_that_give_a_figure_to_a_named_victim():
    assert signals.attributed_figures("继 Bybit 被盗 14 亿美元之后，又一交易所热钱包遭攻击") == [(1.4e9, "Bybit")]
    assert signals.attributed_figures("继Bitget被盗3.87亿美元后") == [(3.87e8, "Bitget")]
    assert signals.attributed_figures("Bybit 15 亿美元黑客案后 THORChain 恢复以太坊交易") == [(1.5e9, "Bybit")]
    assert signals.attributed_figures("eclipsing the $625 million Ronin bridge hack") == [(6.25e8, "Ronin bridge")]
    # no victim named: the event's own theft, as every follow-up headline says it
    for own in ("Mercado Bitcoin halts withdrawals after $40 million hack", "Binance CFO exits days after $6.3B crypto hack",
                "Wagyu operator pledges personal refunds after $13M XMR1 collapse",
                # the replay's one wrong turn of the first draft: a quantity, and where money came from
                "Ankr Ethereum Bridge Loses More Than $303,000 in Five-Transaction Exploit",
                "U.S. filed forfeiture complaint to recover more than $1 billion from Binance hack"):
        assert signals.attributed_figures(own) == [], own
    assert signals.without_attributions("Kraken Drops LayerZero for Chainlink After $292M Kelp Exploit").strip() == \
        "Kraken Drops LayerZero for Chainlink"
