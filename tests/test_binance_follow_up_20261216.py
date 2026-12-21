"""v1.6.69 — the Binance follow-up event (live 2026-12-15, EventAnomaly alarm: $9B ↔ $19.1M ↔ $9.6B).

46 days after the Binance theft's first report, its follow-ups — the attacker moving and selling the coins, Tether's
yearly freeze total, and fifteen copies of CertiK's and TRM's 2026 loss tallies — opened an event of their own. Four
rules: a year's tally is a digest (one event across outlets); the attacker's moves are not a loss; the part of a frozen
figure is frozen; an attacker-moves headline naming the victim joins the theft past the name window."""
from datetime import UTC, datetime, timedelta

import pytest
from test_pipeline_replay import _binance_open_event, _raw, _web3, _web3_events

from radar import pipeline, signals
from radar.store import MemoryStore

TALLIES = [
    "2026 年 Web3 安全事件损失达 96.2 亿美元",
    "CertiK：2026年Web3安全事件损失约96.2亿美元，较去年增长",
    "2026年度加密行业被盗总额达 90 亿美元",
    "Crypto Hack Losses Reach Record Nearly $9 Billion in 2026",
    "Web3 security losses top $9.6B as Binance theft dominates",
    "TRM: 2026 crypto hack losses near $9 billion",
    "Crypto hacks hit a record in 2026, TRM says",
]
INCIDENTS = [
    "2026年12月3日，某交易所遭攻击损失500万美元",
    "Cetus hack losses climb to $223M",
    "Upbit 热钱包异常转出约 3.6 亿美元资产",
    "Bybit hacked: $1.5B stolen from cold wallet",
]


@pytest.mark.parametrize("title", TALLIES)
def test_a_years_loss_tally_is_a_digest_of_its_own_kind(title):
    assert signals.is_digest(title) and signals.digest_kind(title) == "loss-tally", title


@pytest.mark.parametrize("title", INCIDENTS)
def test_an_incident_is_not_a_tally(title):
    assert not signals.is_digest(title), title


def test_the_same_tally_from_several_outlets_is_one_event():
    store = MemoryStore()
    t = datetime(2026, 12, 15, 6, tzinfo=UTC)
    pipeline.ingest([_raw("panews", TALLIES[0], TALLIES[0], when="2026-12-15T01:00:00Z"),
                     _raw("cointelegraph", TALLIES[3], TALLIES[3], when="2026-12-15T02:00:00Z"),
                     _raw("theblock", TALLIES[5], TALLIES[5], when="2026-12-15T03:00:00Z")], store, t)
    evs = list(store.events.values())
    assert len(evs) == 1 and len(evs[0]["item_ids"]) == 3, [(e["title"], len(e["item_ids"])) for e in evs]
    assert evs[0]["amount_usd_latest"] is None          # a tally claims no loss


@pytest.mark.parametrize("title", [
    "币安黑客分 54 笔转出 1,910 万美元 ETH，部分资金经跨链兑换为 BTC",
    "Address Linked to Binance Hack Moves 11,898 Ether Worth $16.3 Million",
    "Wallet Linked to Binance Hack Sells Another $38 Million in Ether",
    "【被标记为攻击币安的黑客的地址转出 1.4 万枚 ETH，价值约 1910 万美元】",
])
def test_the_attacker_moving_the_coins_is_not_the_loss(title):
    assert [k for _, k in signals.amount_mentions(title)] == ["context"], signals.amount_mentions(title)
    assert signals.amount_kind(title) == "context"          # the whole headline's measure too (amount_kind)


def test_a_sale_in_chinese_is_context():
    assert signals.amount_kind("该地址出售 3,800 万美元 ETH") == "context"


def test_a_theft_without_a_named_attacker_is_still_the_loss():
    assert signals.amount_mentions("Upbit 热钱包异常转出约 3.6 亿美元资产") == [(360_000_000.0, "loss")]


@pytest.mark.parametrize("title", [
    "Tether Says It Froze $3.7B in Illicit USDT in 2026, Including $1.7B Linked to Binance Hack",
    "Tether Froze $3.7B in 2026, $1.7B From Binance Hack",
])
def test_the_part_of_a_frozen_figure_is_frozen(title):
    assert signals.amount_mentions(title) == [(3_700_000_000.0, "frozen"), (1_700_000_000.0, "frozen")]


def test_a_stated_loss_beside_a_freeze_stays_a_loss():
    assert signals.amount_mentions("Exchange froze $5M, $12M stolen in hack") == [(5e6, "frozen"), (12e6, "loss")]


def test_an_etf_outflow_is_not_an_incident():
    assert not signals.web3_incident("Bitcoin ETFs Lost a Record $6.2 Billion: Which Two Altcoins Escaped?")
    assert signals.web3_incident("Exchange lost $40M after hot wallet exploit")


def test_an_etf_outflows_figure_is_context_not_a_loss():
    """The 3 ETF reports stored before v1.6.69 stay eventful (stored); their event must still claim no $6.2B loss."""
    title = "Bitcoin ETFs Lost a Record $6.2 Billion: Which Two Altcoins Escaped?"
    assert signals.amount_kind(title) == "context"
    assert signals.amount_mentions(title) == [(6_200_000_000.0, "context")]


def test_another_victims_name_in_an_attacker_moves_headline_does_not_take_it():
    """Labelled corpus: 「币安黑客…通过 THORChain、Chainflip 转移资产」 joined THORChain's own May exploit event."""
    store = MemoryStore()
    pipeline.ingest([_raw("defillama_hacks", "THORChain DEX — Bridge Logic Flaw", when="2026-10-20T10:00:00Z",
                          url="https://defillama.com/hacks#THORChain", extra={"entity": "THORChain", "amount_usd": 11_000_000})],
                    store, datetime(2026, 10, 21, tzinfo=UTC))
    t = datetime(2026, 12, 10, tzinfo=UTC)
    pipeline.ingest([_web3("panews", "币安黑客近 9 亿美元资金已转出，近日通过 THORChain 转移资产", "2026-12-09T12:00:00Z", t)],
                    store, t)
    thor = next(e for e in store.events.values() if "THORChain" in e["title"])
    assert len(thor["item_ids"]) == 1


def test_an_attacker_moves_headline_past_the_window_joins_the_theft_it_names():
    store = MemoryStore()
    _binance_open_event(store)
    t = datetime(2026, 12, 14, 9, tzinfo=UTC)
    pipeline.ingest([_web3("cointelegraph", "Wallet Linked to Binance Hack Sells Another $38 Million in Ether",
                           "2026-12-14T08:00:00Z", t)], store, t)
    [ev] = _web3_events(store)
    assert len(ev["item_ids"]) == 3 and ev["amount_usd_latest"] == 6_300_000_000
    # … for as long as LATE_LOSS_EXACT_DAYS after the latest evidence, not forever
    late = datetime(2027, 7, 1, tzinfo=UTC)                                   # 199 days on
    pipeline.ingest([_web3("cointelegraph", "Wallet Linked to Binance Hack Moves $5 Million in Ether",
                           (late - timedelta(hours=1)).isoformat().replace("+00:00", "Z"), late)], store, late)
    assert len(_web3_events(store)) == 2


def test_a_figure_only_a_body_states_does_not_replace_a_headlines():
    """Live 2026-12-14/15 (Ledger flaw, Kaspa event, alarm loss_changed): a body recalled another story's loss —
    「相关损失可能超过 8,600 万美元」 (tampered devices), 「被盗的比特币价值超过 100 万美元」 (Taproot thefts) — and each later
    body-only figure became the event's loss: $37M → $86M → $1M."""
    store = MemoryStore()
    t = datetime(2026, 12, 16, tzinfo=UTC)
    pipeline.ingest([
        _web3("odaily", "Ledger漏洞事件：约3700万美元KAS被盗转至与Unlost.money相关地址", "2026-12-13T22:40:00Z", t),
        _raw("chaincatcher", "Ledger 漏洞已致约 11.5 枚 BTC 被盗",
             "Ledger 漏洞已致约 11.5 枚 BTC 被盗。另据链上调查员估算，经销商售出的被植入硬件的设备，相关损失可能超过 8,600 万美元。",
             when="2026-12-14T15:49:00Z"),
        _raw("odaily", "Ledger发布漏洞复盘，Taproot持仓16天内净减少58,706枚比特币",
             "Ledger 发布漏洞复盘。有估算称，因该弱点被盗的比特币价值超过 100 万美元。", when="2026-12-15T15:55:00Z"),
    ], store, t)
    ev = max(store.events.values(), key=lambda e: len(e["item_ids"]))
    assert ev["amount_usd_latest"] == 37_000_000, [(e["title"], e["amount_usd_latest"], len(e["item_ids"])) for e in store.events.values()]
