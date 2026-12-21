"""A year's theft tally in theft words is a digest (live 2026-12-21).

Chainalysis's yearly report and its copies — 「Crypto Theft Tops $10 Billion …」 — were read as thefts: each opened or
joined an event as a $10B 「loss」, lent its names (North Korea, FBI, TraderTraitor), and with an Anthropic forecast and
a 10-K formed the bucket that later absorbed the Binance theft (tests/test_merge_survivor_20261221.py). The tally rule
(signals._LOSS_TALLY_PAT) knew 「hack losses」 and 「Web3 安全事件损失」 but not the theft wording."""
import pytest
from test_binance_follow_up_20261216 import INCIDENTS

from radar import signals

TALLIES = [       # the live titles, verbatim
    "Crypto Theft Tops $10 Billion Amid Rising Nation-State and AI Threats",
    "Crypto Theft Tops $10 Billion in 2026 as AI Tools Fuel Record 350 Attacks",
    "Crypto Theft Tops $10 Billion in Worst Year on Record, North Korea-Linked Attacks Account for 80%",
    ("Chainalysis Crypto Crime Report: Annual Stolen Funds Exceed $10 Billion, with Rising Threats from State-Sponsored "
     "Hackers and AI"),
    "How Far Apart Are the 2026 Crypto Theft Estimates, From USD 9 Billion to Above USD 10 Billion?",
    "Personal Crypto Wallet Theft Losses Exceed $1.3 Billion by Early December",
    "Chainalysis Estimates 2026 Crypto Theft at $10 Billion Through Early December",
    ("State-sponsored North Korean hackers stole 83% of all crypto taken in 2026, or $7.4 billion — a single heist "
     "alone accounted for $6.36 billion"),
    "2026 年加密盗窃创历史新高：超 100 亿美元被盗，近 80 亿美元流向涉朝黑客",
]
NOT_TALLIES = [
    *INCIDENTS,
    "Crypto theft at Bybit reaches $1.5 billion",                 # 「crypto theft at」 a victim, not at a figure
    "Mystery $106 Million Crypto Theft Hits EU Entity Days After Binance Hack",   # 「hits」 a victim
    "Bybit theft losses climb to $1.5B",
    "FBI says North Korean front CITA Lab hacked crypto DevOps staff through fake job tests",
    "2026年12月3日，某交易所加密资产被盗 500 万美元",
]


@pytest.mark.parametrize("title", TALLIES)
def test_a_years_theft_tally_is_a_loss_tally_digest(title):
    assert signals.is_digest(title) and signals.digest_kind(title) == "loss-tally", title


@pytest.mark.parametrize("title", NOT_TALLIES)
def test_one_theft_is_not_a_tally(title):
    assert not signals.is_digest(title), title
