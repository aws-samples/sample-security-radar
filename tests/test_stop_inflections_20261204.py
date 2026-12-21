"""A stop word in any inflection is a stop word (keys._stop). Live 2026-12-03: FATF's 「… Crypto Wallets Linked to Global
Scam Networks」 joined the Unocoin theft through tok:wallets (「81,000 Wallets Show $0」) — the list held 「wallet」."""
from __future__ import annotations

from radar import keys


def test_a_title_case_plural_of_a_stop_word_is_no_name():
    fatf = keys.entity_tokens("FATF Traces Over $100 Million in Stolen Funds Through Crypto Wallets Linked to Global Scam Networks")
    uno = keys.entity_tokens("Unocoin Hacked? India’s Oldest Crypto Exchange Freezes Logins as 81,000 Wallets Show $0")
    assert "wallets" not in fatf and "networks" not in fatf and "wallets" not in uno
    assert not (fatf & uno)                                        # nothing left to join the two stories by
    assert "unocoin" in uno and "fatf" in fatf


def test_names_survive_and_every_inflection_is_covered():
    t = keys.entity_tokens("Paxos, Drift and Atlas Users Hit as Bridges Exploited, Hacking Tokens")
    assert {"paxos", "drift", "atlas"} <= t                       # names ending in s, or English words, stay names
    assert not t & {"users", "bridges", "exploited", "hacking", "tokens"}
    assert keys._stop("exchanges") and keys._stop("attacked") and not keys._stop("paxos")
