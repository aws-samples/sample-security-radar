"""12-08 open item 3: 9 of the 10 events opened since 11-17 by vendor research blogs alone were no events — a quarterly
report, a weekly digest, a product introduction, a podcast. Their titles are context (signals.is_guide); a title naming
a real attack is not."""
from __future__ import annotations

import pytest

from radar import signals

CONTEXT = ["The State of Ransomware Q3 2026", "23rd November – Threat Intelligence Report",
           "Exploits and vulnerabilities in Q3 2026", "Introducing Function-Level Reachability for Rust",
           "Risky Biz Podcast: Eliminating Vulnerabilities Without Upgrading Dependencies"]
EVENTS = ["State-sponsored hackers exploit Ivanti zero-day", "Hackers stole $400M from exchanges in Q3 2026 hack spree",
          "Ransomware gang claims attack on state of Ohio systems", "Threat intelligence report: Lazarus behind Bybit hack"]


@pytest.mark.parametrize("title", CONTEXT)
def test_a_periodic_report_product_intro_or_podcast_is_context(title):
    assert signals.is_guide(title)


@pytest.mark.parametrize("title", EVENTS)
def test_a_title_naming_an_attack_is_not(title):
    assert not signals.is_guide(title)
