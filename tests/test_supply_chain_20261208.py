"""A supply-chain compromise is a security event even without a CVE or a malicious release yet (signals._SEC_EVENT).
Live 2026-12-07: Aikido's 「Stolen HashiCorp release keys put Terraform and Vault users at risk」 (T2, collected 09:24 UTC)
matched no word of the vocabulary, was stored as context and opened no event; a colleague looked for it in the radar
six hours later and found nothing."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from radar import pipeline, signals
from radar.model import RawItem
from radar.registry import BY_ID

HASHICORP = "Stolen HashiCorp release keys put Terraform and Vault users at risk"


@pytest.mark.parametrize("title", [
    HASHICORP,
    "GitHub Actions signing keys were compromised",
    "Compromised npm publishing tokens let attackers push new versions",
    "Malicious PyPI packages target developers",
    "Malicious VS Code extensions steal credentials",
    "npm package hijacked to steal crypto wallets",
    "Typosquatting campaign hits crates.io",
    "某开源项目遭供应链投毒",
    "官方签名密钥被盗，用户需立即核验",
])
def test_a_supply_chain_compromise_is_a_security_event(title):
    assert signals.security_event(title)


@pytest.mark.parametrize("title", [
    "Terraform 1.9 released with new features",
    "Release notes: Vault 1.18",
    "How to rotate your signing keys",
    "A compromise between speed and safety",
    "Managing API keys at scale",
])
def test_ordinary_release_and_key_management_news_is_not(title):
    assert not signals.security_event(title)


def test_the_hashicorp_report_opens_an_event():
    raw = RawItem(source_id="aikido", url="https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk",
                  title=HASHICORP, published_at=datetime(2026, 12, 7, 8, 0, tzinfo=UTC),
                  text="Stolen CI credentials could let an attacker sign and publish HashiCorp releases. No malicious release found yet. "
                       "Here's what to do until they're rotated. Category: Vulnerabilities & Threats")       # the live RSS text
    it = pipeline.normalize(raw, BY_ID["aikido"], datetime(2026, 12, 7, 9, 24, tzinfo=UTC))
    # the feed's section label 「Category: Vulnerabilities & Threats」 is no statement (pipeline._SECTION): the story
    # is an incident, so it meets the incident event another outlet's report opened (12-07 16:04, live)
    assert it.eventful and it.domain == "incident"


@pytest.mark.parametrize("title", [
    "12 Account Takeover (ATO) Protection Solutions : The 2026 Buyer’s Verdict Guide",
    "Stop Malicious Dependencies Before they Execute: Evo Dependency Firewall is Launching to Open Preview",
])
def test_a_buyers_guide_or_a_product_launch_opens_no_event(title):
    """12-08 dry run: the only two false hits of the supply-chain words among 23 T1 / T2 titles in 14 days."""
    assert signals.security_event(title) and signals.is_guide(title)
    raw = RawItem(source_id="gbhackers", url="https://gbhackers.com/x", title=title, text="", published_at=datetime(2026, 12, 7, tzinfo=UTC))
    assert not pipeline.normalize(raw, BY_ID["gbhackers"], datetime(2026, 12, 7, 1, tzinfo=UTC)).eventful


def test_the_1password_account_compromise_is_an_event():
    """Found by the same dry run: a T1 report the old words missed (「失陷」)."""
    assert signals.security_event("1Password 员工 GitHub 账号失陷：恶意代码进入后端，私有源码与 CI/CD 被触及")


def test_a_section_label_does_not_decide_the_domain_but_the_report_does():
    from radar.pipeline import _SECTION
    assert _SECTION.sub("", "No malicious release found yet. Category: Vulnerabilities & Threats") == "No malicious release found yet."
    raw = RawItem(source_id="aikido", url="https://www.aikido.dev/blog/y", title="Critical RCE patched in Example", published_at=datetime(2026, 12, 7, tzinfo=UTC),
                  text="A remote code execution vulnerability lets attackers run code. Category: News")
    assert pipeline.normalize(raw, BY_ID["aikido"], datetime(2026, 12, 7, 1, tzinfo=UTC)).domain == "vuln"   # its words still do
