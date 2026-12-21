"""A CVE story from a source without a domain is a vulnerability unless it is a crypto theft (12-08 recluster-plan
review: one 「Token」 at character 1,112 made rapid7's vCenter analysis web3)."""
from radar import pipeline


def test_a_general_outlets_cve_analysis_with_a_crypto_word_is_a_vulnerability():
    text = ("Analysis: CVE-2026-123890 in VMware vCenter\nThe flaw allows remote code execution. The attacker reuses "
            "the session token to reach the management API.")
    assert pipeline._classify(None, text, True) == "vuln"


def test_a_crypto_theft_naming_a_cve_stays_web3():
    text = "Hackers drained $4M from the Zyntrax bridge\nThe attacker used CVE-2026-1111 in its wallet library."
    assert pipeline._classify(None, text, True) == "web3"


def test_a_crypto_outlets_cve_theft_with_the_theft_in_its_body_stays_web3():
    text = "Zyntrax patches CVE-2026-2222\nHackers drained $4M in USDC from the bridge before the fix."
    assert pipeline._classify(None, text, True, crypto_source=True) == "web3"
