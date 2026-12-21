"""12-08 audit: GoPlus's monthly Web3 loss tally (five copies, 「11 月 Web3 安全损失 2.37 亿美元」) sat in the French-bank
theft event — statistics across a month's incidents are a digest, not a report of one incident."""
from radar import signals


def test_a_month_tally_of_web3_losses_is_a_digest():
    for t in ("报告：11月Web3安全损失2.37亿美元，权限问题占94.90%",
              "【GoPlus Security：11 月 Web3 安全损失 2.37 亿美元，权限问题占 94.9%】",
              "11月Web3安全事件损失约2.37亿美元，权限问题占94.90%",
              "十月份加密行业损失约1.2亿美元"):
        assert signals.is_digest(t), t


def test_a_dated_incident_or_a_month_without_a_tally_is_not():
    for t in ("12月3日，Upbit遭攻击损失3000万美元",
              "12 月 3 日 Web3 项目遭攻击损失 500 万美元",
              "French bank’s $133M hack tops November crypto-linked thefts: PeckShield",
              "某交易所11月被盗，损失约4000万美元"):
        assert not signals.is_digest(t), t


def test_a_compliance_playbook_is_advice():
    """Live 12-08: Tenable's 「Start with exposure: a BOD 26-04 compliance playbook for federal agencies」 named PHP2Shell's
    and Java4Shell's CVEs side by side as a report of an event."""
    assert signals.is_guide("Start with exposure: a BOD 26-04 compliance playbook for federal agencies")
    assert not signals.is_guide("Inside the Scattered Spider playbook: how the group breached MGM")
