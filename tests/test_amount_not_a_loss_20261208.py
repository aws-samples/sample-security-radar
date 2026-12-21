"""Figures that are not a loss (12-08 audit: ≥ 8 P1 amounts wrong — OKX's denied $2.0B, Liquid's $1.9B unfrozen, WHI's
$752M IPO, a funding round, a revenue loss; about 30 DOJ seizures in the Binance story read as new losses)."""
import pytest

from radar import signals


def _kinds(title):
    return [k for _, k in signals.amount_mentions(title)]


@pytest.mark.parametrize("title", [
    "OKX Star辟谣交易所被盗超20亿美元的说法",
    "Liquid Network Hack: 598.5 BTC Drained as $1.9B Unfrozen",
])
def test_a_denied_or_released_figure_is_not_the_loss(title):
    assert _kinds(title) == ["context"]


@pytest.mark.parametrize("title", [
    "WHI Holdings因网络攻击取消7.52亿美元IPO",
    "Aikido融下3.7亿美元",
    "微软高管：Outlook服务中断可能导致近5亿美元的收入损失",
])
def test_an_offering_a_raise_or_revenue_is_not_the_loss(title):
    assert _kinds(title) == ["context"]


def test_a_seizure_is_a_freeze_not_a_loss():
    assert _kinds("US sues to seize $1.1 billion in crypto tied to Binance hack") == ["frozen"]


@pytest.mark.parametrize("title", [
    "Exchange X denies rumours of insolvency after users lost $40M",
    "Exchange X hacked for $40M",
])
def test_a_stated_loss_stays_a_loss(title):
    assert _kinds(title) == ["loss"]


def test_a_body_clause_denying_the_figure_states_no_loss():
    assert signals.stated_losses("The exchange said reports that $2 billion was stolen are false claims.") == []


def test_a_report_whose_headline_denies_the_figure_is_not_a_loss_report():
    # pipeline._amounts reads amount_kind(title) for a stored figure the headline does not state
    assert signals.amount_kind("OKX Star辟谣交易所被盗超20亿美元的说法") == "context"


def test_a_refused_seizure_is_no_freeze():
    # live 12-08 recompute: the loss of this report went to None once 「seize」 became a freeze word
    assert signals.amount_mentions("Over $75,000 in USDT stolen under the guise of investments from “Fiera Capital”: "
                                   "court refuses to seize cryptocurrency") == [(75000.0, "loss")]
