"""An alerting firm a report quotes is not the victim (12-08 audit: tok:blockaid glued B18TimeBank, Reental and Fusionist
into one 「Endurance Bridge」 event; 「Onchain Lens」 gave tok:onchain / tok:lens to 25 / 22 events)."""
from radar import pipeline


def test_an_alerting_firm_quoted_in_a_report_is_not_a_name_key():
    ks = pipeline.web3_text_keys("Blockaid: B18TimeBank exploited for $1.2M",
                                 "Blockaid: B18TimeBank exploited for $1.2M\nOnchain Lens reported the drain.")
    assert ks == ["tok:b18timebank", "tt:b18timebank"]


def test_an_x_account_org_is_not_a_name_key():
    ks = pipeline.web3_text_keys("Hypernative flags Reental drain", "Hypernative flags Reental drain")
    assert "tok:hypernative" not in ks and "tok:reental" in ks
