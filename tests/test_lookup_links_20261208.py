"""Links a report may find an event by (12-08 audit: beincrypto market reports chained through their 「related
articles」 into one 326-report event, ev_3920146e28fed33e)."""
from radar import pipeline
from radar.model import Item


def _it(eventful, links, url="https://beincrypto.com/bitcoin-price-today/"):
    return Item(item_id="it_x", source_id="beincrypto", tier="T2", org="beincrypto", domain="web3", url=url,
                canonical_url=url, title="t", text="", published_at="2026-12-01T00:00:00Z",
                fetched_at="2026-12-01T00:00:00Z", content_hash="h", keys=[f"url:{url}"], links=links, entity=None,
                eventful=eventful, signals={"exploited": "unclear", "kev": False, "poc": False, "amount_usd": None},
                extra={})


SAME = "https://beincrypto.com/iota-evm-exploit/"
OTHER = "https://www.theblock.co/post/1/iota-evm-exploited"


def _finds(linker, target):
    return bool(set(pipeline._lookup_keys(linker)) & set(pipeline.indexed_keys(target)))


def test_a_context_report_does_not_find_another_context_report_of_its_own_site():
    # the 「related articles」 chain: market report → market report → … (ev_3920146e28fed33e)
    assert not _finds(_it(False, [SAME]), _it(False, [], url=SAME))


def test_a_relay_from_another_site_still_finds_the_context_report_it_copies():
    # tg_panews → panewslab.com, the same post (the corpus's Mercado / 昨夜今晨 relays)
    assert _finds(_it(False, [SAME], url="https://t.me/ChannelPANews/1"), _it(False, [], url=SAME))


def test_an_eventful_follow_up_finds_its_own_sites_context_report():
    assert _finds(_it(True, [SAME]), _it(False, [], url=SAME))


def test_an_eventful_reports_page_is_found_from_its_own_site():
    assert _finds(_it(False, [SAME]), _it(True, [], url=SAME))


def test_no_report_looks_up_through_a_homepage():
    keys = pipeline._lookup_keys(_it(True, ["https://gbhackers.com/", "https://gbhackers.com", OTHER]))
    assert not any(k.startswith("url:https://gbhackers.com") for k in keys) and f"url:{OTHER}" in keys
    assert "url:https://x.com/?p=12" in pipeline._lookup_keys(_it(True, ["https://x.com/?p=12"]))   # a query names a page
