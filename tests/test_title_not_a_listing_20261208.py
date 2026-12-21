"""An event is not titled by an exploit catalog's listing when another report names the flaw (12-08 audit)."""
from radar import pipeline
from radar.model import Item


def _it(source, tier, title, published):
    return Item(item_id=f"it_{source}", source_id=source, tier=tier, org=source, domain="vuln", url=f"https://{source}.x/1",
                canonical_url=f"https://{source}.x/1", title=title, text="", published_at=published,
                fetched_at=published, content_hash="h", keys=["cve:CVE-2026-107904"], links=[], entity=None,
                eventful=True, signals={"exploited": "unclear", "kev": False, "poc": True, "amount_usd": None}, extra={})


def test_a_listing_does_not_title_an_event_that_holds_a_description():
    items = [_it("sploitus", "T2", "CVE-2026-107904 exploit", "2026-12-01T00:00:00Z"),
             _it("cvefeed", "T3", "CVE-2026-107904 - Joomla Extension - valorapps.com SQL injection",
                 "2026-12-02T00:00:00Z")]
    assert pipeline._title(items).startswith("CVE-2026-107904 - Joomla")


def test_a_report_not_naming_the_cve_does_not_replace_the_listing():
    # 12-08 replay: 「couchdb-exploit」 → 「A new Go API for JSON」, a kernel ALAS over a glibc PoC
    items = [_it("sploitus", "T2", "couchdb-exploit", "2026-12-01T00:00:00Z"),
             _it("golangweekly", "T2", "A new Go API for JSON", "2026-12-02T00:00:00Z")]
    assert pipeline._title(items) == "couchdb-exploit"


def test_a_listing_alone_still_titles_its_event():
    assert pipeline._title([_it("sploitus", "T2", "CVE-2026-107904 exploit", "2026-12-01T00:00:00Z")]) == \
        "CVE-2026-107904 exploit"
