"""W1 (12-08 timeliness replay; Neo 12-09 「可以做」): DeFiLlama's incident record plus one more independent T2 is
corroboration (V2) — before, a web3 theft waited for a T1 (median 7.3 h, Wagyu 53 h). x_security, disabled the same
day, was one of those T1s."""
from datetime import UTC, datetime

from radar import pipeline
from radar.model import RawItem
from radar.registry import BY_ID

NOW = datetime(2026, 12, 9, 12, tzinfo=UTC)


def _it(source, n):
    raw = RawItem(source_id=source, url=f"https://example.org/{source}/{n}", title="Wagyu exploited for $3.2M",
                  text="Wagyu exploited for $3.2M", published_at=datetime(2026, 12, 9, 8, tzinfo=UTC), guid=f"{source}{n}")
    return pipeline.normalize(raw, BY_ID[source], NOW)


def _lv(items):
    return pipeline._level("web3", items, [i.tier for i in items], NOW, amount_stable=False)[0]


def test_defillama_and_one_more_t2_are_corroboration():
    assert BY_ID["defillama_hacks"].tier == "T2" and BY_ID["thedefiant"].tier == "T2"
    assert _lv([_it("defillama_hacks", 1), _it("thedefiant", 2)]) == "V2"


def test_two_other_t2_or_defillama_alone_are_not():
    assert _lv([_it("thedefiant", 1), _it("coindesk", 2)]) == "V1"
    assert _lv([_it("defillama_hacks", 1)]) == "V1"


def test_a_web3_theft_of_1m_with_defillama_and_a_t2_is_p0():
    assert pipeline._severity("web3", "V2", "none", 3.2e6) == "P0"
