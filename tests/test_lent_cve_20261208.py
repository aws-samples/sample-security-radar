"""A CVE an event was lent is not its own (12-08: the 516-report event holding Java4Shell, PHP2Shell and Node2Shell).
Two paths glued them, both now refused; the case is in the labelled corpus (live-2026-12-08):
  · _names_the_flaw — sploitus repos 「cve-poc」 / 「cve-reports」 / 「melaton1ne」 each listed two unrelated CVEs and passed
    for a bug chain. A chain's title says which flaw it is (「Exploit for Code Injection in Gitlab」).
  · Event.core_cves — VMSA-2026-0008 lent Node's Brotli event Java4Shell's CVE; Cisco's Java4Shell advisory then ranked
    the Brotli event first (earlier) and merged Java4Shell into it. The event that owns the CVE now ranks first, and a
    CVE that is only lent proves no merge."""
from __future__ import annotations

from datetime import UTC, datetime

from radar import pipeline
from radar.model import Event, Item
from radar.store import MemoryStore

NOW = datetime(2026, 11, 25, tzinfo=UTC)
J, B, P = "CVE-2026-114938", "CVE-2026-111497", "CVE-2026-109618"


def _it(iid, title, cves, at, toks=(), source="news"):
    return Item(item_id=iid, source_id=source, tier="T1", org=source, domain="vuln", url=f"https://x/{iid}",
                canonical_url=f"https://x/{iid}", title=title, text="", published_at=at, fetched_at=at,
                content_hash=iid, keys=[f"cve:{c}" for c in cves] + [f"tok:{t}" for t in toks], links=[],
                entity=None, eventful=True,
                signals={"exploited": "unclear", "kev": False, "poc": False, "amount_usd": None}, extra={})


def _replay(items):
    store, res = MemoryStore(), pipeline.IngestResult()
    for it in items:
        store.put_item(it)
        pipeline.attach(it, store, it.fetched_at, NOW, res)
    return {i: e for e, d in store.events.items() for i in d["item_ids"]}, store


def _ev(eid, cves, keys=(), core=()):
    return Event(event_id=eid, domain="vuln", title=eid, first_seen="2026-11-18T00:00:00Z",
                 last_updated="2026-11-18T00:00:00Z", item_ids=[], keys=list(keys), cves=list(cves), core_cves=list(core))


def test_an_anonymous_repo_listing_two_cves_names_no_flaw():
    java, php = _ev("ev_j", [J], ["tok:java4shell"]), _ev("ev_p", [P], ["tok:php2shell"])
    anon = _it("it_a", "cve-poc exploit", [J, P], "2026-11-20T00:00:00Z", source="sploitus")
    assert not pipeline._names_the_flaw(anon, java, php)
    assert pipeline._different_stories(java, php, {J, P}, anon)
    # a chain says which flaw it is: a name an event holds, or one of its CVEs
    gitlab, exif = _ev("ev_g", ["CVE-2021-22205"], ["tok:gitlab"]), _ev("ev_e", ["CVE-2021-22204"], ["tok:exiftool"])
    chain = _it("it_c", "Exploit for Code Injection in Gitlab", ["CVE-2021-22204", "CVE-2021-22205"],
                "2021-11-20T00:00:00Z", source="sploitus")
    assert pipeline._names_the_flaw(chain, gitlab, exif)
    assert pipeline._names_the_flaw(_it("it_d", f"Exploit for {J}", [J, P], "2026-11-20T00:00:00Z"), java, php)


def test_a_repo_naming_no_flaw_does_not_merge_two_vulnerabilities():
    where, _ = _replay([
        _it("it_j", "Java4Shell: remote code execution in OpenJDK", [J], "2026-11-18T00:00:00Z", ["java4shell"]),
        _it("it_p", "PHP2Shell: PHP memory corruption", [P], "2026-11-18T01:00:00Z", ["php2shell"]),
        _it("it_r", "cve-reports exploit", [J, P], "2026-11-20T00:00:00Z", source="sploitus"),
    ])
    assert where["it_j"] != where["it_p"]


def test_a_cve_lent_by_an_advisory_neither_wins_the_report_nor_merges_its_owner():
    where, store = _replay([
        _it("it_j", "Java4Shell: remote code execution in OpenJDK", [J], "2026-11-18T00:00:00Z", ["java4shell"]),
        _it("it_b", "Node2Shell: Brotli decoder overflow in Node.js", [B], "2026-11-17T00:00:00Z", ["node2shell"]),
        # names Brotli's flaw, so it may lend the Brotli event Java4Shell's CVE (it does not merge: Brotli ranks first)
        _it("it_v", "VMSA-2026-0008: Node.js Brotli decoder overflow", [B, J], "2026-11-19T00:00:00Z", ["brotli"]),
        _it("it_c", "Vulnerability in Oracle OpenJDK affecting Cisco products", [J], "2026-11-21T00:00:00Z", ["openjdk"]),
    ])
    assert where["it_c"] == where["it_j"]                 # the owner of the CVE takes the report …
    assert where["it_b"] != where["it_j"]                 # … and the event that was lent it stays its own story
    owner = store.get_event(where["it_j"])
    assert J in owner.core_cves


def test_recompute_records_the_cves_a_report_names_alone():
    ev = _ev("ev_x", [])
    alone = _it("it_1", "Java4Shell", [J], "2026-11-18T00:00:00Z")
    pair = _it("it_2", "VMSA: Brotli and Java", [B, J], "2026-11-19T00:00:00Z")
    out = pipeline.recompute(ev, [alone, pair], NOW)
    # since 12-21 a multi-CVE report lends its other CVE only if its title says which flaw (pipeline._says_its_flaw):
    # 「VMSA: Brotli and Java」 names neither Java4Shell nor a CVE
    assert out.core_cves == [J] and out.cves == [J]
    # no report names one CVE alone: nothing tells owned from lent, every CVE counts as the event's
    assert set(pipeline.recompute(_ev("ev_y", []), [pair], NOW).core_cves) == {B, J}


def test_an_event_stored_before_core_cves_counts_every_cve_as_its_own():
    store = MemoryStore()
    old = Event.from_dict({k: v for k, v in _ev("ev_old", [J]).to_dict().items() if k != "core_cves"})
    assert old.core_cves == []
    lent = _ev("ev_lent", [B, J], core=[B])
    lent.first_seen = "2026-11-10T00:00:00Z"            # earlier: first-seen order alone would pick it
    for e in (old, lent):
        store.put_event(e)
        store.add_keys(e.event_id, [f"cve:{c}" for c in e.cves])
    rep = _it("it_n", "OpenJDK advisory", [J], "2026-11-21T00:00:00Z")
    assert pipeline.find_events(rep, store)[0] == "ev_old"
