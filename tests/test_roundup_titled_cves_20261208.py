"""A KEV roundup whose title names its CVEs merges nothing (M78 had gone inert, CI 4456096, 2026-12-08).

The older two-CVE fixture (「CISA Adds Two Known Exploited Vulnerabilities to Catalog」) is now also stopped by
_different_stories: a report naming a CVE of each of two disjoint events proves one story only when its title names the
flaw (_names_the_flaw), and that title names none. CISA's own post names both CVEs in its title, so _names_the_flaw lets
it through — only the roundup check keeps the Adobe Commerce and Brotli events apart."""
from test_pipeline_replay import FETCHED, _raw

from radar import pipeline
from radar.store import MemoryStore


def test_a_kev_roundup_naming_both_cves_in_its_title_does_not_merge_their_events():
    store = MemoryStore()
    pipeline.ingest([
        _raw("cisa_kev", "CVE-2026-48356 Adobe Commerce: Unrestricted Upload", "x", extra={"cves": ["CVE-2026-48356"], "kev": True}),
        _raw("cisa_kev", "CVE-2026-111497 Google Brotli: Unchecked Return Value", "y", extra={"cves": ["CVE-2026-111497"], "kev": True}),
    ], store, FETCHED)
    before = set(store.events)
    post = ("We added Adobe Commerce vulnerability CVE-2026-48356 & Google Brotli vulnerability CVE-2026-111497 "
            "to our KEV Catalog.")
    pipeline.ingest([_raw("x_security", post, post, author="CISACyber", extra={"x_status": "2115168078837276846"})],
                    store, FETCHED)
    assert set(store.events) == before and len(before) == 2
