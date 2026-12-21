"""Merge guards after the 12-21 Binance re-push (decision 2026-12-21), part 2: amounts that index an event, and CVEs a
multi-CVE listing lends one. Built from the live reports (titles, texts, dates as stored)."""
from datetime import UTC, datetime

from test_merge_guards_20261221 import _binance, _item, _put
from test_pipeline_replay import _raw

from radar import pipeline
from radar.store import MemoryStore

# ---------------------------------------------------------------- 4. amt: keys

LIGHTER = _raw("gn_crypto_hack", "Lighter Pauses Withdrawals and Pool Creation After $15M Security Incident",
               "Lighter Pauses Withdrawals and Pool Creation After $15M Security Incident The Crypto Times",
               when="2026-11-16T11:31:57Z")
FOXCONN = _raw("securityweek", "Foxconn Confirms Server Hack Amid $15 Million Extortion Attempt",
               "The WhiteArmor ransomware group claims to have stolen recruitment and employee records from Foxconn and is "
               "demanding a ransom. The post Foxconn Confirms Server Hack Amid $15 Million Extortion Attempt appeared "
               "first on SecurityWeek .",
               url="https://www.securityweek.com/foxconn-confirms-server-hack-amid-15-million-extortion-attempt/",
               when="2026-12-03T16:51:28Z")


def test_a_ransom_of_another_sum_than_the_thefts_does_not_find_it():
    """Live 2026-12-03: Foxconn's $15M extortion reports joined the Lighter theft through amt:15000000, which a news
    report of Lighter's (「…After $15M Security Incident」) had lent it — Lighter's loss is the databases' $10.39M."""
    store = MemoryStore()
    pipeline.ingest([_raw("defillama_hacks", "Lighter Perps — API Key Compromised", url="https://defillama.com/hacks#Lighter Perps",
                          when="2026-11-16T00:00:00Z", extra={"entity": "Lighter Perps", "amount_usd": 10_393_057})],
                    store, datetime(2026, 11, 16, 1, tzinfo=UTC))
    [lighter] = list(store.events)
    pipeline.ingest([LIGHTER], store, datetime(2026, 11, 16, 12, tzinfo=UTC))
    ev = store.get_event(lighter)
    assert len(ev.item_ids) == 2 and "amt:15000000" not in ev.keys and "amt:10393057" in ev.keys
    ev.last_updated = "2026-12-02T00:00:00Z"        # live: revised Lighter reports kept its window open into December
    store.put_event(ev)
    pipeline.ingest([FOXCONN], store, datetime(2026, 12, 3, 17, tzinfo=UTC))
    assert len(store.events) == 2 and len(store.get_event(lighter).item_ids) == 2


def test_the_attackers_moves_do_not_index_the_theft_but_its_loss_does():
    store, bid = _binance()
    _put(store, _raw("gn_crypto_hack", "Binance Attacker Shifts $109 Million in Stolen Ethereum in Five Equal Transfers",
                     "Binance Attacker Shifts $109 Million in Stolen Ethereum in Five Equal Transfers BigGo Finance",
                     when="2026-11-18T13:25:00Z"), bid)
    _put(store, _raw("panews", "Chainalysis：币安被盗金额在案发时约为59.12亿美元",
                     "PANews 10月30日消息，Chainalysis在X平台发文表示，目前估计币安被盗金额在案发时约为59.12亿美元，几乎是第二大"
                     "加密盗窃案（Bybit，2025年）被盗金额的近4倍。", when="2026-10-30T01:07:00Z"), bid)
    keys = store.get_event(bid).keys
    assert "amt:109000000" not in keys and bid not in store.event_ids_for_key("amt:109000000")
    assert "amt:5912000000" in keys


# ---------------------------------------------------------------- 5. CVEs a listing lends

def _ingest(store, raw):
    pipeline.ingest([raw], store, raw.published_at)
    return _item(raw)


COPY_FAIL_KEV = _raw("cisa_kev", "CVE-2026-31431 Linux Kernel: Linux Kernel Incorrect Resource Transfer Between Spheres "
                     "Vulnerability", "Linux Kernel contains an incorrect resource transfer between spheres vulnerability "
                     "that could allow for privilege escalation.",
                     url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-31431",
                     when="2026-05-01T00:00:00Z", extra={"cves": ["CVE-2026-31431"], "kev": True, "entity": "Linux"})


def test_a_catalog_entry_naming_two_cves_does_not_lend_the_other_one():
    """it_2dcc1bb216d39bc9 (12-17) gave the May Copy Fail event the December Dirty Wrap CVE."""
    store = MemoryStore()
    _ingest(store, COPY_FAIL_KEV)
    it = _ingest(store, _raw("sploitus", "pcx libc hooking tool with TCP session manager exploit",
                             "Exploit for CVE-2026-145930 and CVE-2026-31431. CVSS 7.8.",
                             url="https://sploitus.com/exploit?id=63C81CE6-0977-5387-B97E-66604FDD23ED",
                             when="2026-12-17T03:40:48Z"))
    [ev] = [e for e in store.events.values() if it.item_id in e["item_ids"]]
    assert ev["cves"] == ["CVE-2026-31431"] and "cve:CVE-2026-145930" not in ev["keys"]


def test_an_article_on_something_else_does_not_lend_a_cve_and_its_report_stays_away():
    """secaffairs' ARTEX article (11-16) named Langflow's CVE-2025-3248 and RAGFlow's CVE-2026-28797; the Langflow KEV
    event took both, and on 12-07 ZDI's RAGFlow advisory joined Langflow through the second."""
    store = MemoryStore()
    kev = _ingest(store, _raw("cisa_kev", "CVE-2025-3248 Langflow Langflow: Langflow Missing Authentication Vulnerability",
                              "Langflow contains a missing authentication vulnerability in the /api/v1/validate/code "
                              "endpoint that allows a remote, unauthenticated attacker to execute arbitrary code via "
                              "crafted HTTP requests.",
                              url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2025-3248",
                              when="2025-05-05T00:00:00Z",
                              extra={"cves": ["CVE-2025-3248"], "kev": True, "entity": "Langflow"}))
    [langflow] = list(store.events)
    _ingest(store, _raw("secaffairs", "ARTEX: How Cybercriminals Use AI Agents to Scale Their Attacks",
                        "Amazon spotted AI agents running on ARTEX steal AI credentials and test deepfake ID bypasses. The "
                        "agents probed Langflow (CVE-2025-3248) and RAGFlow (CVE-2026-28797) sensors.",
                        url="https://securityaffairs.com/203188/ai/artex-how-cybercriminals-use-ai-agents-to-scale-their-attacks.html",
                        when="2026-11-16T09:55:32Z"))
    assert store.get_event(langflow).cves == ["CVE-2025-3248"] and len(store.get_event(langflow).item_ids) == 2
    _ingest(store, _raw("zdi_published", "ZDI-26-1199: InfiniFlow RAGFlow StringTransform Server-Side Template Injection "
                        "Remote Code Execution Vulnerability", "This vulnerability allows remote attackers to execute "
                        "arbitrary code on affected installations of InfiniFlow RAGFlow. The following CVEs are assigned: "
                        "CVE-2026-28797, CVE-2026-45312.", url="http://www.zerodayinitiative.com/advisories/ZDI-26-1199/",
                        when="2026-12-07T06:00:00Z"))
    assert len(store.get_event(langflow).item_ids) == 2 and kev.item_id in store.get_event(langflow).item_ids


IVANTI_KEV = _raw("cisa_kev", "CVE-2025-4427 Ivanti Endpoint Manager Mobile (EPMM): Ivanti EPMM Authentication Bypass "
                  "Vulnerability", "Ivanti EPMM contains an authentication bypass in the API component.",
                  url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2025-4427",
                  when="2025-05-19T00:00:00Z", extra={"cves": ["CVE-2025-4427"], "kev": True, "entity": "Ivanti"})


def _chain(title):
    store = MemoryStore()
    _ingest(store, IVANTI_KEV)
    it = _ingest(store, _raw("sploitus", title, "Exploit for CVE-2025-4427 and CVE-2025-4428. CVSS 9.8.",
                             when="2025-05-20T08:00:00Z"))
    [ev] = [e for e in store.events.values() if it.item_id in e["item_ids"]]
    return ev


def test_a_chain_report_naming_the_product_lends_its_second_cve():
    assert _chain("Ivanti EPMM pre-auth RCE chain exploit")["cves"] == ["CVE-2025-4427", "CVE-2025-4428"]


def test_a_chain_report_naming_the_events_cve_in_its_title_lends_its_second_cve():
    assert _chain("CVE-2025-4427-CVE-2025-4428 exploit")["cves"] == ["CVE-2025-4427", "CVE-2025-4428"]


def test_a_chain_report_naming_neither_lends_nothing():
    assert _chain("pre-auth rce chain exploit")["cves"] == ["CVE-2025-4427"]



def test_a_cve_list_naming_the_product_still_lends_none_of_its_cves():
    """lists_cves keeps deciding a list (> MERGE_BRIDGE_MAX_CVES) whose title names the product the event's own reports
    name — where _says_its_flaw alone would let it lend (the 11-18 Siemens bulletin of 23 PAN-OS CVEs, retitled)."""
    from test_bulletin_bridge_20261118 import CVES, _at, _event_of, _psirt_and_kev
    store = MemoryStore()
    _psirt_and_kev(store)
    pipeline.ingest([_raw("cisa_csaf_ot", "Palo Alto Networks PAN-OS Virtual NGFW on Siemens RUGGEDCOM APE1808",
                          "Siemens RUGGEDCOM APE1808 devices run Palo Alto Networks Virtual NGFW, affected by: "
                          + ", ".join(CVES) + ".", extra={"cves": CVES}, when="2026-11-17T07:00:00Z")],
                    store, _at("2026-11-17T18:00:00Z"))
    assert _event_of(store, "CVE-2026-0309")["event_id"] != _event_of(store, "CVE-2026-0322")["event_id"]


def test_a_hack_record_of_another_victim_does_not_join_through_the_figure_the_event_held():
    """The 11-11 Mercado case with the Binance event as it stood live (holding Mercado's amt: key, lent by a side story
    before _lent_keys): the victim rule still keeps the Mercado record out."""
    from test_merge_guards_20261221 import _hold
    store = MemoryStore()
    pipeline.ingest([_raw("defillama_hacks", "Binance CEX — Key Leaked via Infrastructure", "Binance CEX hack",
                          url="https://defillama.example/binance", extra={"entity": "Binance CEX", "amount_usd": 6.36e9},
                          when="2026-10-29T21:00:00Z")], store, datetime(2026, 10, 30, tzinfo=UTC))
    [binance] = list(store.events)
    _hold(store, binance, ["amt:49000000"])
    pipeline.ingest([_raw("defillama_hacks", "Mercado Bitcoin — Signing Capability Compromise", "Mercado Bitcoin hack",
                          url="https://defillama.example/mercado", extra={"entity": "Mercado Bitcoin", "amount_usd": 4.9e7},
                          when="2026-10-30T12:00:00Z")], store, datetime(2026, 10, 30, 13, tzinfo=UTC))
    assert len(store.get_event(binance).item_ids) == 1
