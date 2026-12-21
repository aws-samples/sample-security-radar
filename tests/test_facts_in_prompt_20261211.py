"""The brief prompt states the code-decided facts (12-11): a model need not infer KEV = exploited."""
from __future__ import annotations

from radar import analyst, llm

EV = [{"item_id": "it_a", "title": "CVE-2026-1 in KEV", "text": "CISA adds CVE-2026-1"}]


def test_confirmed_vuln_says_exploited_in_the_wild() -> None:
    b = analyst.facts_block({"exploitation": "confirmed", "cves": ["CVE-2026-1"], "amount": None}, "vuln")
    assert "exploitation = confirmed" in b and "CISA KEV" in b and "CVE-2026-1" in b
    assert "never contradict" in b


def test_web3_meaning_and_amount() -> None:
    b = analyst.facts_block({"exploitation": "confirmed", "cves": [], "amount": 12000000.0}, "web3")
    assert "attack HAPPENED" in b and "12,000,000" in b and "CISA" not in b


def test_no_facts_no_block() -> None:
    assert analyst.facts_block(None) == ""
    assert analyst.facts_block({"exploitation": "none", "cves": [], "amount": None}, "web3") == ""
    assert "FACTS DECIDED BY CODE" not in analyst.render_prompt(EV)


def test_analyze_sends_the_facts() -> None:
    seen: list[str] = []

    def call(prompt: str, model: str, mt: int) -> llm.LlmResult:
        seen.append(prompt)
        return llm.LlmResult("ok", '{"bluf":[{"text":"x","cite":["it_a"]}]}', {}, model, 0.0, None)

    analyst.analyze(EV, "2026-12-11T00:00:00Z", call, facts={"exploitation": "poc", "cves": [], "amount": None})
    assert "exploitation = poc" in seen[0]
    assert seen[0].index("FACTS DECIDED BY CODE") < seen[0].index("EVIDENCE:")


def test_station_passes_facts_and_domain() -> None:
    from pathlib import Path
    src = (Path(analyst.__file__).parent / "handlers.py").read_text()   # importing handlers builds AWS clients
    assert "analyst.analyze(ev_in, timeutil.iso(now), facts=facts, domain=ev.domain)" in src
