"""The COVERAGE paragraph goes to OpenAI models only — the family it was measured on (12-11: GPT-6.2 Sol 0–40 → 2–32).

Claude's prompt must stay byte-identical: the brief's input hash does not cover the prompt text, so a change there
would silently differ from the ~1,200 live cards; and it was never measured on other families.
"""
from radar import analyst

EV = [{"item_id": "i1", "source": "s", "title": "t", "text": "x"}]


def test_openai_models_get_the_coverage_paragraph_before_the_evidence():
    for m in ("global.openai.gpt-6.2-sol", "openai.gpt-6-luna"):
        p = analyst.render_prompt(EV, None, "vuln", m)
        assert analyst.COVERAGE in p and p.index(analyst.COVERAGE) < p.index("EVIDENCE:\n"), m


def test_claude_and_unmeasured_families_get_the_prompt_unchanged():
    base = analyst.render_prompt(EV, None, "vuln")
    for m in ("global.anthropic.claude-sonnet-5-5", "global.anthropic.claude-haiku-5-5", "deepseek.v3.2",
              "moonshotai.kimi-k2.5", "qwen.qwen3-235b-a22b-2507-v1:0"):
        assert analyst.render_prompt(EV, None, "vuln", m) == base, m
    assert analyst.COVERAGE not in base


def test_the_station_passes_its_model_to_the_prompt():
    from radar import llm
    seen = []

    def call(prompt, model, max_tokens):
        seen.append(prompt)
        return llm.LlmResult("error", "", {}, model, 0.0, "stop")
    analyst.analyze(EV, "2026-12-14T00:00:00Z", call=call, model="global.openai.gpt-6.2-sol")
    assert seen and analyst.COVERAGE in seen[0]
