"""`-c model_profile=<name>`: one parameter picks a measured pair of models (infra/model_arns.PROFILES).

12-14 (Neo: 「有的客户可能没有 claude 系列的权限…GPT 是不是也可以作为替代」): the pairs come from the replay of the writing
tier (cards) and the judging tier (cluster judge on the labelled corpus, send arbitration on every live P0 arbitrated).
"""
import sys
from pathlib import Path

import pytest

from radar import llm

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "infra"))
import model_arns

STACK = (Path(__file__).resolve().parents[1] / "infra" / "stack.py").read_text(encoding="utf-8")


def test_no_profile_and_no_tier_means_the_defaults():
    assert model_arns.resolve(None, None, None) == (None, None)
    assert model_arns.resolve("claude", None, None) == (None, None)


def test_a_profile_sets_both_tiers_and_a_given_tier_overrides_it():
    assert model_arns.resolve("gpt", None, None) == ("global.openai.gpt-6.2-sol", "global.openai.gpt-6.2-sol")
    assert model_arns.resolve("gpt", None, "moonshotai.kimi-k2.5") == ("global.openai.gpt-6.2-sol", "moonshotai.kimi-k2.5")
    assert model_arns.resolve("gpt-kimi", None, None) == ("global.openai.gpt-6.2-sol", "moonshotai.kimi-k2.5")
    assert model_arns.resolve("claude-lite", "global.anthropic.claude-sonnet-5-5", None)[0] == "global.anthropic.claude-sonnet-5-5"


def test_an_unknown_profile_stops_the_synth_naming_the_real_ones():
    with pytest.raises(ValueError, match="unknown model_profile 'gtp'.*claude, claude-lite, gpt, gpt-kimi"):
        model_arns.resolve("gtp", None, None)


@pytest.mark.parametrize("name", sorted(model_arns.PROFILES))
def test_every_profile_model_is_a_valid_id_with_iam_for_it(name):
    ids = [m for m in model_arns.PROFILES[name] if m]
    assert all(llm._MODEL_ID.fullmatch(m) for m in ids)
    arns = model_arns.bedrock_model_arns("ap-northeast-1", "123456789012", ids)
    for m in ids:
        if not m.startswith("global.anthropic.claude-"):        # Claude rides the stack's fixed wildcard
            assert any(a.endswith("/" + m.split(".", 1)[1] if m.startswith("global.") else "/" + m) for a in arns), (m, arns)


def test_the_stack_resolves_the_profile_before_passing_the_tiers():
    assert 'model_arns.resolve(self.node.try_get_context("model_profile")' in STACK
    assert 'models = {"RADAR_MODEL_BRIEF": brief, "RADAR_MODEL_FAST": fast}' in STACK
