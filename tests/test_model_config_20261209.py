"""The deployer chooses the Bedrock model of each tier (Neo 12-09: 「能不能自己切换 Bedrock 的模型…客户可以可选吗」).

`cdk deploy -c brief_model=… -c fast_model=…` → env RADAR_MODEL_BRIEF / RADAR_MODEL_FAST → radar.llm. Unset ⇒ the
defaults; a value that is not a Bedrock model id stops the import (a typo never falls back silently); the daily cap
follows the tiers that use a model; IAM allows exactly the chosen models outside the stack's Claude wildcard.
"""
import json
import sys
from pathlib import Path

import pytest

from radar import llm
from radar.limits import Limits

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "infra"))
import model_arns


def test_unset_means_the_defaults(monkeypatch):
    monkeypatch.delenv("RADAR_MODEL_BRIEF", raising=False)
    assert llm._model("RADAR_MODEL_BRIEF", llm.DEFAULT_BRIEF) == "global.anthropic.claude-sonnet-5-5"
    monkeypatch.setenv("RADAR_MODEL_BRIEF", "  ")
    assert llm._model("RADAR_MODEL_BRIEF", llm.DEFAULT_BRIEF) == llm.DEFAULT_BRIEF


@pytest.mark.parametrize("mid", ["global.anthropic.claude-haiku-5-5", "us.anthropic.claude-sonnet-5-5",
                                 "amazon.nova-pro-v1:0", "anthropic.claude-haiku-5-5"])
def test_a_bedrock_id_is_taken_as_given(monkeypatch, mid):
    monkeypatch.setenv("RADAR_MODEL_BRIEF", mid)
    assert llm._model("RADAR_MODEL_BRIEF", llm.DEFAULT_BRIEF) == mid


@pytest.mark.parametrize("bad", ["haiku", "global.anthropic.claude-haiku-5-5\nx", "../x.y", "a.b c", "x" * 300 + ".y"])
def test_a_typo_stops_instead_of_falling_back(monkeypatch, bad):
    monkeypatch.setenv("RADAR_MODEL_FAST", bad)
    with pytest.raises(ValueError) as e:
        llm._model("RADAR_MODEL_FAST", llm.DEFAULT_FAST)
    err = json.loads(str(e.value))
    assert err["error"] == "bad_model_id" and err["actual"] == bad[:200] and err["expected"]


def test_the_daily_cap_follows_the_tiers_using_the_model(monkeypatch):
    monkeypatch.setattr(llm, "MODEL_BRIEF", "global.anthropic.claude-sonnet-5-5")
    monkeypatch.setattr(llm, "MODEL_FAST", "global.anthropic.claude-haiku-5-5")
    assert llm.daily_cap(llm.MODEL_BRIEF) == Limits.BEDROCK_CALLS_PER_DAY_BRIEF
    assert llm.daily_cap(llm.MODEL_FAST) == Limits.BEDROCK_CALLS_PER_DAY_FAST
    monkeypatch.setattr(llm, "MODEL_BRIEF", "global.anthropic.claude-haiku-5-5")   # both tiers on one model, one counter
    assert llm.daily_cap("global.anthropic.claude-haiku-5-5") == Limits.BEDROCK_CALLS_PER_DAY_BRIEF + Limits.BEDROCK_CALLS_PER_DAY_FAST


def test_iam_allows_exactly_the_chosen_models_outside_the_claude_wildcard():
    arns = lambda *ids: model_arns.bedrock_model_arns("ap-northeast-1", "123456789012", ids)
    assert arns(None, "global.anthropic.claude-haiku-5-5", "anthropic.claude-x") == []          # the wildcard covers them
    assert arns("us.anthropic.claude-sonnet-5-5") == [
        "arn:aws:bedrock:ap-northeast-1:123456789012:inference-profile/us.anthropic.claude-sonnet-5-5",
        "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-5-5"]
    assert arns("amazon.nova-pro-v1:0") == ["arn:aws:bedrock:*::foundation-model/amazon.nova-pro-v1:0"]


def test_the_stack_passes_the_context_to_every_function():
    s = (Path(__file__).resolve().parents[1] / "infra" / "stack.py").read_text(encoding="utf-8")
    # 12-14: the context goes through model_arns.resolve (model_profile, then the per-tier overrides)
    assert 'self.node.try_get_context("brief_model")' in s and 'self.node.try_get_context("fast_model")' in s
    assert "env.update({k: v for k, v in models.items() if v})" in s
    assert "*model_arns.bedrock_model_arns(self.region, self.account, models.values())" in s


def test_a_typo_stops_the_synth_with_the_same_pattern_as_the_runtime():
    assert model_arns.MODEL_ID.pattern == llm._MODEL_ID.pattern
    with pytest.raises(ValueError, match="not a Bedrock model id"):
        model_arns.bedrock_model_arns("ap-northeast-1", "123456789012", ["haiku"])


def test_the_retitle_judge_has_room_for_its_answer():
    """12-09 replay: 600 output tokens truncated Sonnet 1/20 (Haiku 16/20); 3,000 truncated none."""
    from radar import retitle_judge
    assert retitle_judge.MAX_TOKENS >= 3000
