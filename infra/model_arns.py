"""IAM resources for the Bedrock models a deployer chooses (cdk -c brief_model= / fast_model=). Pure: no aws_cdk import,
so the tests run without the infra dependency group (like relay_names)."""
from __future__ import annotations

import re
from collections.abc import Iterable

# same pattern as radar.llm._MODEL_ID (the authority; a test pins the two equal) — repeated so a typo stops `cdk
# synth` instead of every station at its first import after the deploy
MODEL_ID = re.compile(r"(?:[a-z]{2,6}\.)?[a-z0-9-]{1,64}\.[A-Za-z0-9._:-]{1,120}")
GEO = ("global", "us", "eu", "apac", "jp", "au", "ca")   # cross-region inference-profile prefixes


def bedrock_model_arns(region: str, account: str, ids: Iterable[str | None]) -> list[str]:
    """IAM resources for deployer-chosen models outside the Claude wildcard (e.g. amazon.nova-pro-v1:0, us.meta.…):
    the inference profile in this account (when the id has a geography prefix) and the foundation model it routes to."""
    ids = list(ids)   # read twice below; a generator would be empty the second time
    out: list[str] = []   # list: read twice below, and a generator would be empty the second time
    bad = [m for m in ids if m and not MODEL_ID.fullmatch(m)]
    if bad:
        raise ValueError(f"not a Bedrock model id: {bad[0][:200]!r} (expected {MODEL_ID.pattern})")
    # the stack's fixed statement already covers global.anthropic.claude-* profiles and anthropic.claude-* models
    for mid in sorted({m for m in ids if m and not m.startswith(("global.anthropic.claude-", "anthropic.claude-"))}):
        base = mid.split(".", 1)[1] if mid.split(".", 1)[0] in GEO else mid
        if base != mid:
            out.append(f"arn:aws:bedrock:{region}:{account}:inference-profile/{mid}")
        out.append(f"arn:aws:bedrock:*::foundation-model/{base}")
    return out


# Measured model sets (docs/archive/model-eval-20261209.md; same live evidence, blind review, labelled corpora).
# `-c model_profile=<name>` picks one; `-c brief_model` / `-c fast_model` still override a tier. None = radar.llm default.
PROFILES: dict[str, tuple[str | None, str | None]] = {
    # default: Sonnet 5.5 writes, Haiku 5.5 judges
    "claude": (None, None),
    # Claude without Sonnet 5.5: cards 19 · 18 · 3 vs Sonnet (major errors 10 vs 0), ≈ 1/12 the writing cost
    "claude-lite": ("global.anthropic.claude-haiku-5-5", "global.anthropic.claude-haiku-5-5"),
    # no Anthropic models: cards 0–40 → 2–32 with the coverage paragraph (major errors 4 vs 1); judging: cluster
    # precision 0.938, send arbitration 29 / 33. Bedrock refuses OpenAI models from unsupported caller locations —
    # the deploy gate (llm.model_check) says so from where the station runs
    "gpt": ("global.openai.gpt-6.2-sol", "global.openai.gpt-6.2-sol"),
    # no Anthropic models, the best measured non-Claude judge: Kimi K2.5 cluster precision 0.962, send 31 / 33, 0 wrong sends
    "gpt-kimi": ("global.openai.gpt-6.2-sol", "moonshotai.kimi-k2.5"),
}


def resolve(profile: str | None, brief: str | None, fast: str | None) -> tuple[str | None, str | None]:
    """(brief, fast) for a deploy: the profile's pair, each tier overridden when given. An unknown profile stops the
    synth with the names that exist — a typo must not deploy the default silently."""
    if profile and profile not in PROFILES:
        raise ValueError(f"unknown model_profile {profile[:60]!r}: one of {', '.join(PROFILES)}")
    pb, pf = PROFILES[profile] if profile else (None, None)
    return brief or pb, fast or pf
