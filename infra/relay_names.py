"""The egress relays' Regions, names, ARNs and stack ids — one definition for the relay stacks (infra/relay_stack.py),
the collector's grant and env (infra/stack.py) and the app (infra/app.py). No CDK import: the py-test CI job has no
aws_cdk and tests these directly.

Order = the order the collector tries them (fetch.relay_get). 12-01 five-Region probe of doonsec, 24 h, short-timeout
retry: us-west-2 98 %, eu-west-1 96 %, ap-east-1 50 %; Tokyo direct, then us-west-2: 100 % of 10-minute slots.
ap-east-1 (the first relay, 11-30) stays last: deployed, cheap when idle, and its stack id keeps its name.
`-c relay_regions=a,b` overrides the order (ap-east-1 is an opt-in Region: an account without it leaves it out)."""

from typing import Any

REGIONS = ("us-west-2", "eu-west-1", "ap-east-1")


def regions(node: Any) -> tuple[str, ...]:
    raw = node.try_get_context("relay_regions")
    picked = tuple(r.strip() for r in str(raw).split(",") if r.strip()) if raw else REGIONS
    if len(set(picked)) != len(picked):
        raise ValueError(f"relay_regions lists a Region twice: {picked}")
    return picked


def function_name(stage: str) -> str:
    return f"security-radar-{stage}-egress-relay" if stage else "security-radar-egress-relay"


def function_arn(account: str, stage: str, region: str) -> str:
    return f"arn:aws:lambda:{region}:{account}:function:{function_name(stage)}"


def stack_id(region: str, suffix: str) -> str:
    """SecurityRadarRelay<Region><suffix>; ap-east-1 keeps the 11-30 id (SecurityRadarRelay<suffix>) — renaming it would
    replace the deployed stack. deploy-all / destroy-stage select them all with SecurityRadarRelay*."""
    tag = "" if region == "ap-east-1" else "".join(w.capitalize() for w in region.split("-"))
    return f"SecurityRadarRelay{tag}{suffix}"
