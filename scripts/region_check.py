#!/usr/bin/env python3
"""Before `cdk deploy`: does the chosen home Region have what the radar needs? (scripts/deploy-all.sh)

Asked of the account itself, not of a list in this repo — a list of Regions per service goes stale. Read-only calls.
Why it exists (2026-12-17, the Regions customers asked for — Tokyo, Singapore, Hong Kong): ap-east-1 has no AWS
Security Agent endpoint and no Bedrock endpoint; without this check the deploy creates the us-east-1 stacks first and
then fails in CloudFormation with a message that does not name the cause.

  uv run python scripts/region_check.py        # exit 0 = go; 1 = a named problem; every skipped check says so
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "infra"))
import relay_names  # pure: no aws_cdk

from radar import region

FIXED = "us-east-1"   # AWS Continuum and CLOUDFRONT-scope web ACLs live only there (infra/app.py)
BOOTSTRAP = "/cdk-bootstrap/hnb659fds/version"
# what one probe says: "ok", "absent" (the service or the bootstrap is not there), or "unknown: <why>" (could not ask)
Probe = Callable[[str, str], str]


def relay_regions(environ: dict[str, str]) -> tuple[str, ...]:
    raw = environ.get("RELAY_REGIONS", "")
    return tuple(r.strip() for r in raw.split(",") if r.strip()) or relay_names.REGIONS


def problems(home: str, deployed: str | None, relays: tuple[str, ...], bedrock_tiers: int, probe: Probe) -> list[dict[str, Any]]:
    """Each problem: machine code, message, actual, expected. `unknown` answers are problems of their own kind
    (`could_not_check`) — a check that could not run is never reported as passed."""
    out: list[dict[str, Any]] = []
    if deployed and deployed != home:
        out.append({"error": "region_moved", "actual": home, "expected": deployed,
                    "message": "this stage is already deployed in another Region; a deploy here would create a second "
                               "copy, not move it — use STAGE=<name> for a copy, or destroy the stage first"})
    asks = [("security_agent", home, "no_security_agent",
             "AWS Security Agent has no endpoint in this Region; the main stack creates an agent space there")]
    if bedrock_tiers:
        asks.append(("bedrock", home, "no_bedrock",
                     (f"Amazon Bedrock has no endpoint in this Region and {bedrock_tiers} model tier(s) run on it — pick another Region")))
    for r in dict.fromkeys((home, FIXED, *relays)):
        hint = f"npx aws-cdk bootstrap aws://<account>/{r}"
        if r in relays:
            hint += " (an opt-in Region must be enabled first; or leave it out: RELAY_REGIONS=a,b)"
        asks.append(("bootstrap", r, "not_bootstrapped", f"CDK is not bootstrapped in {r}: {hint}"))
    for what, r, code, message in asks:
        got = probe(what, r)
        if got == "absent":
            out.append({"error": code, "message": message, "actual": r, "expected": f"{what} available in {r}"})
        elif got != "ok":
            out.append({"error": "could_not_check", "message": f"{what} in {r} could not be checked — {got[9:]}",
                        "actual": r, "expected": f"{what} available in {r}"})
    return out


def aws_probe(what: str, r: str) -> str:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError
    try:
        if what == "security_agent":
            boto3.client("securityagent", region_name=r).list_agent_spaces(maxResults=1)
        elif what == "bedrock":
            boto3.client("bedrock", region_name=r).list_inference_profiles(maxResults=1)
        else:
            boto3.client("ssm", region_name=r).get_parameter(Name=BOOTSTRAP)
    except EndpointConnectionError:
        return "absent"
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ParameterNotFound":
            return "absent"
        return f"unknown: {str(e)[:160]}"
    except BotoCoreError as e:
        return f"unknown: {str(e)[:160]}"
    return "ok"


def main() -> int:
    env = dict(os.environ)
    home = region.name(env)
    stage = env.get("STAGE", "")
    outputs = ROOT / "build" / (f"outputs-{stage}.json" if stage else "outputs.json")
    # a stage deployed before the stack had a Region output was deployed to the default
    deployed = (region._deployed(stage) or region.DEFAULT) if outputs.exists() else None
    tiers = 2   # both model tiers run on Amazon Bedrock
    relays = relay_regions(env)
    bad = problems(home, deployed, relays, tiers, aws_probe)
    print(f"region: radar in {home} · Continuum and the WAF demo in {FIXED} (fixed by AWS) · relays in {', '.join(relays)}"
          f" · {tiers} model tier(s) on Bedrock")
    for p in bad:
        print("region_check FAIL " + json.dumps(p, ensure_ascii=False), file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
