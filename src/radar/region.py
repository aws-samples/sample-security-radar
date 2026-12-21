"""The radar's home Region — where its main stack runs (pipeline, table, site, AWS Security Agent). The one definition:
infra/app.py deploys the stack there, every script and station that needs a Region by name asks here.

Chosen by the deployer (Neo 2026-12-17: 「让它可选…留下可选项」; customers run in Tokyo, Singapore and elsewhere):

  RADAR_REGION=<region>            in the shell that runs scripts/deploy-all.sh and the operator scripts
  -c region=<region>               the same choice as a CDK context value (deploy-all.sh passes RADAR_REGION on)

Unset ⇒ ap-northeast-1. Two things do not follow it, because AWS fixes where they live: AWS Continuum and
CLOUDFRONT-scope web ACLs are in us-east-1; the egress relays have their own list (`-c relay_regions=a,b`).

Pure on import (stdlib only): infra reads it at `cdk synth`."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

DEFAULT = "ap-northeast-1"
ENV = "RADAR_REGION"
# partition-free Region names: ap-northeast-1, us-east-1, eu-central-2, us-gov-west-1 (fullmatch: a trailing newline
# never passes; degradation-and-guards §3)
NAME = re.compile(r"[a-z]{2}(?:-[a-z]+){1,2}-\d")
_ROOT = Path(__file__).resolve().parents[2]


class RegionError(ValueError):
    """A Region setting the radar cannot run with: machine code, message, actual value, what was expected."""

    def __init__(self, source: str, actual: str) -> None:
        super().__init__(json.dumps({"error": "bad_region", "message": f"{source} is not an AWS Region name",
                                     "actual": actual[:80], "expected": NAME.pattern}))


def check(value: str, source: str = ENV) -> str:
    if not NAME.fullmatch(value):
        raise RegionError(source, value)
    return value


def _deployed(stage: str) -> str | None:
    """The Region this checkout last deployed the stage to (the stack's `Region` output), so a new shell without
    RADAR_REGION still reaches a deployment made elsewhere. No outputs file, or one written before the output
    existed ⇒ None."""
    path = _ROOT / "build" / (f"outputs-{stage}.json" if stage else "outputs.json")
    try:
        got = json.loads(path.read_text()).get(f"SecurityRadar{stage.capitalize()}", {}).get("Region")
    except (OSError, ValueError):
        return None
    return got if isinstance(got, str) and NAME.fullmatch(got) else None


def name(environ: dict[str, str] | None = None) -> str:
    """RADAR_REGION when set; inside a Lambda function, the function's own Region; otherwise the Region of this
    checkout's last deploy of $STAGE, else DEFAULT. An ambient AWS_REGION outside Lambda is never used: a developer's
    shell often exports one for another tool (live 2026-12: us-west-2 sent a run to look for the schedule there)."""
    env = os.environ if environ is None else environ
    if env.get(ENV):
        return check(env[ENV])
    if env.get("AWS_LAMBDA_FUNCTION_NAME") and env.get("AWS_REGION"):
        return env["AWS_REGION"]
    return _deployed(env.get("STAGE", "")) or DEFAULT


if __name__ == "__main__":   # scripts/lib.sh: the shell scripts ask the same definition
    print(name())
