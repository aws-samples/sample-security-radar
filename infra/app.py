"""CDK app: `cd infra && npx cdk deploy` (any non-production AWS profile). The radar's home Region is
`-c region=<region>`, else RADAR_REGION, else Tokyo (radar.region, the one definition)."""

import sys
from pathlib import Path

import aws_cdk as cdk
from continuum_stack import ContinuumStack
from mitigate_stack import MitigateDemoStack
from relay_names import regions as relay_regions
from relay_names import stack_id as relay_stack_id
from relay_stack import RelayStack
from stack import RadarStack

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from radar import region

app = cdk.App()
# `-c stage=<name>` deploys an independent full copy (reproducibility check); default = the live deployment
stage = app.node.try_get_context("stage") or ""
suffix = stage.capitalize()
# where the main stack runs: a typo stops the synth (region.check) instead of deploying somewhere unintended
home = region.check(ctx, "-c region") if (ctx := app.node.try_get_context("region")) else region.name()
stacks = [ContinuumStack(app, f"SecurityRadarContinuum{suffix}", stage=stage, env=cdk.Environment(region="us-east-1")),
          MitigateDemoStack(app, f"SecurityRadarMitigateDemo{suffix}", stage=stage, env=cdk.Environment(region="us-east-1")),
          *[RelayStack(app, relay_stack_id(r, suffix), stage=stage, env=cdk.Environment(region=r))
            for r in relay_regions(app.node)],     # egress relays, tried in this order (infra/relay_names.py)
          RadarStack(app, f"SecurityRadar{suffix}", stage=stage, env=cdk.Environment(region=home))]
if app.node.try_get_context("nag") == "on":   # CI: an unexplained cdk-nag finding fails synth (infra/nag.py)
    import nag
    nag.apply(stacks, suffix)
app.synth()
