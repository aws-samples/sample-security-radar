# shellcheck shell=bash
# Shared by every deploy script. STAGE (env) selects the deployment: empty = live, anything else = an independent
# copy deployed with `cdk -c stage=$STAGE` (stacks SecurityRadar<Stage>, SecurityRadarContinuum<Stage>).
# RADAR_ROLE_CREDENTIALS=1: this machine runs as a role (a build container, an instance) — use it, not a named profile
if [ -n "${RADAR_ROLE_CREDENTIALS:-}" ]; then unset AWS_PROFILE; else export AWS_PROFILE=${AWS_PROFILE:?set AWS_PROFILE to a non-production profile}; fi
STAGE=${STAGE:-}
SUFFIX=$(printf '%s' "$STAGE" | uv run -q python -I -c 'import sys;print(sys.stdin.read().capitalize())')
OUTPUTS=build/outputs${STAGE:+-$STAGE}.json
# the radar's home Region, asked of the one definition (src/radar/region.py): RADAR_REGION, else the Region this
# stage was last deployed to, else Tokyo. Exported so every script and the Python it starts agree. The ambient
# AWS_REGION is replaced on purpose: a shell that exports one for another tool sent a run to the wrong Region.
RADAR_REGION=$(STAGE=$STAGE uv run -q python -I src/radar/region.py) || exit 1
export RADAR_REGION AWS_REGION=$RADAR_REGION AWS_DEFAULT_REGION=$RADAR_REGION
# out <Key> [continuum] — a CloudFormation output of this stage's main (default) or us-east-1 stack
out() {
  local stack="SecurityRadar$SUFFIX"; [ "${2:-}" = continuum ] && stack="SecurityRadarContinuum$SUFFIX"
  uv run -q python -I -c "import json,sys;print(json.load(open('$OUTPUTS'))['$stack']['$1'])"
}
