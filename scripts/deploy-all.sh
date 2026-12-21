#!/usr/bin/env bash
# One command from an empty account to a running, verified Security Radar + AWS Continuum/Security Agent loop.
#
#   ./scripts/deploy-all.sh                 # the live deployment
#   STAGE=repro ./scripts/deploy-all.sh     # an independent full copy (reproducibility check)
#   STAGE=repro ./scripts/destroy-stage.sh  # remove that copy again
#   RADAR_REGION=ap-southeast-1 ./scripts/deploy-all.sh   # the radar's home Region (default ap-northeast-1; src/radar/region.py)
#   RELAY_REGIONS=us-west-2,eu-west-1 …     # egress relays, in the order tried (default: infra/relay_names.py)
#
# Order is the builder-security deploy order: infrastructure with an EMPTY site → auth gate armed →
# anonymous request must be denied by the gate (401 + WWW-Authenticate) → only then upload the UI.
# Prerequisites: AWS profile with admin on a non-prod account, CDK bootstrapped in the home Region, us-east-1 and each relay Region,
# uv, node ≥ 22, zip. Optional: ~/.env with X_API_KEY (the X source pauses visibly without).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh
step() { printf '\n\033[1;36m▸ %s\033[0m\n' "$*"; }

step "preflight: clean tree for deployed paths, commit not older than the floor, tests pass"
uv run python scripts/preflight.py

step "the Region has what the radar needs (AWS Security Agent, Amazon Bedrock, CDK bootstrap)"
uv run python scripts/region_check.py

step "snapshot what the site shows now (compared after the verification cycle)"
mkdir -p build
before="build/site-before${STAGE:+-$STAGE}.json"; : > build/events-before.json
if [ -f "$OUTPUTS" ]; then   # a first deployment has no site yet: the comparison then says SKIP, never PASS
  aws s3 cp --region "$RADAR_REGION" "s3://$(out SiteBucketName)/data/events.json" build/events-before.json --quiet \
    || echo "no events.json yet — no baseline"
fi
uv run python scripts/site_diff.py snapshot build/events-before.json > "$before"

step "build Lambda asset and target code bases"
./scripts/build-lambda.sh
./scripts/build-targets.sh

step "cdk deploy (us-east-1 Continuum side, egress relays, then the radar + Security Agent in $RADAR_REGION)"
ctx=(-c "region=$RADAR_REGION" -c "schedule=${SCHEDULE:-on}" -c "commit=$(git rev-parse --short HEAD)" -c nag=on)   # every Lambda carries RADAR_COMMIT; cdk-nag as in CI
[ -n "$STAGE" ] && ctx+=(-c "stage=$STAGE")
[ -n "${RELAY_REGIONS:-}" ] && ctx+=(-c "relay_regions=$RELAY_REGIONS")   # default: infra/relay_names.REGIONS
[ -n "${REVIEW_BUDGET:-}" ] && ctx+=(-c "review_budget=$REVIEW_BUDGET")   # paid Security Agent reviews per day
[ -n "${MODEL_PROFILE:-}" ] && ctx+=(-c "model_profile=$MODEL_PROFILE")   # a measured pair (infra/model_arns.PROFILES)
[ -n "${BRIEF_MODEL:-}" ] && ctx+=(-c "brief_model=$BRIEF_MODEL")       # Bedrock model of each tier (radar.llm); unset = defaults
[ -n "${FAST_MODEL:-}" ] && ctx+=(-c "fast_model=$FAST_MODEL")
(cd infra && JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION=1 npx -y aws-cdk@2.1146.1 deploy \
  "SecurityRadarContinuum$SUFFIX" "SecurityRadarRelay*$SUFFIX" "SecurityRadarMitigateDemo$SUFFIX" "SecurityRadar$SUFFIX" "${ctx[@]}" \
  --require-approval never --outputs-file "../$OUTPUTS" > "../build/deploy${STAGE:+-$STAGE}.log" 2>&1) \
  || { tail -30 "build/deploy${STAGE:+-$STAGE}.log"; exit 1; }

step "arm the UI gate (hash of the generated credential → CloudFront KeyValueStore)"
./scripts/set-ui-auth.sh

step "verify anonymous access is denied by the gate BEFORE any content is uploaded"
site=$(out SiteUrl)
for i in $(seq 1 30); do
  hdr=$(curl -s -o /dev/null -D - "$site/" || true)
  if grep -qi '^www-authenticate: Basic' <<<"$hdr"; then echo "anonymous → 401 (gate)"; break; fi
  [ "$i" = 30 ] && { echo "gate not observed — refusing to upload content" >&2; exit 1; }
  sleep 10
done

if [ -f ~/.env ]; then step "collector credentials (stdin only)"; ./scripts/sync-collector-keys.sh
# a build runner never has one: the keys are synced from the machine that holds the ~/.env (sync-collector-keys.sh)
else echo "SKIP  collector credentials: no ~/.env on this machine — the stored ones stay as they are, because the keys are"
     echo "      only read from a ~/.env (run scripts/sync-collector-keys.sh where it is)"; fi

step "upload UI"
./scripts/deploy-ui.sh

step "run one cycle now and verify end to end"
./scripts/verify.sh --run

step "compare the site with the snapshot taken before the deployment"
aws s3 cp --region "$RADAR_REGION" "s3://$(out SiteBucketName)/data/events.json" build/events-after.json --quiet
uv run python scripts/site_diff.py compare "$before" build/events-after.json
# what is live now: the preflight compares the judgement code against it next time (scripts/recompute_check.py)
git rev-parse HEAD > build/deployed-commit
