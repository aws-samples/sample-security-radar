#!/usr/bin/env bash
# Acceptance checks for a deployment (STAGE selects which). Every check prints PASS/FAIL; exit 1 if any fail.
#   ./scripts/verify.sh          # check the current state
#   ./scripts/verify.sh --run    # start one Step Functions cycle first and wait for it
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh
fails=0
# a FAIL says why: the last lines of the check's own output (live 11-19: the rule-pack quote check failed once after a
# deploy and passed on the re-run — with the output thrown away, which quote failed could not be told)
check() {
  local out
  if out=$(eval "$2" 2>&1); then echo "PASS  $1"
  else echo "FAIL  $1"; printf '%s\n' "$out" | tail -n 6 | sed 's/^/      /'; fails=$((fails + 1)); fi
}

sm=$(out StateMachineArn); site=$(out SiteUrl); bucket=$(out SiteBucketName)
if [ "${1:-}" = "--run" ]; then
  # A scheduled cycle that is already running would share the single-writer stations with ours (reserved concurrency 1:
  # 2026-11-15 Analyze was throttled 7.7 min behind one, and the 15-min wait below ran out on a cycle that succeeded).
  # Let it finish first, so the wait measures our cycle only.
  for _ in $(seq 1 90); do
    running=$(aws stepfunctions list-executions --region "$RADAR_REGION" --state-machine-arn "$sm" --status-filter RUNNING \
              --query 'length(executions)' --output text)
    [ "$running" = 0 ] && break
    echo "waiting for a running cycle to finish ($running running)"
    sleep 10
  done
  arn=$(aws stepfunctions start-execution --region "$RADAR_REGION" --state-machine-arn "$sm" --input '{"full": true}' \
        --query executionArn --output text)
  echo "cycle started: ${arn##*:}"
  # Wait out the state machine's own timeout (infra/stack.py, Duration.minutes(25)) + 1 min: a full cycle took 17 min on
  # 2026-12-08 and the old 15-min wait failed the deploy gate on a cycle that SUCCEEDED (the second time, after 11-15).
  for _ in $(seq 1 156); do
    st=$(aws stepfunctions describe-execution --region "$RADAR_REGION" --execution-arn "$arn" --query status --output text)
    [ "$st" != RUNNING ] && break
    sleep 10
  done
  check "cycle succeeded ($st)" "[ '$st' = SUCCEEDED ]"
fi

live=$(aws lambda list-functions --region "$RADAR_REGION" --query "Functions[?starts_with(FunctionName, 'SecurityRadar$SUFFIX-ProcessFn')].Environment.Variables.RADAR_COMMIT | [0]" --output text)
check "deployed commit is HEAD ($live)" "[ '$live' = '$(git rev-parse --short HEAD)' ]"
# both tiers' Bedrock models answer from the deployed station (llm.model_check): Bedrock's control plane said OpenAI models
# were AVAILABLE while every call from a Hong Kong caller was refused (12-14) — only a real call from here tells
analyze_fn=$(aws lambda list-functions --region "$RADAR_REGION" --query "Functions[?starts_with(FunctionName, 'SecurityRadar$SUFFIX-AnalyzeFn')].FunctionName | [0]" --output text)
rm -f build/verify-models.json    # a failed invoke must not leave the last run's answer to be read as this one's
aws lambda invoke --region "$RADAR_REGION" --function-name "$analyze_fn" --cli-binary-format raw-in-base64-out \
  --payload '{"op": "model_check"}' build/verify-models.json >/dev/null 2>&1 || true
check "both model tiers answer from the analyze station (model_check)" \
  "uv run -q python -I -c \"import json,sys;d=json.load(open('build/verify-models.json'));[print(t['tier'],t['model'],t['status'],t['error']) for t in d.get('tiers',[]) if not t['ok']];sys.exit(0 if d.get('ok') is True else 1)\""

creds=$(aws secretsmanager get-secret-value --region "$RADAR_REGION" --secret-id "$(out UiSecretArn)" --query SecretString --output text)
hf=$(mktemp); chmod 600 "$hf"; trap 'rm -f "$hf"' EXIT   # credential header via file, never argv
printf '%s' "$creds" | uv run -q python -I -c 'import json,sys,base64;d=json.load(sys.stdin);print("Authorization: Basic "+base64.b64encode((d["username"]+":"+d["password"]).encode()).decode())' > "$hf"
unset creds
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
check "anonymous request denied by the gate (401)" "[ \$(code '$site/') = 401 ]"
check "wrong credential denied (401)" "[ \$(code -H 'Authorization: Basic d3Jvbmc6d3Jvbmc=' '$site/') = 401 ]"   # gitleaks:allow — base64 of wrong:wrong, the negative test
check "authorised UI loads (200)" "[ \$(code -H @'$hf' '$site/') = 200 ]"
# token API (R7.1): its gate is the Cognito authorizer — anonymous and forged tokens are refused by API Gateway
check "anonymous request to the token API denied (401)" "[ \$(code '$site/api/data/events.json') = 401 ]"
check "forged bearer token denied by the token API (401)" "[ \$(code -H 'Authorization: Bearer not.a.token' '$site/api/data/events.json') = 401 ]"
for doc in events.json sources.json continuum.json; do
  check "data/$doc published" "aws s3api head-object --region $RADAR_REGION --bucket '$bucket' --key data/$doc"
done
check "site bucket blocks public access" \
  "[ \"\$(aws s3api get-public-access-block --region $RADAR_REGION --bucket '$bucket' --query 'PublicAccessBlockConfiguration.RestrictPublicBuckets' --output text)\" = True ]"
check "Security Agent agent space exists" \
  "[ \"\$(aws securityagent batch-get-agent-spaces --region $RADAR_REGION --agent-space-ids '$(out AgentSpaceId)' --query 'agentSpaces[0].agentSpaceId' --output text)\" = '$(out AgentSpaceId)' ]"
cn_bucket=$(out ContinuumBucketName continuum)
# head-object per target: a pipe into an early-exiting grep SIGPIPEs aws under pipefail (false FAIL, observed)
# channel-aware (src/radar/targets.py CHANNEL): S3-channel zips must be there; every other target must NOT be — each zip
# in the S3 environment is scanned and paid for, and a target lives in exactly one environment (cost, 2026-10-28)
read -r -a s3_ids <<< "$(uv run -q python -I -c "import sys;sys.path.insert(0,'src');from radar import targets;print(' '.join(targets.on('s3')))")"
read -r -a other_ids <<< "$(uv run -q python -I -c "import sys;sys.path.insert(0,'src');from radar import targets;print(' '.join(t for t in targets.NAMES if targets.CHANNEL[t] != 's3'))")"
for id in "${s3_ids[@]}"; do
  check "Continuum S3 target $id uploaded" "aws s3api head-object --region us-east-1 --bucket '$cn_bucket' --key code/$id.zip"
done
for id in "${other_ids[@]}"; do
  check "non-S3 target $id not in the S3 environment" "! aws s3api head-object --region us-east-1 --bucket '$cn_bucket' --key code/$id.zip >/dev/null 2>&1"
done
aws s3 cp --quiet --region "$RADAR_REGION" "s3://$bucket/data/continuum.json" build/verify-continuum.json || true
check "Continuum environment reconciled (resources in continuum.json)" \
  "uv run -q python -I -c \"import json;d=json.load(open('build/verify-continuum.json'));assert any(r['kind']=='environment' and r['status']=='ACTIVE' for r in d['resources'])\""
check "WAF rule pack quotes read back verbatim from their sources (rulepack --check)" \
  "STAGE='${STAGE:-}' uv run -q python scripts/rulepack_check.py --check"
check "respond station considered events" \
  "uv run -q python -I -c \"import json;d=json.load(open('build/verify-continuum.json'));assert d['coverage'] and any(r['status']=='live' for r in d['coverage'])\""
uv run -q python -I -c "
import json
d=json.load(open('build/verify-continuum.json'))
rs=[r for r in d['coverage'] if r['status'] in ('live','wired')]
print(f\"coverage: {sum(r['status']=='live' for r in rs)}/{len(rs)} applicable capabilities live\")
for r in d['coverage']: print(f\"  {r['status']:<15} {r['capability']}\")" || true
echo
[ "$fails" = 0 ] && echo "ALL CHECKS PASSED" || { echo "$fails CHECK(S) FAILED"; exit 1; }
