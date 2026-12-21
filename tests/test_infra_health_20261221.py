"""Health sweep 2026-12-21, infra side — read from the synthesized templates (aws-cdk-lib: the `infra` dependency group;
CI's py-test job has none, so this file is skipped there and runs where the group is installed).

Live 2026-12-15…21: CollectFn was OOM-killed 7 times (peak 495 of 512 MB); each kill is caught by the Map as
CollectFailed, the cycle succeeds with a batch of sources skipped, and nothing alarmed. One failed cycle (12-20, Publish
segfault) did not alarm either: CycleFailed needs two. Four CDK custom-resource log groups had no retention."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

cdk = pytest.importorskip("aws_cdk")
from aws_cdk import assertions
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_s3_deployment as s3deploy

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "infra"))
import continuum_stack
import mitigate_stack
import relay_stack
import stack as radar_stack

ENV = {"account": "123456789012", "region": "ap-northeast-1"}   # the documented placeholder account


def _synth(stage: str) -> dict[str, dict]:
    """Every stack of the app (infra/app.py), with stand-in code: build/lambda and build/targets are build outputs the
    test environment does not have, and the templates' shape does not depend on their contents."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(lambda_.Code, "from_asset", staticmethod(
            lambda *a, **k: lambda_.Code.from_inline("def handler(event, context):\n    return None\n")))
        mp.setattr(s3deploy.Source, "asset", staticmethod(lambda *a, **k: s3deploy.Source.data("stand-in.txt", "x")))
        app = cdk.App()
        sfx = stage.capitalize()
        east = cdk.Environment(account=ENV["account"], region="us-east-1")
        stacks = [continuum_stack.ContinuumStack(app, f"SecurityRadarContinuum{sfx}", stage=stage, env=east),
                  mitigate_stack.MitigateDemoStack(app, f"SecurityRadarMitigateDemo{sfx}", stage=stage, env=east),
                  relay_stack.RelayStack(app, f"SecurityRadarRelayUsWest2{sfx}", stage=stage,
                                         env=cdk.Environment(account=ENV["account"], region="us-west-2")),
                  radar_stack.RadarStack(app, f"SecurityRadar{sfx}", stage=stage, env=cdk.Environment(**ENV))]
        return {s.stack_name: assertions.Template.from_stack(s).to_json() for s in stacks}


@pytest.fixture(scope="module")
def live() -> dict[str, dict]:
    return _synth("")


@pytest.fixture(scope="module")
def radar(live) -> dict:
    return live["SecurityRadar"]


def _of(t: dict, kind: str) -> dict[str, dict]:
    return {k: v for k, v in t["Resources"].items() if v["Type"] == kind}


def _fn_id(t: dict, handler: str) -> str:
    (fid,) = [k for k, v in _of(t, "AWS::Lambda::Function").items() if v["Properties"].get("Handler") == handler]
    return fid


def _alarm(t: dict, name: str) -> dict:
    found = [v["Properties"] for k, v in _of(t, "AWS::CloudWatch::Alarm").items()
             if re.fullmatch(rf"{name}[0-9A-F]{{8}}", k)]
    assert len(found) == 1, f"no alarm {name}"
    return found[0]


def _topic(t: dict) -> dict:
    (tid,) = [k for k in _of(t, "AWS::SNS::Topic") if k.startswith("Alerts")]
    return {"Ref": tid}


def _notifies(a: dict, t: dict) -> None:
    assert a["AlarmActions"] == [_topic(t)] and a["OKActions"] == [_topic(t)]
    assert a["EvaluationPeriods"] == 1 and a["ComparisonOperator"] == "GreaterThanOrEqualToThreshold"
    assert a["TreatMissingData"] == "notBreaching"


def _filter(t: dict, metric: str) -> dict:
    (f,) = [v["Properties"] for v in _of(t, "AWS::Logs::MetricFilter").values()
            if v["Properties"]["MetricTransformations"][0]["MetricName"] == metric]
    return f


def _definition(t: dict) -> dict:
    (sm,) = _of(t, "AWS::StepFunctions::StateMachine").values()
    d = sm["Properties"]["DefinitionString"]
    if isinstance(d, dict):   # Fn::Join over literal chunks + intrinsics ⇒ placeholders (scripts/check_cycle_wiring.py)
        d = "".join(p if isinstance(p, str) else "ARN" for p in d["Fn::Join"][1])
    return json.loads(d)


def _states(defn: dict) -> dict[str, dict]:
    out = {}
    for name, s in defn["States"].items():
        out[name] = s
        for sub in (s.get("ItemProcessor") or s.get("Iterator") or {}, *s.get("Branches", [])):
            if sub:
                out.update(_states(sub))
    return out


def _cycle_logs(t: dict) -> dict:
    (gid,) = [k for k in _of(t, "AWS::Logs::LogGroup") if k.startswith("CycleLogs")]
    return {"Ref": gid}


# ---------------------------------------------------------------- 1. Collect: headroom, and a skipped batch is heard

def test_collect_has_memory_headroom_over_the_peak_it_was_killed_at(radar):
    """7 Runtime.OutOfMemory in 19,158 runs at 512 MB; successful runs peaked at 495 MB."""
    props = radar["Resources"][_fn_id(radar, "radar.handlers.collect_batch")]["Properties"]
    assert props["MemorySize"] >= 1024


@pytest.mark.parametrize("station,handler", [("Collect", "radar.handlers.collect_batch"), ("Plan", "radar.handlers.plan")])
def test_plan_and_collect_have_an_errors_alarm_like_every_other_station(radar, station, handler):
    a = _alarm(radar, f"{station}FnErrors")
    assert (a["Namespace"], a["MetricName"], a["Statistic"]) == ("AWS/Lambda", "Errors", "Sum")
    assert a["Dimensions"] == [{"Name": "FunctionName", "Value": {"Ref": _fn_id(radar, handler)}}]
    assert a["Period"] == 6 * 3600 and a["Threshold"] == 3
    _notifies(a, radar)


def test_one_skipped_collect_batch_pages(radar):
    """The Map's catch (a Pass named CollectFailed) is counted from the cycle's log, and one is enough."""
    a = _alarm(radar, "CollectSkipped")
    assert (a["Namespace"], a["MetricName"], a["Statistic"]) == ("SecurityRadar", "CollectSkipped", "Sum")
    assert a["Period"] == 1800 and a["Threshold"] == 1
    _notifies(a, radar)
    f = _filter(radar, "CollectSkipped")
    assert f["LogGroupName"] == _cycle_logs(radar)
    assert f["FilterPattern"] == '{ $.type = "PassStateEntered" && $.details.name = "CollectFailed" }'
    # the name the filter counts is the state the Collect step is caught into — a rename would silence the alarm
    collect = _states(_definition(radar))["Collect"]
    assert [c["Next"] for c in collect["Catch"]] == ["CollectFailed"]
    assert _states(_definition(radar))["CollectFailed"]["Type"] == "Pass"


# ---------------------------------------------------------------- 2. one crashed cycle pages; a retried transient does not

def test_one_cycle_that_crashed_pages_and_only_the_errors_the_steps_retry_are_left_to_cycle_failed(radar):
    a = _alarm(radar, "CycleCrashed")
    assert (a["Namespace"], a["MetricName"]) == ("SecurityRadar", "CycleCrashed")
    assert a["Period"] == 1800 and a["Threshold"] == 1
    _notifies(a, radar)
    f = _filter(radar, "CycleCrashed")
    assert f["LogGroupName"] == _cycle_logs(radar)
    pattern = f["FilterPattern"]
    assert pattern.startswith('{ $.type = "ExecutionFailed" && ') and "||" not in pattern
    excluded = set(re.findall(r'\$\.details\.error != "([^"]+)"', pattern))
    retried = {e for s in _states(_definition(radar)).values() for r in s.get("Retry", []) for e in r["ErrorEquals"]}
    # transient = what a step already retried; the 12-20 crash (Runtime.ExitError) is not among them
    assert excluded == retried and "Runtime.ExitError" not in excluded and "States.ALL" not in excluded
    assert pattern.count("&&") == len(excluded)


def test_two_failures_in_thirty_minutes_still_page_whatever_the_error(radar):
    a = _alarm(radar, "CycleFailed")
    assert (a["Namespace"], a["MetricName"], a["Period"], a["Threshold"]) == ("AWS/States", "ExecutionsFailed", 1800, 2)


# ---------------------------------------------------------------- 3. every function's log group expires

@pytest.mark.parametrize("stage", ["", "repro"])
def test_every_lambda_function_logs_to_a_group_with_a_retention(stage, live):
    """Includes CDK's own handlers: BucketDeployment, the default-SG restriction, auto-delete-objects (stage copies)."""
    templates = live if not stage else _synth(stage)
    seen = 0
    for name, t in templates.items():
        groups = _of(t, "AWS::Logs::LogGroup")
        for fid, fn in _of(t, "AWS::Lambda::Function").items():
            ref = (fn["Properties"].get("LoggingConfig") or {}).get("LogGroup")
            assert isinstance(ref, dict) and ref.get("Ref") in groups, f"{name}/{fid}: no log group of its own"
            # 30 days for the stations and CDK's handlers, 7 for the DNS demo probe — any, but never none
            assert groups[ref["Ref"]]["Properties"].get("RetentionInDays"), f"{name}/{fid}: group never expires"
            seen += 1
    assert seen >= 12   # the stations, AlertFn, ApiFn, … — not an empty walk


def test_the_cdk_handlers_seen_live_without_retention_are_covered(radar, live):
    types = {fn["Properties"].get("Description", "") for fn in _of(radar, "AWS::Lambda::Function").values()}
    assert any("default security group" in d for d in types)            # Custom::VpcRestrictDefaultSG
    assert any(k.startswith("CustomCDKBucketDeployment") for k in _of(radar, "AWS::Lambda::Function"))
    assert any(k.startswith("CustomCDKBucketDeployment") for k in _of(live["SecurityRadarContinuum"],
                                                                      "AWS::Lambda::Function"))


# ---------------------------------------------------------------- 4. a dead feed pages once (integration v1.6.75)

def test_a_dead_source_pages_from_the_publish_log(radar):
    """publish.announce_dead logs `degraded: source_dead` once per failure streak (handlers.publish_site); the alarm
    counts that literal in the Publish station's own log group — live 12-21: six feeds failing 17–37 days, unheard."""
    a = _alarm(radar, "SourceDead")
    assert (a["Namespace"], a["MetricName"], a["Statistic"]) == ("SecurityRadar", "SourceDead", "Sum")
    assert a["Period"] == 300 and a["Threshold"] == 1
    _notifies(a, radar)
    f = _filter(radar, "SourceDead")
    (gid,) = [k for k in _of(radar, "AWS::Logs::LogGroup") if k.startswith("PublishFnLogs")]
    assert f["LogGroupName"] == {"Ref": gid}
    assert f["FilterPattern"] == '"source_dead"'
