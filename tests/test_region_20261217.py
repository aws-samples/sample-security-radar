"""The radar's home Region is the deployer's choice, with one definition (Neo 2026-12-17: 「让它可选…留下可选项」).
Before: `ap-northeast-1` was written out in infra/app.py, 13 shell scripts and 25 Python scripts — a customer in
Singapore had no setting to change."""

from __future__ import annotations

import ast
import importlib.util
import json
import re
from pathlib import Path

import pytest

from radar import region

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("region_check", ROOT / "scripts" / "region_check.py")
assert _spec and _spec.loader
region_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(region_check)


@pytest.fixture(autouse=True)
def _no_outputs(monkeypatch, tmp_path):
    monkeypatch.setattr(region, "_ROOT", tmp_path)   # this checkout's build/outputs.json must not decide a test


# ---------------------------------------------------------------- the one definition
def test_the_default_is_tokyo_and_the_setting_wins():
    assert region.name({}) == "ap-northeast-1"
    assert region.name({"RADAR_REGION": "ap-southeast-1"}) == "ap-southeast-1"


def test_an_ambient_aws_region_is_not_the_radars_region():
    """A developer shell exports AWS_REGION for other tools (live: us-west-2) — outside Lambda it decides nothing."""
    assert region.name({"AWS_REGION": "us-west-2"}) == "ap-northeast-1"


def test_inside_lambda_the_functions_own_region_is_the_answer():
    env = {"AWS_LAMBDA_FUNCTION_NAME": "SecurityRadar-AnalyzeFn", "AWS_REGION": "ap-southeast-1"}
    assert region.name(env) == "ap-southeast-1"


@pytest.mark.parametrize("bad", ["tokyo", "ap-northeast-1\n", "AP-NORTHEAST-1", "ap-northeast-1; rm -rf x", "../ap-east-1"])
def test_a_value_that_is_not_a_region_name_stops_with_the_four_elements(bad):
    with pytest.raises(region.RegionError) as e:
        region.name({"RADAR_REGION": bad})
    d = json.loads(str(e.value))
    assert d["error"] == "bad_region" and d["actual"] == bad[:80] and d["expected"] and "RADAR_REGION" in d["message"]


def test_a_new_shell_reaches_the_region_the_stage_was_deployed_to(tmp_path):
    """Deployed to Singapore yesterday, no RADAR_REGION today: the scripts must not go looking in Tokyo."""
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "outputs.json").write_text(json.dumps({"SecurityRadar": {"Region": "ap-southeast-1"}}))
    (tmp_path / "build" / "outputs-demo.json").write_text(json.dumps({"SecurityRadarDemo": {"TableName": "t"}}))
    assert region.name({}) == "ap-southeast-1"
    assert region.name({"STAGE": "demo"}) == "ap-northeast-1"            # deployed before the output existed
    assert region.name({"RADAR_REGION": "eu-west-1"}) == "eu-west-1"     # said outright wins


# ---------------------------------------------------------------- nothing else names the Region
# files whose string is a dated measurement, not a setting
RECORDS = {"src/radar/registry.py": "the 2026-11-30 egress probe: which Regions a feed answered from"}


def _python_strings(path: Path) -> list[str]:
    tree = ast.parse(path.read_text())
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body
            and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]


def test_only_the_definition_writes_the_default_region_in_code():
    """Comments and docstrings may say where something was measured; code that would run there may not."""
    hits = []
    for p in [*ROOT.glob("src/radar/*.py"), *ROOT.glob("scripts/*.py"), *ROOT.glob("infra/*.py")]:
        rel = p.relative_to(ROOT).as_posix()
        if rel in RECORDS or rel == "src/radar/region.py":
            continue
        hits += [rel for s in _python_strings(p) if region.DEFAULT in s]
    for p in ROOT.glob("scripts/*.sh"):
        hits += [f"{p.name}:{i}" for i, ln in enumerate(p.read_text().splitlines(), 1)
                 if region.DEFAULT in ln and not ln.lstrip().startswith("#")]
    assert hits == []


def test_the_deploy_passes_the_choice_to_cdk_and_cdk_deploys_the_main_stack_there():
    app = (ROOT / "infra" / "app.py").read_text()
    assert re.search(r'RadarStack\(app, f"SecurityRadar\{suffix\}", stage=stage, env=cdk\.Environment\(region=home\)\)', app)
    assert 'region.check(ctx, "-c region")' in app and "else region.name()" in app
    assert '-c "region=$RADAR_REGION"' in (ROOT / "scripts" / "deploy-all.sh").read_text()
    lib = (ROOT / "scripts" / "lib.sh").read_text()
    assert "src/radar/region.py" in lib and "export RADAR_REGION AWS_REGION=$RADAR_REGION AWS_DEFAULT_REGION=$RADAR_REGION" in lib
    assert '"Region": self.region' in (ROOT / "infra" / "stack.py").read_text()   # what region._deployed reads back


def test_bedrock_is_called_in_the_radars_region(monkeypatch):
    import boto3

    from radar import llm
    seen = {}
    monkeypatch.setenv("RADAR_REGION", "ap-southeast-1")
    monkeypatch.setattr(llm, "_client", None)
    monkeypatch.setattr(llm, "gate", None)

    class Stop(Exception):
        pass

    def client(service, **kw):
        seen[service] = kw.get("region_name")
        raise Stop
    monkeypatch.setattr(boto3, "client", client)
    with pytest.raises(Stop):
        llm.converse("hi", llm.DEFAULT_FAST, 5)
    assert seen == {"bedrock-runtime": "ap-southeast-1"}


# ---------------------------------------------------------------- the check before the deploy
RELAYS = ("us-west-2", "eu-west-1")


def _probe(absent=(), unknown=()):
    def p(what, r):
        if (what, r) in absent:
            return "absent"
        return "unknown: AccessDenied" if (what, r) in unknown else "ok"
    return p


def test_a_region_with_everything_passes():
    assert region_check.problems("ap-southeast-1", None, RELAYS, 2, _probe()) == []


def test_hong_kong_is_refused_by_name_before_anything_is_deployed():
    """ap-east-1, 2026-12-17: no AWS Security Agent endpoint, no Bedrock endpoint."""
    bad = region_check.problems("ap-east-1", None, RELAYS, 2, _probe(absent={("security_agent", "ap-east-1"), ("bedrock", "ap-east-1")}))
    assert [p["error"] for p in bad] == ["no_security_agent", "no_bedrock"]
    assert all(p["actual"] == "ap-east-1" and p["message"] and p["expected"] for p in bad)


def test_bedrock_is_not_asked_for_when_both_tiers_run_on_the_deployers_endpoint():
    asked = []

    def probe(what, r):
        asked.append(what)
        return "ok"
    assert region_check.problems("ap-southeast-1", None, RELAYS, 0, probe) == []
    assert "bedrock" not in asked and "security_agent" in asked


def test_every_region_a_stack_goes_to_must_be_bootstrapped():
    bad = region_check.problems("ap-southeast-1", None, RELAYS, 2, _probe(absent={("bootstrap", "ap-southeast-1"), ("bootstrap", "eu-west-1")}))
    assert [(p["error"], p["actual"]) for p in bad] == [("not_bootstrapped", "ap-southeast-1"), ("not_bootstrapped", "eu-west-1")]
    asked = []
    region_check.problems("ap-southeast-1", None, RELAYS, 2, lambda w, r: asked.append((w, r)) or "ok")
    assert [r for w, r in asked if w == "bootstrap"] == ["ap-southeast-1", "us-east-1", "us-west-2", "eu-west-1"]


def test_a_stage_is_not_silently_deployed_a_second_time_in_another_region():
    bad = region_check.problems("ap-southeast-1", "ap-northeast-1", RELAYS, 2, _probe())
    assert [(p["error"], p["actual"], p["expected"]) for p in bad] == [("region_moved", "ap-southeast-1", "ap-northeast-1")]
    assert region_check.problems("ap-northeast-1", "ap-northeast-1", RELAYS, 2, _probe()) == []


def test_a_check_that_could_not_run_is_not_a_pass():
    bad = region_check.problems("ap-southeast-1", None, RELAYS, 2, _probe(unknown={("security_agent", "ap-southeast-1")}))
    assert [p["error"] for p in bad] == ["could_not_check"] and "AccessDenied" in bad[0]["message"]


def test_relay_regions_come_from_the_setting_else_the_default_list():
    import relay_names
    assert region_check.relay_regions({}) == relay_names.REGIONS
    assert region_check.relay_regions({"RELAY_REGIONS": "us-west-2, eu-west-1"}) == ("us-west-2", "eu-west-1")


def test_lib_sh_replaces_an_ambient_region_with_the_radars(tmp_path):
    """The real lib.sh, run: us-west-2 exported for another tool must not reach a script (2026-11-14, ship --full)."""
    import os
    import subprocess
    env = {k: v for k, v in os.environ.items() if k not in ("RADAR_REGION", "STAGE")}
    env.update({"AWS_REGION": "us-west-2", "AWS_DEFAULT_REGION": "us-west-2", "AWS_PROFILE": "none"})
    show = 'source scripts/lib.sh && echo "$RADAR_REGION $AWS_REGION $AWS_DEFAULT_REGION"'
    r = subprocess.run(["bash", "-c", show], cwd=ROOT, env=env | {"RADAR_REGION": "ap-southeast-1"}, capture_output=True, text=True, check=False)
    assert r.stdout.split() == ["ap-southeast-1"] * 3, r.stderr
    r = subprocess.run(["bash", "-c", show], cwd=ROOT, env=env | {"RADAR_REGION": "singapore"}, capture_output=True, text=True, check=False)
    assert r.returncode != 0 and "bad_region" in r.stderr and r.stdout == ""
