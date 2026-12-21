"""scripts/model_trial.py — the quality trial a deployer runs before moving a tier to another model (12-15). No model is
called: model_check and the card writer are replaced. Every bar missed is named; an unmeasured tier is said, never a pass."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from radar import analyst, llm

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("model_trial", ROOT / "scripts" / "model_trial.py")
mt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mt)  # type: ignore[union-attr]
REAL_PUBLIC = mt.judging_public

REACH_OK = {"ok": True, "tiers": [{"tier": "brief", "model": "m", "ok": True, "status": "ok", "error": None},
                                  {"tier": "fast", "model": "m", "ok": True, "status": "ok", "error": None}]}


def card(grounded: int, total: int, status: str = "ok") -> dict:
    return {"status": status, "reason": None, "bluf": [{"text": "x", "grounded": i < grounded} for i in range(total)],
            **{k: [] for k in analyst.SECTIONS if k != "bluf"}}


@pytest.fixture
def sample_build(monkeypatch, tmp_path):
    """As in the public sample: no labelled corpus; out to a temp file."""
    monkeypatch.setattr(mt, "CORPUS", tmp_path / "absent")
    monkeypatch.setattr(mt, "OUT", tmp_path / "model-trial.json")
    monkeypatch.setattr(mt, "ROOT", tmp_path)   # relative_to() in the last line
    monkeypatch.setattr(llm, "model_check", lambda: REACH_OK)
    monkeypatch.setattr(mt, "judging_public", lambda m: PUBLIC_OK)   # no model call; the tests below that score set REAL
    return tmp_path


PUBLIC_OK = {"model": "m", "on": "shipped hand-labelled pairs", "labelled": 30, "same_precision": 1.0,
             "same_recall": 0.9, "errors": 0, "wrong_same": [], "pairs": []}


def test_the_sample_writes_on_its_fixtures_and_judges_its_public_pairs(sample_build, monkeypatch):
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(9, 10))
    assert mt.main(["--cards", "2"]) == 0
    r = json.loads((sample_build / "model-trial.json").read_text())
    assert r["writing"]["on"] == "shipped event fixtures" and r["writing"]["grounded_share"] == 0.9
    assert r["judging"]["on"] == "shipped hand-labelled pairs" and r["missed"] == []


def test_no_labelled_pairs_at_all_is_said_not_passed(sample_build, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mt, "PAIRS", tmp_path / "absent.json")
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(9, 10))
    assert mt.main(["--cards", "1"]) == 0
    assert "not_measured" in json.loads((sample_build / "model-trial.json").read_text())["judging"]
    assert "judging NOT MEASURED" in capsys.readouterr().out


def test_a_judge_that_merges_different_incidents_misses_the_bar(sample_build, monkeypatch):
    from radar import cluster_judge as CJ
    monkeypatch.setattr(mt, "judging_public", REAL_PUBLIC)
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(9, 10))
    monkeypatch.setattr(CJ, "judge", lambda a, b, **k: {"verdict": "same", "by": "m", "why": "x"})
    assert mt.main(["--cards", "1"]) == 1
    r = json.loads((sample_build / "model-trial.json").read_text())
    assert r["judging"]["same_precision"] == 0.5 and len(r["judging"]["wrong_same"]) == 15
    assert any("same precision 0.5" in m for m in r["missed"])


def test_failed_judge_calls_miss_the_bar(sample_build, monkeypatch):
    from radar import cluster_judge as CJ
    monkeypatch.setattr(mt, "judging_public", REAL_PUBLIC)
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(9, 10))
    truth = {q["id"]: q["truth"] for q in json.loads(mt.PAIRS.read_text())["pairs"]}

    def judge(a, b, **k):   # every answer right except two calls that fail: precision alone would pass
        pid = a.event_id[:-2]
        if pid in sorted(truth)[:2]:
            return {"verdict": "unsure", "by": "error", "why": "model error"}
        return {"verdict": truth[pid], "by": "model", "why": "x"}
    monkeypatch.setattr(CJ, "judge", judge)
    assert mt.main(["--cards", "1"]) == 1
    out = json.loads(mt.OUT.read_text())
    assert out["judging"]["same_precision"] == 1.0 and out["missed"] == ["judging: 2 call(s) failed"]


def test_the_public_pairs_are_balanced_well_formed_and_not_decided_by_code():
    from radar import cluster_judge as CJ
    d = json.loads(mt.PAIRS.read_text())
    ids = [p["id"] for p in d["pairs"]]
    assert len(ids) == len(set(ids)) == 30
    assert sum(p["truth"] == "same" for p in d["pairs"]) == 15
    for p in d["pairs"]:
        assert p["truth"] in ("same", "different")
        a, b = mt._event(p["id"] + "-a", p["a"]), mt._event(p["id"] + "-b", p["b"])
        assert a.domain in ("vuln", "incident", "web3") and p["a"]["headlines"] and p["b"]["headlines"]
        # a 'same' pair the code would call different by its CVE ids would test the code, not the model
        assert p["truth"] == "different" or CJ.contradiction(a, b) is None, p["id"]


def test_thin_cards_miss_the_bar(sample_build, monkeypatch):
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(5, 10))
    assert mt.main(["--cards", "2"]) == 1
    assert any("grounded" in m for m in json.loads((sample_build / "model-trial.json").read_text())["missed"])


def test_unparsed_cards_miss_the_bar(sample_build, monkeypatch):
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(0, 0, status="failed"))
    assert mt.main(["--cards", "2"]) == 1


def test_a_tier_that_does_not_answer_stops_the_trial(sample_build, monkeypatch):
    bad = {"ok": False, "tiers": [{**REACH_OK["tiers"][0], "ok": False, "error": "HTTP 401: invalid key"},
                                  REACH_OK["tiers"][1]]}
    monkeypatch.setattr(llm, "model_check", lambda: bad)
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: pytest.fail("wrote cards past a tier that does not answer"))
    assert mt.main([]) == 1
    assert json.loads((sample_build / "model-trial.json").read_text())["missed"] == ["reach: brief m: HTTP 401: invalid key"]


def test_a_low_judging_precision_misses_the_bar(sample_build, monkeypatch, tmp_path):
    monkeypatch.setattr(mt, "CORPUS", tmp_path)                       # present
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "judge_eval.py").write_text("")
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(10, 10))
    monkeypatch.setattr(mt, "writing", lambda n: mt._shares("m", [{"status": "ok", "sentences": 1, "grounded": 1}], "x"))
    monkeypatch.setattr(mt, "judging", lambda p, m: {"model": m, "labelled": 50, "same_precision": 0.8, "same_recall": 0.5,
                                                     "would_merge": 3, "would_merge_precision": 0.7})
    assert mt.main([]) == 1
    assert any("same precision 0.8" in m for m in json.loads((sample_build / "model-trial.json").read_text())["missed"])


def test_the_shipped_fixtures_give_evidence():
    ev = mt._fixture_evidence()
    assert ev and all(e[2] and all(i["item_id"] and (i["title"] or i["text"]) for i in e[2]) for e in ev)


def test_a_judge_that_never_says_same_misses_the_bar(sample_build, monkeypatch):
    # precision undefined (no "same" at all) is not a pass: such a judge merges nothing the rules missed
    from radar import cluster_judge as CJ
    monkeypatch.setattr(mt, "judging_public", REAL_PUBLIC)
    monkeypatch.setattr(analyst, "analyze", lambda *a, **k: card(9, 10))
    monkeypatch.setattr(CJ, "judge", lambda a, b, **k: {"verdict": "different", "by": "m", "why": "x"})
    assert mt.main(["--cards", "1"]) == 1
