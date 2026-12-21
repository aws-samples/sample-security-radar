#!/usr/bin/env python3
"""Quality trial of the models a deploy would use — before the deploy, from the deployer's shell (12-15: a model that
answers ≠ it writes and judges well enough). Same settings as the stack gives the stations: RADAR_MODEL_BRIEF /
RADAR_MODEL_FAST (Bedrock model ids; unset ⇒ radar.llm's defaults), called with the shell's AWS credentials.

  export RADAR_MODEL_BRIEF=<Bedrock model that writes the analysis cards>
  export RADAR_MODEL_FAST=<Bedrock model that judges duplicates and pushes>
  AWS_PROFILE=<profile> uv run python scripts/model_trial.py [--cards 5] [--pairs 60]

Three checks, each printed with its number and the bar it must reach (Limits.TRIAL_*):
  1. reach     — each tier answers {"ok": true} (llm.model_check, the same call the deploy gate makes)
  2. writing   — analysis cards for labelled-corpus events: share of cards that parse, share of sentences that pass the
                 code's citation and number checks (an ungrounded sentence is dropped from the page, so a low share
                 means thin cards, not wrong ones)
  3. judging   — scripts/judge_eval.py on the labelled clustering corpus: precision of "same event" (a wrong `same`
                 would merge two incidents). The corpus holds third-party full text and is not in the public sample:
                 there the writing trial uses the shipped event fixtures and the judging trial the 30 hand-written,
                 hand-labelled pairs in tests/fixtures/judge_public (15 same, 15 different, hard cases on purpose)
Exit 0 = every bar reached; 1 = a bar missed (the report says which); 2 = the settings themselves are wrong.
Output: build/model-trial.json."""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
OUT = ROOT / "build" / "model-trial.json"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


CORPUS = ROOT / "tests" / "fixtures" / "cluster_golden"   # third-party full text: not shipped in the public sample
FIXTURES = ROOT / "tests" / "fixtures" / "analysis"        # shipped: event pages with one-sentence excerpts
PAIRS = ROOT / "tests" / "fixtures" / "judge_public" / "pairs.json"   # shipped: hand-written, hand-labelled event pairs


def _fixture_evidence() -> list[tuple[str, str, list[dict[str, Any]]]]:
    """(title, domain, evidence) of each shipped event fixture — the writing trial where the corpus is absent."""
    out = []
    for f in sorted(FIXTURES.glob("*_event.json")):
        d = json.loads(f.read_text("utf-8"))
        ev = d.get("event") or {}
        out.append((ev.get("title", f.stem), ev.get("domain", "vuln"), [
            {"item_id": i["item_id"], "source": i.get("source_name"), "tier": i.get("tier"),
             "published_at": i.get("published_at"), "title": i.get("title", ""), "text": i.get("text") or i.get("excerpt", "")}
            for i in d.get("items", [])]))
    return out


def writing(n: int) -> dict[str, Any]:
    """Cards for the n labelled-corpus events with the most reports (the evidence the station would send); where the
    corpus is not shipped, for the event fixtures that are."""
    from radar import analyst, llm, timeutil
    if not CORPUS.exists():
        cards = []
        for title, domain, evidence in _fixture_evidence()[:n]:
            c = analyst.analyze(evidence, timeutil.iso(timeutil.now()), domain=domain)
            sents = [s for k in analyst.SECTIONS for s in c.get(k, [])]
            cards.append({"event": title[:100], "status": c["status"], "reason": c.get("reason"),
                          "sentences": len(sents), "grounded": sum(bool(s.get("grounded")) for s in sents)})
        return _shares(llm.MODEL_BRIEF, cards, "shipped event fixtures")
    from radar.model import Event
    from radar.registry import BY_ID
    ce = _load("cluster_eval")
    items = ce.load()
    by_id = {i.item_id: i for i in items}
    rc = ce._recluster()
    mem = rc.replay([rc.rekey(type(i).from_dict(i.to_dict())) for i in items], ce.timeutil.now())
    events = sorted((Event.from_dict(d) for d in mem.events.values()), key=lambda e: (-len(e.item_ids), e.event_id))[:n]
    cards = []
    for ev in events:
        its = sorted((by_id[i] for i in ev.item_ids if i in by_id), key=lambda i: (i.published_at, i.source_id, i.item_id))
        evidence = [{"item_id": i.item_id, "source": BY_ID[i.source_id].name if i.source_id in BY_ID else i.source_id,
                     "tier": i.tier, "published_at": i.published_at, "title": i.title, "text": i.text} for i in its]
        c = analyst.analyze(evidence, ce.timeutil.iso(ce.timeutil.now()), domain=ev.domain)
        sents = [s for k in analyst.SECTIONS for s in c.get(k, [])]
        cards.append({"event": ev.title[:100], "status": c["status"], "reason": c.get("reason"),
                      "sentences": len(sents), "grounded": sum(bool(s.get("grounded")) for s in sents)})
    return _shares(llm.MODEL_BRIEF, cards, "labelled clustering corpus")


def _shares(model: str, cards: list[dict[str, Any]], on: str) -> dict[str, Any]:
    parsed = [c for c in cards if c["status"] != "failed"]
    total = sum(c["sentences"] for c in parsed)
    return {"model": model, "on": on, "cards": cards,
            "parsed_share": round(len(parsed) / len(cards), 3) if cards else None,
            "grounded_share": round(sum(c["grounded"] for c in parsed) / total, 3) if total else None}


def _event(eid: str, side: dict[str, Any]) -> Any:
    from radar.model import Event
    return Event(event_id=eid, domain=side["domain"], title=side["headlines"][0], first_seen=side["first_seen"],
                 last_updated=side["first_seen"], item_ids=[], keys=[], entities=list(side.get("entities") or []),
                 chains=list(side.get("chains") or []), cves=list(side.get("cves") or []),
                 amount_usd_latest=side.get("amount_usd"))


def judging_public(model: str) -> dict[str, Any]:
    """The judging tier on the shipped hand-labelled pairs (tests/fixtures/judge_public): precision / recall of
    "same", the same measures judge_eval reports on the larger corpus."""
    from radar import cluster_judge as CJ
    rows = []
    for p in json.loads(PAIRS.read_text("utf-8"))["pairs"]:
        a, b = _event(f"{p['id']}-a", p["a"]), _event(f"{p['id']}-b", p["b"])
        v = CJ.judge(a, b, model=model, ha=p["a"]["headlines"], hb=p["b"]["headlines"])
        rows.append({"id": p["id"], "truth": p["truth"], "verdict": v["verdict"], "by": v["by"], "why": v["why"]})
    said = [r for r in rows if r["verdict"] == "same"]
    truly = [r for r in rows if r["truth"] == "same"]
    tp = sum(r["truth"] == "same" for r in said)
    return {"model": model, "on": "shipped hand-labelled pairs", "labelled": len(rows),
            "same_precision": round(tp / len(said), 3) if said else None,
            "same_recall": round(tp / len(truly), 3) if truly else None,
            "errors": sum(r["by"] == "error" for r in rows),
            "wrong_same": [r["id"] for r in said if r["truth"] != "same"], "pairs": rows}


def judging(pairs: int, model: str) -> dict[str, Any]:
    je = _load("judge_eval")
    je.main(["--max-pairs", str(pairs), "--model", model])
    j = json.loads(je.OUT.read_text("utf-8"))["all"]   # --model = the judging tier ⇒ judge_eval writes its default OUT
    return {"model": model, **{k: j[k] for k in ("labelled", "same_precision", "same_recall", "would_merge",
                                                 "would_merge_precision")}}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--cards", type=int, default=5, help="analysis cards to write (writing tier)")
    ap.add_argument("--pairs", type=int, default=60, help="candidate pairs to judge (judging tier)")
    args = ap.parse_args(argv)
    try:
        from radar import llm
    except ValueError as e:      # a setting that cannot run (a bad Bedrock model id)
        print(f"settings: {e}", file=sys.stderr)
        return 2
    from radar.limits import Limits
    print(f"writing tier: {llm.MODEL_BRIEF}\njudging tier: {llm.MODEL_FAST}")
    reach = llm.model_check()
    report: dict[str, Any] = {"reach": reach}
    missed = [f"reach: {t['tier']} {t['model']}: {t['error']}" for t in reach["tiers"] if not t["ok"]]
    if not missed:
        w = report["writing"] = writing(args.cards)
        if (w["parsed_share"] or 0) < Limits.TRIAL_CARDS_PARSED_MIN:
            missed.append(f"writing: {w['parsed_share']} of cards parsed (bar {Limits.TRIAL_CARDS_PARSED_MIN})")
        if (w["grounded_share"] or 0) < Limits.TRIAL_SENTENCES_GROUNDED_MIN:
            missed.append(f"writing: {w['grounded_share']} of sentences grounded (bar {Limits.TRIAL_SENTENCES_GROUNDED_MIN})")
        if CORPUS.exists() and (ROOT / "scripts" / "judge_eval.py").exists():
            report["judging"] = judging(args.pairs, llm.MODEL_FAST)
        elif PAIRS.exists():      # the public sample: the hand-labelled pairs it ships
            report["judging"] = judging_public(llm.MODEL_FAST)
        else:
            # said, never counted as a pass: the judging tier was not measured in this build
            report["judging"] = {"model": llm.MODEL_FAST, "not_measured": "no labelled pairs in this build; the "
                                 "deploy gate still checks that the tier answers"}
        j = report["judging"]
        if "not_measured" not in j:
            if j["same_precision"] is None or j["same_precision"] < Limits.TRIAL_SAME_PRECISION_MIN:
                missed.append(f"judging: same precision {j['same_precision']} (bar {Limits.TRIAL_SAME_PRECISION_MIN})")
            if j.get("errors"):
                missed.append(f"judging: {j['errors']} call(s) failed")
    report["missed"] = missed
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=1), "utf-8")
    w, j = report.get("writing") or {}, report.get("judging") or {}
    judged = (f"same precision {j.get('same_precision')} (recall {j.get('same_recall')})" if "not_measured" not in j
              else f"judging NOT MEASURED: {j['not_measured']}")
    print(f"reach {'ok' if reach['ok'] else 'FAILED'} · cards parsed {w.get('parsed_share')} · sentences grounded "
          f"{w.get('grounded_share')} ({w.get('on')}) · {judged}")
    for m in missed:
        print(f"  ✗ {m}")
    print(f"{'every bar reached' if not missed else f'{len(missed)} bar(s) missed'} → {OUT.relative_to(ROOT)}")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
