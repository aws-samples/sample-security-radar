"""Analysis quality, live sweep 2026-12-21: 57 of 258 briefs in 7 days were "partial", all for ungrounded_number, the
card's reason None. Re-graded from the stored cards and their reports: 54 of the 57 carried only numbers that ARE in the
cited reports, written otherwise — 「90 亿美元」 for "USD 9 billion", the loss the code stated in the prompt, a CVE the
prompt listed, a date that is the report's published_at, 「8.2 系列」 for "8.2.37", "8.3.38,8.4" read as one number.
The grader must ground those and stay strict on the rest; a partial card must say which number and why; and a brief
written before a merge / repair move is rewritten. Fixture = real stored sentences and their cited reports (cut to
ITEM_TEXT_MAX, as the model saw them)."""
import json
from pathlib import Path

import pytest

from radar import analyst
from radar.limits import Limits
from radar.llm import LlmResult
from radar.model import Event

CARDS = {c["event"][-6:]: c for c in json.loads(
    (Path(__file__).parent / "fixtures" / "analysis" / "partial_cards_20261221.json").read_text())}
GROUNDED_NOW = ["9fb33b", "8cf042", "bc6e4f", "68d9ef", "c36d52", "57c0a9", "f1995a", "603fe4", "0a0522", "c80757"]


def _card(key):
    c = CARDS[key]
    return analyst.validate({c["section"]: [c["sentence"]]}, c["evidence"], c["facts"]), c


@pytest.mark.parametrize("key", GROUNDED_NOW)
def test_a_live_partial_sentence_whose_numbers_are_in_its_reports_is_grounded(key):
    a, c = _card(key)
    s = a[c["section"]][0]
    assert c["stored_grounded"] is False                 # what the page showed on 12-21
    assert s["grounded"], s
    assert a["status"] == "ok" and a["reason"] is None


def test_a_number_held_only_by_a_report_the_sentence_does_not_cite_stays_ungrounded_and_says_so():
    a, _ = _card("4fe480")                               # EVAA: 79.6 万 USDT is in a report the sentence does not cite
    s = a["impact"][0]
    assert not s["grounded"] and s["issues"] == ["ungrounded_number"]
    assert set(s) == {"text", "cite", "grounded", "issues"}                     # the published Sentence shape
    assert a["status"] == "partial"
    assert a["reason"] == "ungrounded_number: impact 79.6万 uncited_item; impact 49.4万 uncited_item"


def test_a_number_no_report_holds_is_named_absent():
    a, _ = _card("0b83a7")                               # the advisory id is in no report of the event (its text was updated)
    assert a["reason"] == "ungrounded_number: actions 0015 absent"


def test_a_citation_fault_is_named_with_its_section():
    ev = [{"item_id": "a", "title": "", "text": "x", "published_at": ""}]
    a = analyst.validate({"what": [{"text": "无引用", "cite": []}], "impact": [{"text": "错引", "cite": ["zz"]}]}, ev)
    assert a["reason"] == "no_citation: what no_citation; impact unknown_citation"
    assert analyst.validate({}, ev)["reason"] == "empty"


def _g(text, src, facts=None, stamp=""):
    ev = [{"item_id": "a", "title": "", "text": src, "published_at": stamp}]
    return analyst.validate({"what": [{"text": text, "cite": ["a"]}]}, ev, facts)["what"][0]["grounded"]


def test_a_chinese_scaled_amount_is_grounded_by_an_equal_value_only():
    assert _g("被盗约 90 亿美元", "Hackers stole nearly USD 9 billion")
    assert _g("损失约 380 万美元", "Restored after $3.8M exploit")
    assert _g("约 1.16 亿美元", "about A$180 million (US$116 million)")
    assert not _g("被盗约 91 亿美元", "Hackers stole nearly USD 9 billion")       # a different value
    assert not _g("被盗约 90 亿美元", "Hackers stole $8.97 billion in 90 days")   # a bare "90" is not 9 billion
    assert not _g("约 380 万美元", "the $3.8 billion exploit")                     # scale matters


def test_a_large_plain_number_matches_its_value_but_a_small_one_only_as_written():
    assert _g("约为 404,500 美元", "losses at about $404.5K")
    assert _g("约 17,000 枚", "累计免费套取约17,000枚XBT")                         # comma before a CJK character
    assert not _g("约占流通量 5.0%", "about 5 percent")


def test_the_facts_stated_in_the_prompt_ground_only_themselves():
    facts = {"amount": 400000.0, "cves": ["CVE-2026-15415"]}
    assert _g("损失约为 40 万美元", "drained 351,024 USDC", facts)
    assert not _g("损失约为 50 万美元", "drained 351,024 USDC", facts)
    assert _g("CVE-2026-15415 细节不明", "an unrelated bulletin", facts)
    assert not _g("CVE-2026-15416 细节不明", "an unrelated bulletin", facts)       # a CVE the prompt did not list


def test_a_date_is_grounded_as_a_whole_date_by_the_text_or_the_reports_published_at():
    assert _g("条目发布于 2026-07-14", "SharePoint flaw", stamp="2026-07-14T00:00:00Z")
    assert _g("发布时间为 2026-11-19T03:26:43Z", "PoC", stamp="2026-11-19T03:26:43Z")
    assert _g("2026 年 10 月 17 日", "attempts dating back to October 17, 2026")
    assert not _g("条目发布于 2026-07-15", "SharePoint flaw", stamp="2026-07-14T00:00:00Z")
    assert not _g("发布时间为 2026-11-19T03:26:44Z", "PoC", stamp="2026-11-19T03:26:43Z")
    assert not _g("2029 年 12 月 17 日", "released on Dec 17")                     # the year is not the source's
    assert not _g("14 月 16 日披露", "PoC", stamp="2026-11-16T14:16:00Z")         # a stamp lends no loose numbers


def test_a_month_without_a_day_is_still_grounded_by_the_month_name():
    """Only _normalise's month numbers ground these (12-21 re-grade: 25 live sentences, e.g. 「该活动始于 2026 年 10 月」);
    the whole-date path needs a day. The criterion for mutations.txt M25 once a day-less date is the only case left."""
    assert _g("该活动始于 2026 年 10 月", "the campaign began in October 2026")
    assert not _g("该活动始于 2026 年 11 月", "the campaign began in October 2026")


def test_a_version_line_is_grounded_by_a_version_of_that_line_only():
    assert _g("8.2 系列升至 8.2.37", "PHP versions before 8.2.37")
    assert _g("使用 10.x 的用户", "fixed in 10.2.2")
    assert not _g("8.7 系列升至 8.2.37", "PHP versions before 8.2.37")
    assert not _g("升级到 8.2", "PHP versions before 8.2.37")                      # not a line: a version that is not there
    assert _g("8.3 升至 8.3.38,8.4 升至 8.4.29", "8.3.* before 8.3.38, 8.4.* before 8.4.29")
    assert _g("27.0.0-alpha.0.3.0 及以下", "Node.js <= 27.0.0-alpha.0.3.0")
    assert not _g("补丁 1.5 MB", "the patch is 11.5 MB")                          # R1.8 still holds


def test_analyze_stores_the_reason():
    c = CARDS["4fe480"]
    text = json.dumps({"impact": [c["sentence"]]}, ensure_ascii=False)
    a = analyst.analyze(c["evidence"], "2026-12-21T00:00:00Z", call=lambda p, m, t: LlmResult("ok", text, {}, "m", 1.0),
                        facts=c["facts"])
    assert a["status"] == "partial" and a["reason"].startswith("ungrounded_number: impact 79.6万 uncited_item")


def test_the_reason_is_bounded():
    ev = [{"item_id": "a", "title": "", "text": "nothing", "published_at": ""}]
    raw = {"what": [{"text": " ".join(f"{n}0 个" for n in range(1, 30)), "cite": ["a"]}]}
    reason = analyst.validate(raw, ev)["reason"]
    assert reason.count(" absent") == Limits.BRIEF_UNGROUNDED_KEPT and reason.endswith(f"; +{29 - Limits.BRIEF_UNGROUNDED_KEPT} more")


def test_regrade_brings_a_stored_card_up_to_date_without_a_model_call():
    c = CARDS["9fb33b"]
    stored = {"generated_at": "2026-12-14T16:00:00Z", "model": "m", "status": "partial", "reason": None,
              "facts": c["facts"], c["section"]: [{**c["sentence"], "grounded": False, "issues": ["ungrounded_number"]}]}
    full = [dict(e, text=e["text"] + " x" * 2000) for e in c["evidence"]]          # cut to ITEM_TEXT_MAX by regrade
    out = analyst.regrade(stored, full)
    assert out["status"] == "ok" and out[c["section"]][0]["grounded"] and out["reason"] is None
    assert out["generated_at"] == stored["generated_at"] and out["facts"] == c["facts"]
    assert analyst.regrade(out, full) == out                                       # current: nothing to write
    # the model saw each report cut to ITEM_TEXT_MAX: a figure past the cut grounds nothing
    late = [dict(e, text=e["text"].ljust(analyst.ITEM_TEXT_MAX) + " USD 9.1 billion") for e in c["evidence"]]
    fake = {**stored, c["section"]: [{"text": "被盗约 91 亿美元", "cite": c["sentence"]["cite"]}]}
    assert analyst.regrade(fake, late)["status"] == "partial"
    failed = {"status": "failed", "reason": "bad_json"}
    assert analyst.regrade(failed, full) is failed


# --- a brief written before a merge / a repair move (12-21: 6 of 84 P0/P1 briefs ≥ 2 days old; Binance bucket repair) ---

def _ev(timeline):
    return Event(event_id="ev_0000000000000001", domain="web3", title="t", first_seen="2026-12-01T00:00:00Z",
                 last_updated="2026-12-21T00:00:00Z", item_ids=["a"], keys=[], severity="P0", timeline=timeline)


def _brief(gen, facts):
    return {"status": "ok", "generated_at": gen, "facts": facts, "bluf": [{"text": "x", "cite": ["a"]}]}


EVID = [{"item_id": "a", "title": "", "text": ""}]


def test_membership_at_is_the_last_merge_or_repair_only():
    tl = [{"at": "2026-12-20T01:00:00Z", "kind": "merged"}, {"at": "2026-12-20T02:00:00Z", "kind": "repaired"},
          {"at": "2026-12-20T03:00:00Z", "kind": "item_added"}, {"at": "2026-12-20T04:00:00Z", "kind": "severity_change"}]
    assert analyst.membership_at(_ev(tl)) == "2026-12-20T02:00:00Z"
    assert analyst.membership_at(_ev([])) is None
    assert "membership_at" not in analyst.facts_of(_ev([]))                        # stored facts unchanged when never moved
    assert analyst.facts_of(_ev(tl))["membership_at"] == "2026-12-20T02:00:00Z"


def test_a_merge_after_the_brief_rewrites_it_after_the_cooldown():
    ev = _ev([{"at": "2026-12-20T02:00:00Z", "kind": "merged"}])
    facts = analyst.facts_of(ev)
    old = {k: v for k, v in facts.items() if k != "membership_at"}                # stored before this rule
    brief = _brief("2026-12-19T00:00:00Z", old)
    assert analyst.needs_rewrite(brief, EVID, facts, "2026-12-21T00:00:00Z") == "membership"
    assert analyst.needs_rewrite(_brief("2026-12-20T00:00:00Z", old), EVID, facts, "2026-12-20T03:00:00Z") is None
    # the Binance bucket 12-21: merged 08:35:27, brief written 08:35:53 — written with the merged reports, kept
    after = _brief("2026-12-20T02:00:26Z", facts)
    assert analyst.needs_rewrite(after, EVID, facts, "2026-12-21T00:00:00Z") is None


def test_a_brief_from_before_the_rule_with_no_later_merge_is_not_rewritten():
    ev = _ev([{"at": "2026-12-01T00:00:00Z", "kind": "merged"}])
    facts = analyst.facts_of(ev)
    old = {k: v for k, v in facts.items() if k != "membership_at"}
    assert analyst.needs_rewrite(_brief("2026-12-02T00:00:00Z", old), EVID, facts, "2026-12-21T00:00:00Z") is None
    assert analyst.needs_rewrite(_brief("2026-12-02T00:00:00Z", old), EVID, analyst.facts_of(_ev([])),
                                 "2026-12-21T00:00:00Z") is None


def test_a_repair_move_out_of_an_event_rewrites_the_survivors_brief():
    from datetime import timedelta

    from test_moves import FETCHED, alpscon
    from test_pipeline_replay import snapshot_raws

    from radar import moves, pipeline
    from radar.store import MemoryStore
    s = MemoryStore()
    pipeline.ingest(snapshot_raws(), s, FETCHED)
    src = alpscon(s)
    moved = next(i for i in src.item_ids if s.items[i]["source_id"] == "defihacklabs")
    kept = next(i for i in src.item_ids if i != moved)
    src.analysis = _brief((FETCHED + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), {})
    src.analysis["bluf"] = [{"text": "x", "cite": [kept]}]                       # cites a report that stays
    s.put_event(src)
    moves.move_item(s, moved, src.event_id, None, FETCHED + timedelta(hours=1))
    after = s.get_event(src.event_id)
    assert after.analysis and after.analysis["bluf"][0]["cite"] == [kept]        # the move kept the old brief
    # the code-decided facts as the move left them: only the membership is new
    after.analysis["facts"] = {k: v for k, v in analyst.facts_of(after).items() if k != "membership_at"}
    evid = [{"item_id": i, "title": "", "text": ""} for i in after.item_ids]
    later = (FETCHED + timedelta(hours=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert analyst.needs_rewrite(after.analysis, evid, analyst.facts_of(after), later) == "membership"
