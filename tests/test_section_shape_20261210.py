"""A section written as ONE sentence object instead of a list (12-10 replay: DeepSeek V3.2 / Kimi K2.5 / Nova 2 Lite on
17 / 38 / 24 of 40 cards) is one sentence, not an empty section — the card, attack path and digest kept nothing."""
from radar import analyst, attack_path, digest

EV = [{"item_id": "it_1", "title": "CVE-2026-1 in libx 2.1", "text": "libx 2.1 is affected; fixed in 2.2"}]


def test_one_object_is_one_sentence_on_the_card():
    out = analyst.validate({"bluf": {"text": "libx 2.1 is affected.", "cite": ["it_1"]},
                            "what": [{"text": "Fixed in 2.2.", "cite": ["it_1"]}]}, EV)
    assert [s["text"] for s in out["bluf"]] == ["libx 2.1 is affected."] and out["status"] == "ok"


def test_one_object_is_one_step_and_one_defence():
    out = attack_path.validate({"entry": {"text": "Upload a crafted archive to libx 2.1.", "cite": ["it_1"]},
                                "defenses": {"text": "Upgrade to 2.2.", "cite": ["it_1"], "stage": "entry",
                                             "horizon": "fix"}}, EV)
    assert len(out["steps"]["entry"]) == 1 and len(out["defenses"]) == 1


def test_one_object_is_one_digest_line(monkeypatch):
    import json
    from datetime import UTC, datetime

    from radar import llm
    row = {"event_id": "ev_1", "title": "libx 2.1 is affected", "severity": "P0"}
    monkeypatch.setattr(digest, "index", lambda evs, now: [row])
    monkeypatch.setattr(digest, "header", lambda rows: {})
    text = json.dumps({digest.SECTIONS[0]: {"text": "libx 2.1 is affected.", "cite": ["ev_1"]}})
    fake = lambda prompt, model, max_tokens: llm.LlmResult("ok", text, {}, model, 0.0, None)
    out = digest.generate([], datetime(2026, 12, 10, tzinfo=UTC), fake)
    assert len(out[digest.SECTIONS[0]]) == 1


def test_junk_is_still_dropped():
    assert analyst.items_of("text") == [] and analyst.items_of([1, {"text": "a"}]) == [{"text": "a"}]
    assert analyst.items_of(None) == []
