"""llm.model_check: one real call per tier from the deployed station; the deploy gate (verify.sh) fails on any not-ok.

12-14: Bedrock's control plane reported OpenAI models AVAILABLE / AUTHORIZED while every call from a Hong Kong caller
was refused — a model's availability is known only from a call made where the station runs.
"""
from radar import handlers, llm


def _call(answers):
    def call(prompt, model, max_tokens):
        assert prompt == llm.CHECK_PROMPT and max_tokens == 200
        status, text, err = answers[model]
        return llm.LlmResult(status, text, {}, model, 0.1, err)
    return call


def test_both_tiers_answer():
    r = llm.model_check(call=_call({llm.MODEL_BRIEF: ("ok", '{"ok": true}', None),
                                    llm.MODEL_FAST: ("ok", '```json\n{"ok": true}\n```', None)}))
    assert r["ok"] is True and [t["tier"] for t in r["tiers"]] == ["brief", "fast"]
    assert all(t["error"] is None for t in r["tiers"])


def test_a_refused_model_fails_with_bedrocks_own_error():
    geo = "ValidationException: Access to OpenAI models is not allowed from unsupported countries"
    r = llm.model_check(call=_call({llm.MODEL_BRIEF: ("ok", '{"ok": true}', None),
                                    llm.MODEL_FAST: ("error", "", geo)}))
    assert r["ok"] is False
    fast = r["tiers"][1]
    assert fast == {"tier": "fast", "model": llm.MODEL_FAST, "ok": False, "status": "error", "error": geo}


def test_an_answer_that_is_not_the_json_is_not_ok():
    for text in ("ok", '{"ok": false}', '{"ok": "true"}', ""):
        r = llm.model_check(call=_call({llm.MODEL_BRIEF: ("ok", text, None), llm.MODEL_FAST: ("ok", '{"ok": true}', None)}))
        assert r["ok"] is False and r["tiers"][0]["error"].startswith("unexpected answer"), text


def test_the_analyze_station_routes_model_check_without_touching_the_store(monkeypatch):
    monkeypatch.setattr(handlers, "_store", None)     # no table: the check must not need one (the station would raise)
    monkeypatch.setattr(llm, "model_check", lambda: {"ok": True, "tiers": []})
    assert handlers.analyze_events({"op": "model_check"}) == {"ok": True, "tiers": []}
