"""analyst._parse: a sentence that quotes a phrase with bare ASCII quotes no longer loses the whole card (12-11)."""
from __future__ import annotations

import json

from radar import analyst

# shape of the 12-11 Sonnet 4.6 replay failure (also 6 live Sonnet 5.5 bad_json in 14 days)
BROKEN = '''```json
{"bluf": [{"text": "已遭在野利用。", "cite": ["it_a"]}],
 "exploitation": [
  {"text": "各方来源对"已被利用"的判断一致，未发现相互矛盾的说法。",
   "cite": ["it_a", "it_b"]}],
 "unknowns": [{"cite": ["it_b"], "text": "攻击者归因未"披露"。"}]}
```'''


def test_inner_ascii_quotes_are_repaired() -> None:
    d = analyst._parse(BROKEN)
    assert d is not None
    assert d["exploitation"][0]["text"] == '各方来源对"已被利用"的判断一致，未发现相互矛盾的说法。'
    assert d["exploitation"][0]["cite"] == ["it_a", "it_b"]
    assert d["unknowns"][0]["text"] == '攻击者归因未"披露"。'      # text as the last key of its object
    assert d["bluf"][0]["text"] == "已遭在野利用。"


def test_valid_json_is_untouched() -> None:
    ok = {"bluf": [{"text": 'already \\"escaped\\" fine', "cite": ["x"]}], "defenses": [{"text": "a", "horizon": "fix"}]}
    assert analyst._parse(json.dumps(ok)) == ok


def test_repair_does_not_cross_into_the_next_key() -> None:
    # a step whose text is followed by another key than cite keeps that key
    s = '{"entry": [{"text": "经由"管理端口"进入", "horizon": "block", "cite": ["x"]}]}'
    d = analyst._parse(s)
    assert d == {"entry": [{"text": '经由"管理端口"进入', "horizon": "block", "cite": ["x"]}]}


def test_unrepairable_is_still_none() -> None:
    assert analyst._parse('{"bluf": [{"text": "x", "cite": [}') is None
    assert analyst._parse("no json here") is None
