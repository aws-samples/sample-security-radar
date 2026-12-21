"""Live 12-13: AWS CheckCapacity rejected a whole rule pack — one query-traversal rule matched the query argument
`__kubio-site-edit-iframe-classic-template` (41 characters). The API allows 30 (its reference says 64). Such a rule is
now refused offline as a constraint, listed in `rejected` with why, and the rest of the pack stays checkable."""
import pytest

from radar import wafmatch
from radar.limits import Limits


def _stmt(name: str) -> dict:
    return {"ByteMatchStatement": {"SearchString": "../", "PositionalConstraint": "CONTAINS",
                                   "FieldToMatch": {"SingleQueryArgument": {"Name": name}},
                                   "TextTransformations": [{"Priority": 0, "Type": "URL_DECODE"}]}}


def test_a_query_argument_name_over_the_aws_limit_is_refused():
    name = "__kubio-site-edit-iframe-classic-template"
    with pytest.raises(ValueError, match="41 characters, AWS allows 30"):
        wafmatch.match(_stmt(name), wafmatch.Request(uri=f"/?{name}=../x"))


def test_a_name_at_the_limit_is_matched():
    name = "a" * Limits.WAF_QUERY_ARG_NAME_MAX
    assert wafmatch.match(_stmt(name), wafmatch.Request(uri=f"/?{name}=../x")) is True
