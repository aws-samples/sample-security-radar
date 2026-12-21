"""A web3 report's free-text keys come from the text it keeps, as a repair re-keys it (12-08 recluster-plan §7.1)."""
from datetime import UTC, datetime

from radar import pipeline
from radar.limits import Limits
from radar.model import RawItem
from radar.registry import BY_ID


def test_a_name_past_the_kept_text_is_no_key():
    body = "Hackers drained $3.4M from the K3 Capital sBOLD vault. " + "x " * Limits.ITEM_TEXT_MAX + " Zyntrax Protocol"
    raw = RawItem(source_id="panews", url="https://panewslab.com/a/1", title="K3 Capital sBOLD vault drained for $3.4M",
                  text=body, published_at=datetime(2026, 12, 1, tzinfo=UTC))
    it = pipeline.normalize(raw, BY_ID["panews"], datetime(2026, 12, 1, tzinfo=UTC))
    assert it.domain == "web3"
    assert "tok:zyntrax" not in it.keys
    assert any(k.startswith("tok:") for k in it.keys)      # the kept text still keys it
