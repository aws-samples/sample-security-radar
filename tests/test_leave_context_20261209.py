"""12-09: ev_3920146e28fed33e held 354 reports, 283 of them context-only market news that chained in before the 12-08
own-page fix — today's rules attach them nowhere. The split repair adopted them back into the largest successor, so
their lent keys stayed indexed and the event kept growing (326 → 354). --leave-context leaves them out."""
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from radar import pipeline
from radar.model import Event, RawItem
from radar.registry import BY_ID

ROOT = Path(__file__).resolve().parents[1]
NOW = "2026-12-01T00:00:00Z"
AT = datetime(2026, 12, 9, tzinfo=UTC)


def _script():
    sys.path.insert(0, str(ROOT / "scripts"))
    import recluster_web3
    return recluster_web3


def _item(iid, eventful):
    raw = RawItem(source_id="beincrypto", url=f"https://beincrypto.com/{iid}", title=iid, text="",
                  published_at=datetime(2026, 12, 1, tzinfo=UTC), guid=iid)
    it = pipeline.normalize(raw, BY_ID["beincrypto"], datetime(2026, 12, 1, tzinfo=UTC))
    return replace(it, item_id=iid, eventful=eventful)


def _case():
    by_id = {i.item_id: i for i in (_item("it_core", True), _item("it_ctx", False), _item("it_lost", True))}
    old = Event(event_id="ev_old", domain="web3", title="t", first_seen=NOW, last_updated=NOW,
                item_ids=list(by_id), keys=[])
    new = {"ev_new": Event(event_id="ev_new", domain="web3", title="t", first_seen=NOW, last_updated=NOW,
                           item_ids=["it_core"], keys=[])}
    return old, new, by_id


def test_leave_context_keeps_an_unattached_context_report_out_and_still_adopts_an_eventful_one():
    rw = _script()
    old, new, by_id = _case()
    rw.adopt({"ev_old": old}, new, by_id, AT, leave_context=True)
    assert sorted(new["ev_new"].item_ids) == ["it_core", "it_lost"]


def test_by_default_every_orphan_is_adopted():
    rw = _script()
    old, new, by_id = _case()
    rw.adopt({"ev_old": old}, new, by_id, AT)
    assert sorted(new["ev_new"].item_ids) == ["it_core", "it_ctx", "it_lost"]
