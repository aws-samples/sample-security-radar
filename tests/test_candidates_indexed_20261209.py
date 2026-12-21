"""v1.6.53: vuln / incident candidate pairs visit only neighbours sharing an entity or a distinct title word.
The plain sweep made 27.8 M neighbour visits on the live 20,190-event window (24.5 M vuln-vuln) for 647 vuln /
incident pairs — the largest CPU step of every Analyze run (live 2026-12-09)."""
from datetime import UTC, datetime, timedelta

from radar import cluster_judge
from radar.model import Event


def _ev(i: int, title: str, at: datetime, entities: list[str] | None = None, domain: str = "vuln") -> Event:
    return Event(event_id=f"ev_{i}", domain=domain, title=title, first_seen=at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 last_updated="2026-12-09T00:00:00Z", item_ids=[], keys=[f"k:{i}"], entities=entities or [],
                 cves=[], severity="P1")


def test_unrelated_vuln_events_in_one_hour_are_not_visited_pairwise(monkeypatch):
    t0 = datetime(2026, 12, 9, tzinfo=UTC)
    # 400 vuln events in one hour, each naming its own product: no pair can be a candidate
    evs = [_ev(i, f"Product{i:04d}x remote code execution", t0 + timedelta(seconds=i)) for i in range(400)]
    evs += [_ev(900, "Fortinet FortiWeb zero-day exploited", t0, ["Fortinet"]),
            _ev(901, "Fortinet patches FortiWeb flaw", t0 + timedelta(minutes=5), ["Fortinet"])]
    visits = {"n": 0}
    real = cluster_judge._near

    def counted(rows, win, indexed):
        for jk in real(rows, win, indexed):
            visits["n"] += 1
            yield jk
    monkeypatch.setattr(cluster_judge, "_near", counted)
    got = [(a.event_id, b.event_id) for a, b in cluster_judge.candidates(evs)]
    assert got == [("ev_900", "ev_901")]
    assert visits["n"] < 50, f"{visits['n']} neighbour visits (the plain sweep: {402 * 401 // 2})"


def test_a_shared_entity_exactly_at_the_window_edge_is_still_a_candidate():
    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    edge = t0 + timedelta(hours=cluster_judge.WINDOW_H)
    evs = [_ev(1, "Ivanti EPMM exploited", t0, ["Ivanti"]), _ev(2, "Ivanti EPMM advisory", edge, ["Ivanti"]),
           _ev(3, "Ivanti EPMM again", edge + timedelta(seconds=1), ["Ivanti"])]
    got = {(a.event_id, b.event_id) for a, b in cluster_judge.candidates(evs)}
    assert ("ev_1", "ev_2") in got            # ≤ WINDOW_H apart, as the all-pairs loop decided
    assert ("ev_1", "ev_3") not in got        # one second past the window
    assert ("ev_2", "ev_3") in got
