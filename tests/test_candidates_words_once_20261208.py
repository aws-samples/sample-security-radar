"""distinct_words runs once per event, not once per pair (live 2026-12-08: 15.4 M calls on the 17,145-event window —
33 s of the 33 s candidates() took locally, the silent ~4 min at the end of every full Analyze run; the old 15-min
verify wait ran out on a cycle that then succeeded). Counted in calls, not seconds: CI runners differ."""
from radar import cluster_judge
from radar.model import Event


def test_distinct_words_is_computed_once_per_event():
    evs = [Event(event_id=f"ev_{i}", domain="vuln", title=f"Exploit for product{i} remote flaw variant{i % 7}",
                 first_seen=f"2026-12-0{1 + i % 2}T{i % 24:02d}:00:00Z", last_updated="2026-12-08T00:00:00Z",
                 item_ids=[], keys=[f"k:{i}"]) for i in range(200)]
    calls = {"n": 0}
    real = cluster_judge.distinct_words

    def counted(title):
        calls["n"] += 1
        return real(title)
    cluster_judge.distinct_words = counted
    try:
        cluster_judge.candidates(evs)
    finally:
        cluster_judge.distinct_words = real
    assert 0 < calls["n"] <= len(evs), calls["n"]
