"""Integration v1.6.75, the dead-feed probes run from the cloud on 12-21 (the six feeds of the source-health branch):
bitcoinmagazine moved (its old /.rss/full/ redirects to http://, refused; https://bitcoinmagazine.com/feed answers 200 with
10 items); doonsec is gone (404 from the origin, the relay and the cloud) — retired the way the registry retires a source:
kept and visible as disabled, never fetched, its host no longer one the relay fetches. The other four stay as they are."""
from __future__ import annotations

from radar import publish, relay
from radar.registry import BY_ID, RETIRED_FEEDS


def test_bitcoinmagazine_is_read_from_its_https_feed():
    assert BY_ID["bitcoinmagazine"].url == "https://bitcoinmagazine.com/feed" and BY_ID["bitcoinmagazine"].enabled


def test_doonsec_is_retired_with_its_date_and_reason_and_the_relay_refuses_its_host():
    s = BY_ID["doonsec"]
    assert not s.enabled and s.notes.startswith("retired 2026-12-21") and "404" in s.notes
    assert "doonsec" in RETIRED_FEEDS          # 12-22: three more (tests/test_feed_probes_20261222.py)
    relay.allowed_hosts.cache_clear()
    assert relay.fetch_one(s.url)["error"] == "relay_refused"
    # a retired source is shown as disabled, never as dead or failing
    st = {"last_run": "2026-12-21T09:00:00Z", "last_success": "2026-12-02T15:04:22Z", "consecutive_failures": 79,
          "last_error": "http_error: 404"}
    assert publish._status(st, s.enabled) == "disabled"
