"""renormalize --wait-gap (12-08): the read takes 20+ minutes and cycles start every 5, so the write waits for a gap."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _mod():
    spec = importlib.util.spec_from_file_location("renormalize", ROOT / "scripts" / "renormalize.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class _Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_a_gap_that_opens_within_the_budget_is_taken():
    states = iter([True, True, False])
    c = _Clock()
    assert _mod().wait_for_gap(lambda: next(states), 60, poll_s=5, sleep=c.sleep, clock=c) is True
    assert c.t == 10


def test_a_cycle_running_for_the_whole_budget_refuses():
    c = _Clock()
    calls = []

    def always():               # bounded: a wait that ignores its budget fails here instead of hanging the suite
        calls.append(1)
        assert len(calls) < 100, "the wait ignored its budget"
        return True

    assert _mod().wait_for_gap(always, 30, poll_s=5, sleep=c.sleep, clock=c) is False
    assert c.t == 30


def test_budget_zero_checks_once_like_before():
    c = _Clock()
    m = _mod()
    assert m.wait_for_gap(lambda: True, 0, sleep=c.sleep, clock=c) is False
    assert m.wait_for_gap(lambda: False, 0, sleep=c.sleep, clock=c) is True
    assert c.t == 0
