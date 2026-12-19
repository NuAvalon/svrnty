"""Mutual-trust beacon: the per-address limit forgets. An address and the exact times of its calls leave memory within a minute of no longer counting,
also when nobody else comes, and never before. Run from infra/svrnty:
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q test_beacon_forget.py"""
import threading

import pytest

import beacon_centurion as bc
import beacon_routes

NOW = 2900 * 604800 + 5
V4, V6 = "198.51.100.7", "2001:db8:77:1::5"


@pytest.fixture
def made(tmp_path):
    t = {"now": float(NOW)}
    c = bc.Centurion(str(tmp_path / "s.db"), verifier=lambda raw, now: {"ok": False}, clock=lambda: t["now"], ip_per_minute=2)
    return c, t


class Stop(Exception):
    """Ends forget_loop from its sleep: the loop only catches what the clean-up raises."""


def run_loop(c, t, rounds):
    left = [rounds]

    def sleep(s):
        if left[0] == 0:
            raise Stop
        left[0] -= 1
        t["now"] += s
    with pytest.raises(Stop):
        bc.forget_loop(c, sleep=sleep)


def test_one_visit_then_silence_is_forgotten(made):
    c, t = made
    c._rate_ok(V4, t["now"]); c._rate_ok(V6, t["now"])
    assert len(c._ip_hits) == 2, "control: both are there"
    run_loop(c, t, 1)
    assert c._ip_hits == {}


def test_control_without_the_loop_it_stays(made):
    c, t = made
    c._rate_ok(V4, t["now"])
    t["now"] += 30 * 86400
    c._rate_ok("203.0.113.9", t["now"])
    assert V4 in c._ip_hits


def test_it_never_reopens_the_limit_and_drops_to_the_second(made):
    c, t = made
    start = t["now"]
    assert c._rate_ok(V4, start) and c._rate_ok(V4, start + 30)
    t["now"] = start + 59.9
    c.forget_expired_hits()
    assert not c._rate_ok(V4, t["now"]), "both calls still count"
    t["now"] = start + 60
    c.forget_expired_hits()
    assert c._ip_hits[V4] == [start + 30], "only the time that is over goes"
    assert c._rate_ok(V4, t["now"]) and not c._rate_ok(V4, t["now"])
    t["now"] = start + 120
    c.forget_expired_hits()
    assert c._ip_hits == {}


def test_a_failing_clean_up_is_tried_again_and_names_no_address(made, capsys):
    c, t = made
    c._rate_ok(V4, t["now"])
    real, calls = c.forget_expired_hits, []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError(f"no list for {V4}")
        real()
    c.forget_expired_hits = flaky
    run_loop(c, t, 2)
    out = capsys.readouterr().out
    assert len(calls) == 2 and c._ip_hits == {}
    assert out.count("will try again") == 1 and V4 not in out


def test_it_waits_for_the_lock_of_the_limit(made):
    c, t = made
    c._rate_ok(V4, t["now"])
    t["now"] += 60
    with c._lock:
        th = threading.Thread(target=c.forget_expired_hits, daemon=True)
        th.start()
        th.join(0.2)
        assert th.is_alive() and V4 in c._ip_hits
    th.join(5)
    assert c._ip_hits == {}


@pytest.mark.parametrize("retention", [None, "86400"])
def test_the_mounted_beacon_starts_it_once_as_a_daemon_whatever_the_retention_toggle_says(monkeypatch, tmp_path, retention):
    from fastapi import FastAPI
    started = []

    class Thread:
        def __init__(self, *, target, args, name, daemon):
            self.what = (target, name, daemon)

        def start(self):
            started.append(self.what)
    monkeypatch.setattr(beacon_routes.threading, "Thread", Thread)
    vkey = tmp_path / "vkey.json"
    vkey.write_text("{}")
    monkeypatch.setenv("BEACON_CENTURION", "1")
    monkeypatch.setenv("BEACON_VKEY_PATH", str(vkey))
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    monkeypatch.delenv(bc.RETENTION_ENV, raising=False)
    if retention:
        monkeypatch.setenv(bc.RETENTION_ENV, retention)
    monkeypatch.setattr(beacon_routes, "_vkey_kind", lambda sha: "rehearsal")
    monkeypatch.setattr(beacon_routes, "_verifiers_load", lambda *a: True)
    ok = beacon_routes.mount(FastAPI(), tmp_path, "full", lambda r: V4, make_centurion=lambda db, vk, n: bc.Centurion(db, vkey_path=vk, node=n))
    assert ok is not None, "control: it mounted"
    assert [s for s in started if s[0] is bc.forget_loop] == [(bc.forget_loop, "beacon-forget", True)]
    assert len(started) == (2 if retention else 1)
    started.clear()
    assert beacon_routes.mount(FastAPI(), tmp_path, "relay", lambda r: V4) is None and started == []
