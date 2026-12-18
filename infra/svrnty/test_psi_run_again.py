"""PSI sessions: the same two people can run an exchange again, and a newer run replaces only the run it supersedes.

psi_sessions holds at most one row per (initiator, responder, status), and a finished run keeps its row: the 24 h cooldown
reads it. So when the next run of the same pair reaches a status an older row still has, the older row has to make way.
These tests run several exchanges in a row through the real routes and check which rows are left.

Run (from infra/svrnty, with the packages pinned in the Dockerfile plus pytest and httpx installed):
    python -m pytest test_psi_run_again.py -q
"""
import itertools
import json
import sqlite3
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

# Imported first: it points SATELLITE_DATA at a scratch directory before satellite is imported (w is its fixture).
from test_psi_session_parity import response_pub, w  # noqa: F401, I001
import satellite


@pytest.fixture
def p(w):  # noqa: F811
    """The shared world, with C a mutual contact of A and B too, and server errors answered as 500 like a caller sees them."""
    w.client = TestClient(satellite.app, raise_server_exceptions=False)
    for owner, sender in ((w.a, w.c), (w.c, w.a), (w.b, w.c), (w.c, w.b)):
        sql("INSERT INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?,?,?)",
            owner.fp, sender.fp, "2026-11-01T00:00:00+00:00")
    return w


def sql(query: str, *params):
    db = sqlite3.connect(str(satellite.DB_PATH))
    try:
        out = db.execute(query, params).fetchall()
        db.commit()
        return out
    finally:
        db.close()


def rows() -> dict:
    """Every stored session, whole: session id -> all its columns."""
    return {r[0]: r for r in sql("SELECT * FROM psi_sessions")}


def statuses() -> list:
    return sorted(r[0] for r in sql("SELECT status FROM psi_sessions"))


def later(**delta):
    """Let time pass: every stored session becomes that much older."""
    for sid, at in sql("SELECT session_id, created_at FROM psi_sessions"):
        sql("UPDATE psi_sessions SET created_at = ? WHERE session_id = ?",
            (datetime.fromisoformat(at) - timedelta(**delta)).isoformat(), sid)


def start(p, who, to) -> str:
    r = p.initiate(who, to)
    assert r.status_code == 200, r.text
    assert p.session_rows(r.json()["session_id"]) == 1, "a real session was made, not the stand-in answer"
    return r.json()["session_id"]


def run(p, who, to) -> tuple:
    """One whole exchange. Returns its session id and the status codes of the answer and of the result."""
    sid = start(p, who, to)
    return sid, p.respond(to, sid).status_code, p.result(who, sid).status_code


# ── the same pair, again and again ───────────────────────────────────────────────────────────────────────────

def test_four_runs_in_a_row_all_finish_and_only_the_newest_row_is_left(p):
    for n in range(4):
        sid, answered, fetched = run(p, p.b, p.a)
        assert (answered, fetched) == (200, 200), f"run {n + 1}"
        assert {s: r[0] for s, r in rows().items()} == {sid: sid}, f"run {n + 1}: one row, the newest"
        assert statuses() == ["complete"]
        later(days=2)


def test_a_pair_with_a_finished_and_an_unfetched_older_run_recovers_on_its_next_run(p):
    run(p, p.b, p.a)
    later(days=2)
    assert p.respond(p.a, start(p, p.b, p.a)).status_code == 200  # answered, never fetched
    later(days=2)
    assert statuses() == ["complete", "responded"], "the state a failed run used to leave behind"
    sid, answered, fetched = run(p, p.b, p.a)
    assert (answered, fetched) == (200, 200)
    assert list(rows()) == [sid]


def test_the_daily_limit_counts_from_the_newest_run(p):
    run(p, p.b, p.a)
    later(days=2)
    assert run(p, p.b, p.a)[1:] == (200, 200)
    for who, to in ((p.b, p.a), (p.a, p.b)):  # the limit is for the pair, whoever starts
        later(hours=23) if who is p.b else None
        refused = p.initiate(who, to)
        # The text, not only the code: the per-address rate limit answers 429 as well.
        assert refused.status_code == 429 and refused.json()["detail"].startswith("PSI cooldown:"), refused.text
    later(hours=2)
    assert p.initiate(p.b, p.a).status_code == 200


# ── what must not be touched ─────────────────────────────────────────────────────────────────────────────────

def test_the_other_direction_and_other_pairs_keep_their_rows(p):
    first = run(p, p.b, p.a)[0]
    later(days=2)
    others = [run(p, p.b, p.c)[0], run(p, p.c, p.a)[0]]
    later(days=2)
    others.append(run(p, p.a, p.b)[0])
    later(days=2)
    before = rows()
    assert set(before) == {first, *others}
    sid, answered, fetched = run(p, p.b, p.a)
    assert (answered, fetched) == (200, 200)
    after = rows()
    assert set(after) == {sid, *others}, "only the older run of this pair in this direction made way"
    assert all(after[s] == before[s] for s in others)


def test_an_older_answered_run_fetched_before_the_newer_answer_still_works(p):
    old = start(p, p.b, p.a)
    assert p.respond(p.a, old).status_code == 200
    later(days=2)
    new = start(p, p.b, p.a)
    assert p.result(p.b, old).status_code == 200
    assert p.respond(p.a, new).status_code == 200
    assert p.result(p.b, new).status_code == 200
    assert list(rows()) == [new]


def test_an_older_answered_run_not_fetched_by_then_gives_way_to_the_newer_answer(p):
    old = start(p, p.b, p.a)
    assert p.respond(p.a, old).status_code == 200
    later(days=2)
    new = start(p, p.b, p.a)
    assert p.respond(p.a, new).status_code == 200
    assert p.result(p.b, old).status_code == 404, "like any session that is gone"
    assert p.result(p.b, new).status_code == 200
    assert list(rows()) == [new]


class CancelledJustBefore:
    """A connection wrapper: the session is cancelled after the handler looked it up and before it stores the answer."""

    def __init__(self, real, sid):
        self._real, self._sid, self.fired = real, sid, False

    def execute(self, query, params=()):
        if not self.fired and query.lstrip().startswith(("UPDATE", "DELETE")):
            self.fired = True
            sql("DELETE FROM psi_sessions WHERE session_id = ?", self._sid)
        return self._real.execute(query, params)

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_an_answer_that_comes_too_late_removes_nothing(p, monkeypatch):
    old = start(p, p.b, p.a)
    assert p.respond(p.a, old).status_code == 200
    later(days=2)
    late = start(p, p.b, p.a)
    kept = rows()[old]
    seen = []
    real_get_db = satellite.get_db
    monkeypatch.setattr(satellite, "get_db", lambda: seen.append(CancelledJustBefore(real_get_db(), late)) or seen[-1])
    assert p.respond(p.a, late).status_code == 404
    monkeypatch.setattr(satellite, "get_db", real_get_db)
    assert any(c.fired for c in seen), "the session was cancelled at the moment this test is about"
    assert rows() == {old: kept}, "the older answer is still there to be fetched"
    assert p.result(p.b, old).status_code == 200


# ── the replacement itself, on a full table ──────────────────────────────────────────────────────────────────

STATUSES = ("pending", "responded", "complete")


def fill(p) -> dict:
    """Every pair of three people, both directions, in every status. Returns (initiator, responder, status) -> id."""
    ids = {}
    for n, ((i, r), status) in enumerate(itertools.product(itertools.permutations("abc", 2), STATUSES)):
        ids[i, r, status] = sid = f"{n:032x}"
        done = status != "pending"
        sql("INSERT INTO psi_sessions (session_id, initiator, responder, initiator_blinded, responder_blinded, "
            "reblinded_initiator, initiator_response_pub, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            sid, getattr(p, i).fp, getattr(p, r).fp, '["QUJD"]', '["QQ=="]' if done else None,
            '["QQ=="]' if done else None, json.dumps(response_pub()), status, f"2026-11-01T00:00:{n:02d}+00:00")
    return ids


@pytest.mark.parametrize("older_row_present", [True, False])
@pytest.mark.parametrize("was,becomes", [("pending", "responded"), ("responded", "complete")])
@pytest.mark.parametrize("i,r", list(itertools.permutations("abc", 2)))
def test_each_step_removes_the_one_row_it_replaces_and_no_other(p, i, r, was, becomes, older_row_present):
    ids = fill(p)
    target, older = ids[i, r, was], ids[i, r, becomes]
    if not older_row_present:
        sql("DELETE FROM psi_sessions WHERE session_id = ?", older)
    before = rows()
    done = p.respond(getattr(p, r), target) if was == "pending" else p.result(getattr(p, i), target)
    assert done.status_code == 200, done.text
    after = rows()
    assert set(before) - set(after) == ({older} if older_row_present else set())
    assert {s for s in after if after[s] != before[s]} == {target}
    assert sql("SELECT status FROM psi_sessions WHERE session_id = ?", target) == [(becomes,)]


def test_the_table_has_exactly_the_two_unique_rules_the_replacement_relies_on(p):
    """A replacing write removes every row that breaks ANY unique rule, so a third rule would widen what it removes."""
    db = sqlite3.connect(str(satellite.DB_PATH))
    try:
        unique = sorted(tuple(c[2] for c in db.execute(f"PRAGMA index_info('{ix[1]}')"))
                        for ix in db.execute("PRAGMA index_list(psi_sessions)") if ix[2])
        triggers = db.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'psi_sessions'").fetchall()
        tables = [t[0] for t in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        pointing_here = [t for t in tables for fk in db.execute(f"PRAGMA foreign_key_list('{t}')") if fk[2] == "psi_sessions"]
    finally:
        db.close()
    assert unique == [("initiator", "responder", "status"), ("session_id",)]
    assert triggers == [] and pointing_here == []
    assert "psi_sessions" in tables
