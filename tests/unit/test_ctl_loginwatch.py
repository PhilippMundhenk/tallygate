"""control/app/loginwatch.py (#289): one notice 3 days before the Claude login ends and one when it has ended,
each once per end date, remembered across restarts; and how the notice is sent."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "control"))

from app import loginwatch

NOW = 1_800_000_000.0
DAY = 86400
ENDS = NOW + 2 * DAY


def status(state, ends=ENDS):
    return {"claude_login_state": state, "claude_login_ends": ends}


def test_text_has_the_date_and_the_link_to_setup_when_there_is_one():
    ev = {"kind": "ending", "ends": 1_799_999_999}
    assert loginwatch.login_text(ev, "https://tg.example/") == (
        "Claude login ends on 2027-01-15 07:59 UTC. Log in again: https://tg.example/#setup"
    )
    assert loginwatch.login_text(ev) == "Claude login ends on 2027-01-15 07:59 UTC."
    assert loginwatch.login_text({"kind": "expired", "ends": 1_799_999_999}).startswith("Claude login ended on ")
    assert "an unknown date" in loginwatch.login_text({"kind": "ending", "ends": "<b>x</b>"})  # nothing from the agent


def test_nothing_is_due_while_the_login_is_fine_or_unclear(tmp_path):
    w = loginwatch.LoginWatch(tmp_path / "n.json")
    for st in (
        status("ok", NOW + 20 * DAY),
        status("ending", NOW + 5 * DAY),  # ending, but not yet within 3 days
        status("unknown", None),
        status("missing", None),
        status("expired", None),
        status("expired", True),
        status("expired", "2027"),
        {},
    ):
        assert w.due(st, NOW) is None, st
    assert not (tmp_path / "n.json").exists()


def test_the_ending_and_the_expired_notice_go_out_once_each(tmp_path):
    w = loginwatch.LoginWatch(tmp_path / "n.json")
    assert w.due(status("ending"), NOW) == {"type": "claude_login", "kind": "ending", "ends": ENDS}
    assert w.due(status("ending"), NOW + 3600) is None  # once per end date
    assert w.due(status("ending"), NOW + DAY) is None
    later = ENDS + 60
    assert w.due(status("expired"), later) == {"type": "claude_login", "kind": "expired", "ends": ENDS}
    assert w.due(status("expired"), later + 900) is None


def test_a_login_that_is_first_seen_expired_sends_only_the_expired_notice(tmp_path):
    w = loginwatch.LoginWatch(tmp_path / "n.json")
    assert w.due(status("expired", NOW - DAY), NOW)["kind"] == "expired"


def test_it_survives_a_restart_and_a_new_login_arms_it_again(tmp_path):
    path = tmp_path / "n.json"
    assert loginwatch.LoginWatch(path).due(status("ending"), NOW)
    again = loginwatch.LoginWatch(path)  # control was restarted
    assert again.due(status("ending"), NOW + 600) is None
    new_login = NOW + 28 * DAY  # a new login: a new end date, 28 days later
    assert again.due(status("ending", new_login), new_login - DAY)["ends"] == new_login
    assert again.due(status("expired", new_login), new_login + 1)["kind"] == "expired"


def test_an_agent_that_changes_the_date_every_time_cannot_flood(tmp_path):
    w = loginwatch.LoginWatch(tmp_path / "n.json")
    assert w.due(status("ending", NOW + 100), NOW)
    assert w.due(status("ending", NOW + 101), NOW + 900) is None  # held back: less than 6 h since the last
    assert w.due(status("ending", NOW + 102), NOW + loginwatch.MIN_GAP + 1)


def test_a_damaged_notice_file_is_ignored(tmp_path):
    path = tmp_path / "n.json"
    for raw in (
        "{",
        "[1]",
        json.dumps({"ending": "x", "expired": {"ends": "y", "at": 1}, "other": {"ends": 1, "at": 1}}),
    ):
        path.write_text(raw)
        assert loginwatch.LoginWatch(path).sent == {}
    path.write_text(json.dumps({"ending": {"ends": ENDS, "at": NOW, "extra": 1}}))
    assert loginwatch.LoginWatch(path).sent == {"ending": {"ends": ENDS, "at": NOW}}
    assert loginwatch.LoginWatch(tmp_path / "missing.json").sent == {}


def test_an_unwritable_data_volume_does_not_stop_the_notice(tmp_path, caplog):
    w = loginwatch.LoginWatch(tmp_path / "no" / "such" / "dir" / "n.json")
    assert w.due(status("ending"), NOW)["kind"] == "ending"  # sent, and remembered in memory for this run
    assert "could not remember" in caplog.text
    assert w.due(status("ending"), NOW + 1) is None
