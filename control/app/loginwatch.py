"""When to announce that the Claude login ends or has ended (#289).

Claude Code's refresh token has a fixed end date about four weeks after the login. The agent reports it in its
status (claude_login_state / claude_login_ends); control asks for that status on a timer (main.watch_login) and
asks this module whether a notice is due: one 3 days before the end and one when it has ended, each once per
end date. The end date a notice was sent for is kept in the data volume, so a restart does not send it again
and a new login (a new end date) arms both notices again. The status is the agent's claim: a compromised agent
could report a new date every time, so a kind of notice is also held back for MIN_GAP seconds after the last one.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import time
from pathlib import Path

log = logging.getLogger("loginwatch")

NOTIFY_BEFORE = 3 * 86400  # the "ends" notice goes out at the latest this long before the end
MIN_GAP = 6 * 3600
KINDS = ("ending", "expired")


def date_text(ends: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ends))


def login_text(ev: dict, public_url: str = "") -> str:
    """The notice: a fixed text and the end date, nothing else from the agent."""
    ends = ev.get("ends")
    when = date_text(ends) if isinstance(ends, (int, float)) and 0 < ends < 1e11 else "an unknown date"
    head = f"Claude login ends on {when}." if ev.get("kind") == "ending" else f"Claude login ended on {when}."
    return f"{head} Log in again: {public_url.rstrip('/')}/#setup" if public_url else head


class LoginWatch:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.sent: dict[str, dict] = self._read()

    def _read(self) -> dict[str, dict]:
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {
            k: {"ends": v["ends"], "at": v["at"]}
            for k, v in data.items()
            if k in KINDS
            and isinstance(v, dict)
            and isinstance(v.get("ends"), (int, float))
            and isinstance(v.get("at"), (int, float))
        }

    def _write(self) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_text(json.dumps(self.sent))
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("could not remember the login notices: %s", e)
            with contextlib.suppress(OSError):
                tmp.unlink()

    def due(self, status: dict, now: float | None = None) -> dict | None:
        """The event to send for this agent status, or None. Marks it as sent: at most once per end date."""
        now = time.time() if now is None else now
        state, ends = status.get("claude_login_state"), status.get("claude_login_ends")
        if isinstance(ends, bool) or not isinstance(ends, (int, float)):
            return None
        if state == "expired":
            kind = "expired"
        elif state == "ending" and ends - now <= NOTIFY_BEFORE:
            kind = "ending"
        else:
            return None
        last = self.sent.get(kind)
        if last and (last["ends"] == ends or now - last["at"] < MIN_GAP):
            return None
        self.sent[kind] = {"ends": ends, "at": now}
        self._write()
        return {"type": "claude_login", "kind": kind, "ends": ends}
