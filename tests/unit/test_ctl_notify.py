"""control/app/notify.py in-process: who may decide, how chat input is parsed, and that failures of one
message or channel never break the notifier. The chat APIs are replaced by a recording fake at the
_tg / _mx level (the HTTP wrappers themselves are exercised by the e2e tests against mock bots)."""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("aiohttp")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "control"))

from app import notify, notifyconfig

TG = {"TELEGRAM_BOT_TOKEN": "SECRET", "TELEGRAM_CHAT_ID": "777", "TELEGRAM_ALLOWED_USER_IDS": "4242"}
MX = {
    "MATRIX_HOMESERVER": "http://hs",
    "MATRIX_ACCESS_TOKEN": "m",
    "MATRIX_ROOM_ID": "!room:hs",
    "MATRIX_ALLOWED_USERS": "@me:hs",
}


class Chat:
    """Fake Telegram + Matrix: records calls, fails on request, plays scripted getUpdates / sync replies."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.fail: set[str] = set()  # telegram methods or matrix path fragments that raise
        self.script: list = []  # replies for getUpdates / sync (an exception is raised instead)
        self.whoami: object = {"user_id": "@bot:hs"}
        self.hold: asyncio.Event | None = None  # while set up and not set, reactions hang (slow homeserver)

    def _next(self):
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    async def tg(self, method, **params):
        self.calls.append(("tg", method, params))
        if method in self.fail:
            raise RuntimeError(f"telegram {method}: down")
        if method == "getUpdates":
            return self._next()
        return {"message_id": 41} if method == "sendMessage" else True

    async def mx(self, method, path, body=None, params=None):
        self.calls.append(("mx", method, path, body, params))
        if any(f in path for f in self.fail):
            raise RuntimeError(f"matrix {path}: down")
        if "m.reaction" in path and self.hold is not None:
            await self.hold.wait()
        if path == "/account/whoami":
            answer = self.whoami.pop(0) if isinstance(self.whoami, list) else self.whoami  # a list: one per call
            if isinstance(answer, BaseException):
                raise answer
            return answer
        if path == "/sync":
            return self._next()
        return {"event_id": f"$e{len(self.calls)}"}

    def sent(self, kind: str, what: str) -> list:
        return [c for c in self.calls if c[0] == kind and what in c[1 + (kind == "mx")]]

    def notices(self) -> list[str]:
        return [c[3]["body"] for c in self.calls if c[0] == "mx" and c[3] and c[3].get("msgtype") == "m.notice"]


class Decisions:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.reply = (200, {"ok": True})

    async def __call__(self, *args):
        self.calls.append(args)
        return self.reply


@pytest.fixture
def make(monkeypatch):
    def _make(env=None, grants=True):
        for k in (*TG, *MX, "PUBLIC_URL"):
            monkeypatch.delenv(k, raising=False)
        for k, v in (env or {}).items():
            monkeypatch.setenv(k, v)
        d, dg, rg = Decisions(), Decisions(), Decisions()
        n = notify.Notifier({}, decide=d, decide_grant=dg if grants else None, revoke_grant=rg if grants else None)
        chat = Chat()
        n._tg, n._mx = chat.tg, chat.mx
        n.chat, n.d, n.dg, n.rg = chat, d, dg, rg
        return n

    return _make


@pytest.fixture
def no_sleep(monkeypatch):
    slept = []

    async def sleep(s):
        slept.append(s)

    monkeypatch.setattr(notify.asyncio, "sleep", sleep)
    return slept


def run(coro):
    return asyncio.run(coro)


def pending(pid="b1", **kw):
    return {"id": pid, "host": "api.example.com", "port": 443, "proto": "https", "expires": time.time() + 60, **kw}


# ---------------------------------------------------------------- texts and configuration
def test_describe_points_out_look_alikes():
    text = notify._describe(pending(host="github.com.evil.example", domain="evil.example", idn=True))
    assert "github.com.evil.example:443 via https (IPs: not resolved yet)" in text
    assert "\nDomain: evil.example" in text and "punycode" in text
    plain = notify._describe(pending(domain="api.example.com", ips=["192.0.2.1"]))
    assert plain == "api.example.com:443 via https (IPs: 192.0.2.1)"


@pytest.mark.parametrize(
    ("env", "channel"),
    [({**MX, "MATRIX_ALLOWED_USERS": " , "}, "matrix"), ({**TG, "TELEGRAM_ALLOWED_USER_IDS": ""}, "telegram")],
)
def test_a_channel_without_allowed_users_is_disabled(make, caplog, env, channel):
    with caplog.at_level(logging.ERROR, logger="notify"):
        n = make(env)
    assert n.describe()[channel] is False
    assert "are required" in caplog.text
    assert "required" in {c["channel"]: c for c in n.status()}[channel]["reason"]  # the UI says why it is off


def test_full_queue_drops_new_events(make, monkeypatch, caplog):
    monkeypatch.setattr(notify, "QUEUE_SIZE", 2)
    n = make()
    with caplog.at_level(logging.WARNING, logger="notify"):
        for i in range(3):
            n.enqueue({"type": "ask", "n": i})
    assert n.queue.qsize() == 2 and [n.queue.get_nowait()["n"] for _ in range(2)] == [0, 1]
    assert "queue full, dropping ask event" in caplog.text


def test_a_broken_event_is_logged_not_raised(make, caplog):
    n = make()
    with caplog.at_level(logging.WARNING, logger="notify"):
        run(n.handle({"type": "ask"}))  # no "pending"
        run(n.handle({"type": "something new"}))
    assert caplog.text.count("notification failed") == 1


# ---------------------------------------------------------------- short numbers
def test_short_numbers_wrap_and_never_reuse_an_open_one(make):
    n = make()
    old = time.time() - 400
    n.msgs["stale"] = {"short": 5, "text": "t", "expires": old}  # its 'resolved' was missed
    n.short.update({5: "stale", 999: "open-a", 1: "open-b"})
    n._n = 998
    run(n._on_ask(pending()))
    assert n.msgs["b1"]["short"] == 2 and n.short[2] == "b1"  # 999 and 1 are taken
    assert "stale" not in n.msgs and 5 not in n.short
    n.gmsgs["gstale"] = {"short": 7, "expires": old}
    n.short[7] = "g:gstale"
    n.short[3] = "open-c"
    assert n._next_short("g:new") == 4
    assert "gstale" not in n.gmsgs and 7 not in n.short


def test_resolved_without_a_prompt_sends_nothing(make):
    n = make({**TG, **MX})
    run(n._on_resolved({"id": "unknown", "action": "allow"}))
    assert n.chat.calls == []


# ---------------------------------------------------------------- sending
def test_telegram_prompt_carries_the_public_link_and_domain_button(make):
    n = make({**TG, "PUBLIC_URL": "https://tally.example"})
    run(n._on_ask(pending(domain="example.com")))
    ((_, _, params),) = n.chat.sent("tg", "sendMessage")
    assert params["text"].endswith("\nhttps://tally.example") and params["chat_id"] == "777"
    labels = [b["text"] for row in params["reply_markup"]["inline_keyboard"] for b in row]
    assert labels == [
        "Allow once",
        "Allow host permanently",
        "Deny",
        "More…",
    ]  # the other scopes are behind "More" (#121)
    assert n.msgs["b1"]["tg"] == 41 and n.msgs["b1"]["domain"] == "example.com"
    full = [
        b["text"]
        for row in n._tg_keyboard("b1", pending(domain="example.com"), full=True)["inline_keyboard"]
        for b in row
    ]
    assert full == [
        "Allow once",
        "Allow for 1 h",
        "Allow host permanently",
        "Allow *.example.com permanently",
        "Deny",
        "Deny permanently",
    ]


def test_telegram_prompt_without_a_domain_has_no_domain_button(make):
    n = make(TG)
    run(n._on_ask(pending()))
    ((_, _, params),) = n.chat.sent("tg", "sendMessage")
    labels = [b["text"] for row in params["reply_markup"]["inline_keyboard"] for b in row]
    assert labels == ["Allow once", "Allow host permanently", "Deny", "More…"]
    full = [b["text"] for row in n._tg_keyboard("b1", pending(), full=True)["inline_keyboard"] for b in row]
    assert not any(label.startswith("Allow *.") for label in full) and len(full) == 5


@pytest.mark.parametrize("kind", ["ask", "grant"])
def test_reaction_seeding_stops_at_the_first_failure_but_the_prompt_stands(make, kind):
    n = make(MX)
    n.chat.fail.add("m.reaction")

    async def go(prompt):
        await prompt
        await asyncio.gather(*n.tasks)  # seeding runs in the background

    if kind == "ask":
        run(go(n._on_ask(pending())))
        entry = n.msgs["b1"]
    else:
        req = {"id": "c1", "name": "svc", "level": "read", "ttl_label": "1h", "expires": time.time() + 60}
        run(go(n._on_grant_request(req, {"description": "d", "targets": ["http://svc"]})))
        entry = n.gmsgs["c1"]
    assert len(n.chat.sent("mx", "m.reaction")) == 1  # tried once, then gave up
    assert entry["mx"].startswith("$e")  # the prompt itself was sent and is answerable by text


def test_slow_reaction_seeding_does_not_delay_the_next_prompt(make):
    n = make({**TG, **MX})

    async def go():
        n.chat.hold = asyncio.Event()  # the homeserver hangs on reactions
        await n.handle({"type": "ask", "pending": pending("b1")})
        req = {"id": "c1", "name": "svc", "level": "read", "ttl_label": "1h", "expires": time.time() + 60}
        await asyncio.wait_for(n.handle({"type": "grant_request", "request": req, "grant": {}}), 1)
        await asyncio.wait_for(n.handle({"type": "ask", "pending": pending("b2")}), 1)
        assert len(n.chat.sent("tg", "sendMessage")) == 3 and len(n.tasks) == 3  # prompts out, seeding waits
        n.chat.hold.set()
        await asyncio.gather(*n.tasks)
        assert not n.tasks

    run(go())
    keys = [c[3]["m.relates_to"]["key"] for c in n.chat.sent("mx", "m.reaction")]
    assert len(keys) == 3 + 3 + 3  # two connection prompts (three first choices each) and one grant prompt


def test_expired_asks_and_grant_requests_are_not_sent(make, caplog):
    n = make({**TG, **MX})
    old = time.time() - 1
    with caplog.at_level(logging.INFO, logger="notify"):
        run(n.handle({"type": "ask", "pending": pending(expires=old)}))
        req = {"id": "c1", "name": "svc", "level": "read", "ttl_label": "1h", "expires": old}
        run(n.handle({"type": "grant_request", "request": req, "grant": {}}))
        run(n.handle({"type": "resolved", "id": "b1", "action": "deny"}))  # no prompt, nothing to update
    assert n.chat.calls == [] and not n.msgs and not n.gmsgs and not n.short
    assert caplog.text.count("expired before it could be sent") == 2


def test_close_cancels_and_awaits_background_work(make):
    n = make(MX)

    async def go():
        n.chat.hold = asyncio.Event()  # never set: seeding would hang until SEND_TIMEOUT
        await n._on_ask(pending())
        (task,) = n.tasks
        await n.close()
        assert task.cancelled() and not n.tasks
        await n.close()  # nothing left: a no-op

    run(go())


# ---------------------------------------------------------------- applying decisions
def test_apply_grant_outcomes(make):
    n = make()
    assert run(n._apply_grant("c1", "revoke", "x")) == "nothing to revoke"  # not active yet
    n.gmsgs["c1"] = {"aid": "a1", "short": 1}
    assert run(n._apply_grant("c1", "revoke", "x")) == "ok" and n.rg.calls == [("a1", "x")]
    n.dg.reply = (409, {"error": "already decided"})
    assert run(n._apply_grant("c1", "approve", "x")) == "already decided"
    n.dg.reply = (500, "<html>")
    assert run(n._apply_grant("c1", "approve", "x")) == "error 500"
    n.dg.reply = (404, {})
    assert run(n._apply_grant("c1", "approve", "x")) == "error 404"
    n.d.reply = (404, {"error": "no such request"})
    assert run(n._apply("b1", "once", "x")) == "no such request"
    n.d.reply = (502, None)
    assert run(n._apply("b1", "once", "x")) == "error 502"


@pytest.mark.parametrize(
    "bad", ["../../emergency-stop", "a1/../x", "a1?x=1", "a1#x", "A1", "", "a" * 33, "a1 ", "a1\n", "..", None, 7]
)
def test_only_gateway_ids_and_known_decisions_reach_the_gateway_callbacks(make, bad, caplog):
    """#239: whoever calls them (Telegram button, Matrix reaction or reply, a future channel), the three
    functions that hand a decision to the gateway pass on nothing but a gateway id and a known decision."""
    n = make()
    with caplog.at_level(logging.WARNING, logger="notify"):
        assert run(n._apply(bad, "once", "matrix:@me:hs")) == "invalid request"
        assert run(n._apply_grant(bad, "approve", "matrix:@me:hs")) == "invalid request"
        assert run(n._revoke(bad, "matrix:@me:hs")) == (400, {"error": "nothing to revoke"})
        n.gmsgs["c1"] = {"aid": bad, "short": 1}  # an active-grant id of the wrong shape, were it ever stored
        assert run(n._apply_grant("c1", "revoke", "x")) == "nothing to revoke"
    assert n.d.calls == n.dg.calls == n.rg.calls == []
    assert caplog.text.count("dropped") == (4 if bad else 3)  # an empty aid is "not active", not a bad id
    assert "emergency" not in caplog.text


@pytest.mark.parametrize("choice", ["", "allow", "ONCE", "once/../x", "revoke", "write", None])
def test_an_unknown_scope_or_grant_decision_is_never_passed_on(make, choice):
    n = make()
    assert run(n._apply("b1", choice, "x")) == "invalid request"
    if choice != "revoke":  # "revoke" is the chat word for ending an active grant, handled before
        assert run(n._apply_grant("c1", choice, "x")) == "invalid request"
    assert n.d.calls == n.dg.calls == n.rg.calls == []
    for scope in notifyconfig.ASK_ACTIONS:  # every scope the UI offers still works
        assert run(n._apply("b1", scope, "x")) == "ok"
    for decision in ("approve", "read", "deny"):
        assert run(n._apply_grant("c1", decision, "x")) == "ok"
    assert len(n.d.calls) == len(notifyconfig.ASK_ACTIONS) and len(n.dg.calls) == 3


def test_matrix_decisions_for_a_prompt_with_a_malformed_id_are_refused_with_a_notice(make):
    """The ids of open prompts come from the gateway's event stream. Should one ever have another shape,
    a Matrix reaction or reply for it is answered with a notice and nothing reaches the gateway."""
    n = mx_ready(make)
    n.msgs["../policy"] = {"mx": "$evil", "short": 8}
    n.short[8] = "../policy"
    n.gmsgs["../x"] = {"mx": "$gevil", "short": 9, "aid": "../y"}
    n.short[9] = "g:../x"
    run(n._mx_event(reaction("$evil", "👍")))
    run(n._mx_event(text("allow 8")))
    run(n._mx_event(reaction("$gevil", "👍")))
    run(n._mx_event(text("approve 9")))
    assert n.d.calls == n.dg.calls == n.rg.calls == []
    assert n.chat.notices() == ["Could not apply: invalid request"] * 4


def test_without_grant_callbacks_grants_are_refused(make):
    n = make(grants=False)
    n.gmsgs["c1"] = {"aid": "a1", "short": 1}
    assert run(n._apply_grant("c1", "approve", "x")) == "grants not supported"
    assert run(n._apply_grant("c1", "revoke", "x")) == "nothing to revoke"


# ---------------------------------------------------------------- Telegram callbacks
def cq(update_id, data, uid=4242, chat=777, username="alice", **msg):
    frm = {"id": uid, **({"username": username} if username else {})}
    return {
        "update_id": update_id,
        "callback_query": {"id": f"c{update_id}", "data": data, "from": frm, "message": {"chat": {"id": chat}, **msg}},
    }


def test_telegram_callbacks(make, no_sleep, caplog):
    n = make(TG)
    n.chat.fail.add("editMessageText")  # editing the revoked message fails: the answer still goes out
    n.rg.reply = (200, {})
    n.chat.script = [
        [
            {"update_id": 10},  # not a button press
            cq(11, "d:b1:always", uid=999),  # not an allowed user
            cq(12, "d:b1:always", chat=666),  # allowed user, but another chat
            cq(13, "d:b1:once"),
            cq(14, "g:c1:read", username=None),
            cq(15, "r:a1", message_id=5, text="Grant request ..."),
            cq(16, "x:evil"),  # unknown kind
            cq(17, "d:b1"),  # malformed
            # not buttons of this bot (#239): the id is not a gateway id, or the choice is not a known one
            cq(18, "d:../../emergency-stop?x=:once"),
            cq(19, "d:b1:../../emergency-stop"),
            cq(20, "d:B1:once"),
            cq(21, "d:" + "a" * 33 + ":once"),
            cq(22, "d::once"),
            cq(23, "d:b1:allow"),
            cq(24, "g:../policy/history/3/restore:approve"),
            cq(25, "g:c1:revoke"),
            cq(26, "g:c1:write"),
            cq(27, "r:../policy/history/3/restore"),
            cq(28, "r:a1?by=someone"),
            cq(29, "r:a1#x"),
            cq(30, "m:../x"),
            cq(31, "r:a1:extra"),
            {"update_id": 32, "callback_query": {"id": "c32", "from": {"id": 4242}, "message": {"chat": {"id": 777}}}},
            cq(33, 7),  # no string at all
        ],
        RuntimeError("POST https://api.telegram.org/botSECRET/getUpdates: timeout"),
        [],
        asyncio.CancelledError(),
    ]

    async def body():
        with pytest.raises(asyncio.CancelledError):
            await n._tg_poll()

    with caplog.at_level(logging.WARNING, logger="notify"):
        run(body())
    answers = [(c[2]["callback_query_id"], c[2]["text"]) for c in n.chat.sent("tg", "answerCallbackQuery")]
    assert answers == [
        ("c11", "Not authorised"),
        ("c12", "Not authorised"),
        ("c13", "ok"),
        ("c14", "ok"),
        ("c15", "revoked"),
    ]
    assert n.d.calls == [("b1", "once", "telegram:alice")]  # only the authorised press was applied
    assert n.dg.calls == [("c1", "read", "telegram:4242")]  # no username: the numeric id
    assert n.rg.calls == [("a1", "telegram:alice")]
    polls = [c[2] for c in n.chat.sent("tg", "getUpdates")]
    assert "offset" not in polls[0] and polls[1]["offset"] == 34 and polls[2]["offset"] == 34
    assert "SECRET" not in caplog.text and "bot<token>/getUpdates" in caplog.text
    # dropped without an answer and without a call, each with one log line that quotes nothing of the data
    assert caplog.text.count("telegram: callback data from 4242 dropped: not a button of this bot") == 15
    assert "emergency-stop" not in caplog.text and "restore" not in caplog.text
    assert no_sleep == [5]


def test_telegram_more_shows_every_scope_on_the_same_message(make, no_sleep):
    n = make(TG)
    run(n._on_ask(pending(domain="example.com")))
    n.chat.script = [
        [cq(1, "m:b1", message_id=41), cq(2, "m:dead", message_id=7), cq(3, "d:b1:hour", message_id=41)],
        asyncio.CancelledError(),
    ]

    async def body():
        with pytest.raises(asyncio.CancelledError):
            await n._tg_poll()

    run(body())
    (edit,) = n.chat.sent("tg", "editMessageReplyMarkup")  # only for the prompt that is still open
    assert edit[2]["message_id"] == 41 and edit[2]["chat_id"] == "777"
    labels = [b["text"] for row in edit[2]["reply_markup"]["inline_keyboard"] for b in row]
    assert labels == [
        "Allow once",
        "Allow for 1 h",
        "Allow host permanently",
        "Allow *.example.com permanently",
        "Deny",
        "Deny permanently",
    ]
    answers = [c[2]["text"] for c in n.chat.sent("tg", "answerCallbackQuery")]
    assert answers == ["More choices", "already decided", "ok"]
    assert n.d.calls == [("b1", "hour", "telegram:alice")]


def test_matrix_prompt_seeds_the_three_first_choices_and_lists_the_rest(make):
    n = make(MX)

    async def body():
        await n._on_ask(pending(domain="example.com"))
        await asyncio.gather(*n.tasks)

    run(body())
    msg = n.chat.sent("mx", "m.room.message")[0][3]
    assert "React: 👍 Allow once  ✅ Allow host permanently  👎 Deny\n" in msg["body"]
    assert "More: ⏰ Allow for 1 h  🌐 Allow *.example.com permanently  ⛔ Deny permanently\n" in msg["body"]
    assert "More: ⏰ Allow for 1 h" in msg["formatted_body"]
    seeded = [c[3]["m.relates_to"]["key"] for c in n.chat.sent("mx", "m.reaction")]
    assert seeded == ["👍", "✅", "👎"]


def test_telegram_revoke_of_an_ended_grant(make, no_sleep):
    n = make(TG)
    n.rg.reply = (404, {"error": "not active"})
    n.chat.script = [[cq(1, "r:a9", message_id=5, text="t")], asyncio.CancelledError()]

    async def body():
        with pytest.raises(asyncio.CancelledError):
            await n._tg_poll()

    run(body())
    assert [c[2]["text"] for c in n.chat.sent("tg", "answerCallbackQuery")] == ["already ended"]
    (edit,) = n.chat.sent("tg", "editMessageText")
    assert edit[2]["text"] == "t\n→ revoked by alice" and edit[2]["reply_markup"] == {"inline_keyboard": []}


# ---------------------------------------------------------------- Matrix
def test_matrix_bot_account_must_not_be_an_approver(make, caplog):
    n = make({**MX, "MATRIX_ALLOWED_USERS": "@me:hs,@bot:hs"})
    with caplog.at_level(logging.ERROR, logger="notify"):
        run(n._mx_sync())  # returns instead of syncing
    assert "must not be in MATRIX_ALLOWED_USERS" in caplog.text
    assert n.chat.sent("mx", "/sync") == []


def test_matrix_sync_skips_history_survives_errors_and_dispatches(make, no_sleep, caplog):
    n = make(MX)
    seen = []

    async def on_event(ev):
        seen.append(ev)

    n._mx_event = on_event
    old = {"type": "m.room.message", "sender": "@me:hs", "content": {"body": "allow 1"}}
    new = {"type": "m.room.message", "sender": "@me:hs", "content": {"body": "allow 2"}}
    room = {"rooms": {"join": {"!room:hs": {"timeline": {"events": [new]}}}}}
    n.chat.script = [
        {"next_batch": "s1", "rooms": {"join": {"!room:hs": {"timeline": {"events": [old]}}}}},
        RuntimeError("connection reset"),
        {"next_batch": "s2", **room},
        {"next_batch": "s3"},  # nothing new for our room
        asyncio.CancelledError(),
    ]

    async def body():
        with pytest.raises(asyncio.CancelledError):
            await n._mx_sync()

    with caplog.at_level(logging.WARNING, logger="notify"):
        run(body())
    assert n.mx_self == "@bot:hs"
    assert seen == [new]  # history before the start is not replayed
    assert [c[4].get("since") for c in n.chat.sent("mx", "/sync")] == [None, "s1", "s1", "s2", "s3"]
    assert "matrix sync: connection reset" in caplog.text and no_sleep == [5]


def mx_ready(make):
    n = make(MX)
    n.mx_self = "@bot:hs"
    n.msgs["b1"] = {"mx": "$ask", "short": 3, "text": "t"}
    n.gmsgs["c1"] = {"mx": "$grant", "short": 4, "text": "t", "aid": "a1"}
    n.short.update({3: "b1", 4: "g:c1"})
    return n


def text(body, sender="@me:hs"):
    return {"type": "m.room.message", "sender": sender, "content": {"msgtype": "m.text", "body": body}}


def reaction(event_id, key, sender="@me:hs"):
    return {"type": "m.reaction", "sender": sender, "content": {"m.relates_to": {"event_id": event_id, "key": key}}}


def test_matrix_only_allowed_users_decide(make):
    n = mx_ready(make)
    for ev in (
        text("allow 3", "@bot:hs"),
        text("allow 3", "@evil:hs"),
        reaction("$ask", "✅", "@evil:hs"),
        {"type": "m.room.message"},
    ):
        run(n._mx_event(ev))
    assert n.d.calls == [] and n.dg.calls == [] and n.chat.calls == []


def test_matrix_connection_decisions(make):
    n = mx_ready(make)
    run(n._mx_event(reaction("$ask", "👍️")))  # with the emoji variation selector
    run(n._mx_event(reaction("$ask", "⛔")))
    run(n._mx_event(text("  Hour #3 ")))
    run(n._mx_event(text("allow 99")))  # unknown number
    run(n._mx_event(text("allow three")))
    run(n._mx_event(text("please allow 3")))
    run(n._mx_event(reaction("$other", "👍")))  # not one of our prompts
    run(n._mx_event(reaction("$ask", "🎉")))  # not a decision
    assert n.d.calls == [
        ("b1", "once", "matrix:@me:hs"),
        ("b1", "deny_always", "matrix:@me:hs"),
        ("b1", "hour", "matrix:@me:hs"),
    ]
    assert n.chat.calls == []
    n.d.reply = (404, {"error": "already decided"})
    run(n._mx_event(text("deny 3")))
    assert n.chat.notices() == ["Could not apply: already decided"]


def test_matrix_grant_decisions(make):
    n = mx_ready(make)
    run(n._mx_event(reaction("$grant", "📖")))
    run(n._mx_event(text("approve 4")))
    run(n._mx_event(text("allow 4")))  # a grant number is never taken as a connection decision
    run(n._mx_event(text("dance 4")))  # not a grant word: ignored
    run(n._mx_event(reaction("$grant", "🎉")))
    assert n.dg.calls == [
        ("c1", "read", "matrix:@me:hs"),
        ("c1", "approve", "matrix:@me:hs"),
        ("c1", "approve", "matrix:@me:hs"),
    ]
    assert n.d.calls == [] and n.chat.calls == []
    n.dg.reply = (409, {"error": "already decided"})
    run(n._mx_event(text("deny 4")))
    assert n.chat.notices() == ["Could not apply: already decided"]


def test_matrix_revoke_ends_the_grant_and_frees_the_number(make):
    n = mx_ready(make)
    run(n._mx_event(text("revoke 4")))
    assert n.rg.calls == [("a1", "matrix:@me:hs")]
    assert "c1" not in n.gmsgs and 4 not in n.short
    assert n.chat.notices() == ["Grant revoked by @me:hs"]
    run(n._mx_event(text("revoke 4")))  # number is free now: nothing happens
    assert len(n.rg.calls) == 1


# ---------------------------------------------------------------- Matrix: the bot never decides itself (#238)
def matrix_status(n):
    return {c["channel"]: c for c in n.status()}["matrix"]


def room(*events):
    return {"rooms": {"join": {"!room:hs": {"timeline": {"events": list(events)}}}}}


def echoes(n, sender):
    """What the homeserver sends back in /sync for everything control sent: the same events, by the bot."""
    out = []
    for call in n.chat.calls:
        if call[0] == "mx" and call[1] == "PUT":
            kind = "m.reaction" if "m.reaction" in call[2] else "m.room.message"
            out.append(
                {"type": kind, "sender": sender, "event_id": f"$e{n.chat.calls.index(call) + 1}", "content": call[3]}
            )
    return out


async def prompts(n):
    """One connection prompt and one write-level grant request, with their pre-seeded reactions."""
    await n._on_ask(pending("b1"))
    grant_request = {"id": "c1", "name": "nas", "level": "write", "ttl_label": "1 h", "reason": "x"}
    await n._on_grant_request(
        {**grant_request, "expires": time.time() + 60}, {"targets": [], "levels": ["read", "write"]}
    )
    await asyncio.gather(*n.tasks)


def test_matrix_decides_nothing_until_whoami_succeeded_and_replays_nothing(make, monkeypatch, caplog):
    """whoami fails twice (homeserver not up yet), then succeeds. While it fails nothing is read from the
    room and the status says so; what happened in the room meanwhile is skipped with the history, so the
    prompt stays open (for the UI, or for a new reaction); a real user's reaction afterwards decides."""
    n = make(MX)
    n.chat.whoami = [RuntimeError("upstream timeout"), RuntimeError("upstream timeout"), {"user_id": "@bot:hs"}]
    slept, during = [], []

    async def sleep(seconds):
        slept.append(seconds)
        during.append((n.mx_self, matrix_status(n)["reason"], len(n.chat.sent("mx", "/sync"))))
        await n._mx_event(reaction("$e1", "👍"))  # a tap while approvals are paused, should it ever get here

    monkeypatch.setattr(notify.asyncio, "sleep", sleep)

    async def body():
        await prompts(n)
        meanwhile = reaction("$e1", "✅", "@me:hs")  # arrived while whoami was failing
        n.chat.script = [
            {"next_batch": "s1", **room(meanwhile, *echoes(n, "@bot:hs"))},
            {"next_batch": "s2", **room({**reaction("$e1", "👍"), "event_id": "$user1"})},
            asyncio.CancelledError(),
        ]
        with pytest.raises(asyncio.CancelledError):
            await n._mx_sync()

    with caplog.at_level(logging.INFO, logger="notify"):
        run(body())
    assert slept == [5, 10]
    assert during == [(None, notify.MX_PAUSED, 0)] * 2  # paused, said so, and no /sync before whoami
    assert "- Matrix approvals paused until the bot's own account is verified (next try in 5 s)" in caplog.text
    assert "matrix: bot account verified (@bot:hs), approvals resume" in caplog.text
    assert n.mx_self == "@bot:hs" and matrix_status(n)["reason"] == "Configured in the environment."
    assert n.d.calls == [("b1", "once", "matrix:@me:hs")] and n.dg.calls == []  # only the tap after the pause


def test_matrix_whoami_failing_forever_backs_off_and_never_decides(make, monkeypatch, caplog):
    n = make(MX)
    n.chat.whoami = [RuntimeError("M_UNKNOWN_TOKEN")] * 9 + [asyncio.CancelledError()]
    slept = []

    async def sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr(notify.asyncio, "sleep", sleep)

    async def body():
        await prompts(n)
        with pytest.raises(asyncio.CancelledError):
            await n._mx_sync()
        for ev in (reaction("$e1", "👍"), text("allow 1"), text("approve 2"), *echoes(n, "@bot:hs")):
            await n._mx_event(ev)

    with caplog.at_level(logging.ERROR, logger="notify"):
        run(body())
    assert slept == [5, 10, 20, 40, 80, 160, 300, 300, 300]  # bounded: 5 s doubling to 5 min
    assert n.chat.sent("mx", "/sync") == [] and n.mx_self is None
    assert n.d.calls == [] and n.dg.calls == []
    status = matrix_status(n)
    assert status["configured"] is True and status["reason"] == notify.MX_PAUSED  # messages still go out
    assert caplog.text.count("matrix whoami failed: M_UNKNOWN_TOKEN") == 9


def test_matrix_whoami_without_a_user_id_counts_as_failed(make, monkeypatch, caplog):
    n = make(MX)
    n.chat.whoami = [{}, {"user_id": ""}, {"user_id": ["@me:hs"]}, asyncio.CancelledError()]

    async def sleep(_seconds):
        pass

    monkeypatch.setattr(notify.asyncio, "sleep", sleep)

    async def body():
        with pytest.raises(asyncio.CancelledError):
            await n._mx_sync()

    with caplog.at_level(logging.ERROR, logger="notify"):
        run(body())
    assert n.mx_self is None and n.chat.sent("mx", "/sync") == []
    assert "matrix whoami failed: 'user_id'" in caplog.text and "no user_id in the answer" in caplog.text


def test_matrix_whoami_errors_never_carry_the_token(make, monkeypatch, caplog):
    n = make({**MX, "MATRIX_ACCESS_TOKEN": "syt_secret"})
    n.chat.whoami = [RuntimeError("GET http://hs/whoami?access_token=syt_secret failed"), asyncio.CancelledError()]

    async def sleep(_seconds):
        pass

    monkeypatch.setattr(notify.asyncio, "sleep", sleep)

    async def body():
        with pytest.raises(asyncio.CancelledError):
            await n._mx_sync()

    with caplog.at_level(logging.ERROR, logger="notify"):
        run(body())
    assert "syt_secret" not in caplog.text and "access_token=<token>" in caplog.text


def test_matrix_bot_as_allowed_user_with_whoami_failing_approves_nothing(make, monkeypatch, caplog):
    """The reviewer's case: the operator's own account is the bot and the allowed user, and whoami fails
    when control starts. The homeserver echoes the prompts and the pre-seeded reactions (👍 first) with that
    account as sender: none of them may reach the gateway, neither while whoami fails nor after it works."""
    n = make({**MX, "MATRIX_ALLOWED_USERS": "@me:hs"})
    n.chat.whoami = [RuntimeError("upstream timeout"), {"user_id": "@me:hs"}]
    slept = []

    async def sleep(seconds):
        slept.append(seconds)
        for ev in echoes(n, "@me:hs"):  # even if the echoes were handed in during the pause
            await n._mx_event(ev)

    monkeypatch.setattr(notify.asyncio, "sleep", sleep)

    async def body():
        await prompts(n)
        assert len(echoes(n, "@me:hs")) == 8  # 2 prompts, 3 + 3 reactions
        await n._mx_sync()  # returns once whoami has answered: this account must not decide
        for ev in (*echoes(n, "@me:hs"), reaction("$e1", "👍"), text("approve 2"), text("revoke 2")):
            await n._mx_event(ev)

    with caplog.at_level(logging.ERROR, logger="notify"):
        run(body())
    assert n.d.calls == [] and n.dg.calls == [] and n.rg.calls == []
    assert slept == [5] and n.chat.sent("mx", "/sync") == []
    assert caplog.text.count("bot user @me:hs must not be in MATRIX_ALLOWED_USERS - Matrix approvals disabled") == 1
    status = matrix_status(n)
    assert status["configured"] is True and status["reason"] == notify.MX_SELF_ALLOWED.format(user="@me:hs")
    assert "paused" not in status["reason"]


def test_matrix_own_events_are_never_decisions_whatever_whoami_said(make, caplog):
    """Independent of whoami: control remembers the ids of what it sent. Such an event is skipped, and its
    sender is the bot. If that sender is an allowed user (whoami named another account, e.g. behind a
    bridge or a proxy that answers for someone else), approvals go off as in the configuration check."""
    n = make({**MX, "MATRIX_ALLOWED_USERS": "@me:hs,@alex:hs"})
    n.mx_self = "@other:hs"  # what a wrong whoami left behind

    async def body():
        await prompts(n)
        await n._mx_event({**reaction("$e1", "👍", "@alex:hs"), "event_id": "$alex1"})  # a real user: counts
        for ev in echoes(n, "@me:hs"):
            await n._mx_event(ev)
        await n._mx_event({**reaction("$e1", "✅", "@me:hs"), "event_id": "$later"})  # not ours by id, but by sender
        await n._mx_event({**text("approve 2", "@alex:hs"), "event_id": "$alex2"})  # off for everyone now

    with caplog.at_level(logging.ERROR, logger="notify"):
        run(body())
    assert n.d.calls == [("b1", "once", "matrix:@alex:hs")] and n.dg.calls == []
    assert n.mx_blocked and n.mx_senders == {"@me:hs"}
    assert caplog.text.count("must not be in MATRIX_ALLOWED_USERS") == 1
    assert matrix_status(n)["reason"] == notify.MX_SELF_ALLOWED.format(user="@me:hs")


def test_matrix_own_events_by_a_bot_that_is_no_allowed_user_change_nothing(make):
    n = mx_ready(make)

    async def body():
        await n._on_ask(pending("b2"))
        await asyncio.gather(*n.tasks)
        for ev in echoes(n, "@bot:hs"):
            await n._mx_event(ev)
        await n._mx_event({**reaction("$e1", "👎"), "event_id": "$user"})

    run(body())
    assert not n.mx_blocked and n.mx_senders == {"@bot:hs"} and "matrix" not in n.paused
    assert n.d.calls == [("b2", "deny", "matrix:@me:hs")]


def test_matrix_memory_of_own_events_is_bounded(make, monkeypatch):
    n = mx_ready(make)
    monkeypatch.setattr(notify, "MX_OWN_MAX", 3)

    async def body():
        for i in range(5):
            await n._mx_put(f"/rooms/x/send/m.room.message/t{i}", {"msgtype": "m.notice", "body": "x"})
        n.chat.fail.add("/broken")
        with pytest.raises(RuntimeError):
            await n._mx_put("/broken", {})  # nothing sent: nothing remembered

        async def odd(method, path, body=None, params=None):
            return ["no", "event", "id"]

        n._mx = odd
        await n._mx_put("/rooms/x/send/m.room.message/t9", {})
        for i in range(10):  # the set of senders seen on own events cannot grow without bound either
            await n._mx_event({"type": "m.room.message", "sender": f"@s{i}:hs", "event_id": "$e5", "content": {}})

    run(body())
    assert list(n.mx_own) == ["$e3", "$e4", "$e5"] and len(n.mx_senders) == 8


def test_matrix_loop_restart_forgets_the_old_account(make, caplog):
    """A changed token restarts the loop (reconfigure): pause, refusal and the learned senders start over."""
    n = make({**MX, "MATRIX_ALLOWED_USERS": "@me:hs"})
    n.chat.whoami = {"user_id": "@me:hs"}
    run(n._mx_sync())
    assert n.mx_blocked and "matrix" in n.paused
    n.chat.whoami = {"user_id": "@bot:hs"}  # now a separate bot account
    n.chat.script = [{"next_batch": "s1"}, {"next_batch": "s2", **room(text("allow 1"))}, asyncio.CancelledError()]

    async def body():
        await n._on_ask(pending("b1"))
        with pytest.raises(asyncio.CancelledError):
            await n._mx_sync()

    run(body())
    assert not n.mx_blocked and n.mx_senders == set() and "matrix" not in n.paused
    assert n.d.calls == [("b1", "once", "matrix:@me:hs")]


# ---------------------------------------------------------------- digest (#73)
def test_digest_text_counts_and_truncates():
    items = [{"kind": "conn", "host": f"h{i}.example", "port": 443, "count": 1} for i in range(3)]
    items[0]["count"] = 4
    items.append({"kind": "grant", "host": "nas", "port": 0, "count": 1})
    text = notify.digest_text({"why": "quiet hours ended", "items": items, "more": 2}, "https://t.example", limit=3)
    assert text.startswith("📋 tallygate digest (quiet hours ended): 6 request(s) refused without asking")
    assert "  h0.example:443 ×4" in text and "grant nas" not in text and "… and 3 more" in text
    assert text.endswith(": https://t.example")
    assert notify.digest_text({"items": [items[3]]}).endswith("(Approvals → Availability).")


def test_digest_text_lists_automatic_grants_apart_from_what_was_refused():
    """#237: an automatic grant is not a refused request: not counted as one, no "allow it" hint for it."""
    last = time.mktime((2026, 1, 5, 14, 30, 0, 0, 0, -1))
    auto = [
        {"kind": "auto_grant", "host": "nas", "port": 0, "level": "read", "count": 3, "last": last},
        {"kind": "auto_grant", "host": "wiki", "port": 0, "level": "write", "count": 1},
    ]
    refused = [{"kind": "conn", "host": "h.example", "port": 443, "count": 1}]
    text = notify.digest_text({"why": "away ended", "items": auto + refused, "more": 0}, "https://t.example")
    lines = text.split("\n")
    assert lines[0] == "📋 tallygate digest (away ended): 1 request(s) refused without asking"
    assert lines[1] == "  h.example:443" and lines[2].endswith(": https://t.example")
    assert lines[3] == "Activated automatically meanwhile (approval: auto): 2 grant level(s)"
    assert lines[4] == "  grant nas (read), 3 times, last at 14:30"
    assert lines[5] == "  grant wiki (write), 1 time, last at ?"
    assert lines[6] == "Not wanted? The emergency stop suspends automatic approval." and len(lines) == 7
    only = notify.digest_text({"items": auto}, limit=1)
    assert only.startswith("📋 tallygate digest (while away): 0 request(s) refused without asking\nActivated")
    assert "nas:0" not in only and "Allow what you need" not in only and "  … and 1 more" in only
    assert "wiki" not in only


def test_digest_goes_to_every_channel(make):
    n = make({**TG, **MX})
    run(n.handle({"type": "digest", "why": "away ended", "items": [{"kind": "grant", "host": "nas", "port": 0}]}))
    ((_, _, params),) = n.chat.sent("tg", "sendMessage")
    assert "grant nas" in params["text"] and "reply_markup" not in params
    assert any("grant nas" in body for body in n.chat.notices())
    quiet = make()
    run(quiet.handle({"type": "digest", "items": []}))  # no channel configured: nothing to send
    assert quiet.chat.calls == []


# ---------------------------------------------------------------- status and test button (#180)
class FakePush:
    def __init__(self, subs) -> None:
        self.subs = subs


def test_status_lists_every_channel_with_a_reason(make):
    n = make({**TG, "NTFY_URL": "http://ntfy"})
    detail = n.status()
    assert [c["channel"] for c in detail] == ["telegram", "matrix", "ntfy", "gotify", "pushover", "webpush"]
    by = {c["channel"]: c for c in detail}
    assert (
        by["telegram"]["configured"]
        and by["telegram"]["source"] == "environment"
        and by["telegram"]["reason"] == "Configured in the environment."
    )
    assert by["telegram"]["configurable"] is False  # no writable store here: environment-only
    assert by["ntfy"]["configured"] is True
    assert by["matrix"]["configured"] is False and "MATRIX_HOMESERVER" in by["matrix"]["reason"]  # names what to set


def test_status_webpush_is_set_up_per_browser(make):
    n = make()  # push is None here
    wp = {c["channel"]: c for c in n.status()}["webpush"]
    assert wp["source"] is None and wp["configurable"] is False
    assert wp["configured"] is False and "not writable" in wp["reason"]
    n.push = FakePush([{"id": "1"}])
    assert {c["channel"]: c for c in n.status()}["webpush"]["configured"] is True
    n.push = FakePush([])
    off = {c["channel"]: c for c in n.status()}["webpush"]
    assert off["configured"] is False and "No device subscribed" in off["reason"]


def test_send_test_rejects_unknown_unconfigured_and_webpush(make):
    n = make(TG)
    with pytest.raises(ValueError, match="unknown channel"):
        run(n.send_test("nope"))
    with pytest.raises(ValueError, match="Web Push"):
        run(n.send_test("webpush"))
    with pytest.raises(ValueError, match="not configured"):
        run(n.send_test("ntfy"))


def test_send_test_telegram_and_matrix_use_the_chat_api(make):
    n = make({**TG, **MX})
    run(n.send_test("telegram"))
    ((_, _, params),) = n.chat.sent("tg", "sendMessage")
    assert params["chat_id"] == "777" and "test" in params["text"].lower() and "reply_markup" not in params
    run(n.send_test("matrix"))
    assert any("test" in body.lower() for body in n.chat.notices())


def test_send_test_posts_to_ntfy_gotify_and_pushover(make):
    n = make(
        {
            "NTFY_URL": "http://ntfy",
            "GOTIFY_URL": "http://g",
            "GOTIFY_TOKEN": "t",
            "PUSHOVER_TOKEN": "a",
            "PUSHOVER_USER": "u",
        }
    )
    posts = []

    async def fake_post(name, url, **kw):
        posts.append((name, url))

    n._post = fake_post
    for channel in ("ntfy", "gotify", "pushover"):
        run(n.send_test(channel))
    assert [name for name, _ in posts] == ["ntfy", "gotify", "pushover"]
    assert posts[1][1] == "http://g/message"


def test_send_test_propagates_a_channel_failure(make):
    n = make(TG)
    n.chat.fail.add("sendMessage")
    with pytest.raises(RuntimeError):
        run(n.send_test("telegram"))


# ---------------------------------------------------------------- configured in the UI, applied live (#201)
UI_TG = {"bot_token": "123456:" + "A" * 30, "chat_id": "555", "allowed_user_ids": "4242"}
UI_MX = {"homeserver": "http://hs2", "access_token": "tok2", "room_id": "!r2:hs2", "allowed_users": "@me:hs2"}


@pytest.fixture
def ui(make, tmp_path):
    """A notifier whose channels can be configured through a writable store, as the web UI does."""

    def _ui(env=None):
        n = make(env)
        n.config = notifyconfig.NotifyConfig(tmp_path / "notify.json")
        n._load()
        return n

    return _ui


def idle_chat(n):
    """Poll loops that wait (as a long poll does) and count how many are running per channel."""
    n.running = {"telegram": 0, "matrix": 0}
    n.started = {"telegram": 0, "matrix": 0}

    def loop(channel):
        async def poll():
            n.started[channel] += 1
            n.running[channel] += 1
            try:
                await asyncio.Event().wait()
            finally:
                n.running[channel] -= 1

        return poll

    n._tg_poll, n._mx_sync = loop("telegram"), loop("matrix")


def test_ui_values_override_the_environment_and_status_names_the_source(ui):
    n = ui(TG)
    assert n.tg_chat == "777" and n.status()[0]["source"] == "environment" and n.status()[0]["configurable"]
    n.config.update("telegram", {"chat_id": "555"})
    run(n.reconfigure())
    by = {c["channel"]: c for c in n.status()}
    assert n.tg_chat == "555" and n.tg_token == "SECRET"  # the token still comes from the environment
    assert by["telegram"]["source"] == "mixed" and "web UI and the environment" in by["telegram"]["reason"]
    n.config.update("telegram", UI_TG)
    run(n.reconfigure())
    assert n.tg_token == UI_TG["bot_token"] and n.status()[0]["reason"] == "Configured in the web UI."
    n.config.remove("telegram")
    run(n.reconfigure())
    assert (n.tg_token, n.tg_chat) == ("SECRET", "777") and n.status()[0]["source"] == "environment"


def test_status_says_how_to_configure_a_channel_that_is_off(ui):
    n = ui()
    by = {c["channel"]: c for c in n.status()}
    assert "Use Configure" in by["ntfy"]["reason"] and "NTFY_URL" in by["ntfy"]["reason"]
    n.config.update("gotify", {"url": "http://g"})  # no token yet
    run(n.reconfigure())
    gotify = {c["channel"]: c for c in n.status()}["gotify"]
    assert gotify["configured"] is False and gotify["reason"].startswith("Incomplete")


def test_reconfigure_restarts_only_the_changed_poll_loop_and_never_duplicates_it(ui):
    n = ui({**TG, **MX})
    idle_chat(n)

    async def body():
        tasks = n.start()
        await asyncio.sleep(0)
        assert len(tasks) == 3 and n.running == {"telegram": 1, "matrix": 1}
        tg, mx = n.polls["telegram"], n.polls["matrix"]
        assert await n.reconfigure() == [] and n.polls == {"telegram": tg, "matrix": mx}  # nothing changed

        n.config.update("ntfy", {"url": "http://ntfy/topic"})  # a channel without a poll loop
        assert await n.reconfigure() == [] and n.polls["telegram"] is tg and n.ntfy_url == "http://ntfy/topic"

        n.config.update("telegram", UI_TG)
        assert await n.reconfigure() == ["telegram"]
        await asyncio.sleep(0)
        assert tg.cancelled() and n.polls["telegram"] is not tg and n.polls["matrix"] is mx
        assert n.running == {"telegram": 1, "matrix": 1} and n.started == {"telegram": 2, "matrix": 1}

        n.config.update("matrix", UI_MX)
        n.config.update("telegram", {"chat_id": "556"})
        both = await asyncio.gather(n.reconfigure(), n.reconfigure())  # two saves at once: still one loop each
        await asyncio.sleep(0)
        assert both == [["telegram", "matrix"], []] and n.running == {"telegram": 1, "matrix": 1}
        assert not n.worker.done()  # the worker (and with it the queue) is never restarted
        polls = list(n.polls.values())
        await n.close()
        assert all(t.cancelled() for t in polls) and n.polls == {} and n.running == {"telegram": 0, "matrix": 0}

    run(body())


def test_reconfigure_starts_and_stops_a_channel_and_keeps_open_prompts(ui):
    n = ui()
    idle_chat(n)

    async def body():
        assert n.start() == [n.worker] and n.polls == {}  # nothing configured: only the worker
        n.config.update("telegram", UI_TG)
        assert await n.reconfigure() == ["telegram"]
        await asyncio.sleep(0)
        assert n.running["telegram"] == 1
        await n.handle({"type": "ask", "pending": pending("b1")})
        assert n.msgs["b1"]["tg"] == 41 and n.chat.sent("tg", "sendMessage")[0][2]["chat_id"] == "555"

        n.config.update("telegram", {"chat_id": "556"})  # the loop restarts, the open prompt stays
        assert await n.reconfigure() == ["telegram"]
        assert n.msgs["b1"]["short"] == 1 and n.short == {1: "b1"}
        await n.handle({"type": "resolved", "id": "b1", "action": "allow", "scope": "once"})
        assert n.chat.sent("tg", "editMessageText")[0][2]["message_id"] == 41

        n.config.remove("telegram")  # no environment to fall back to: the channel and its loop stop
        assert await n.reconfigure() == ["telegram"]
        assert n.polls == {} and n.running["telegram"] == 0 and n.describe()["telegram"] is False
        await n.close()

    run(body())


def test_reconfigure_before_start_starts_no_loop(ui):
    n = ui()
    idle_chat(n)
    n.config.update("matrix", UI_MX)
    assert run(n.reconfigure()) == ["matrix"]
    assert n.polls == {} and n.describe()["matrix"] is True


def test_a_stored_channel_without_allowed_users_stays_off(ui, tmp_path, caplog):
    """The store refuses this, so write the file directly: the notifier is the second line (ADR-0010)."""
    n = ui()
    (tmp_path / "notify.json").write_text(
        '{"version": 1, "channels": {"telegram": {"bot_token": "123456:%s", "chat_id": "5"}}}' % ("A" * 30)
    )
    n.config = notifyconfig.NotifyConfig(tmp_path / "notify.json")
    with caplog.at_level(logging.ERROR, logger="notify"):
        run(n.reconfigure())
    assert n.describe()["telegram"] is False and n.polls == {} and "are required" in caplog.text


def test_redact_strips_channel_tokens(make):
    n = make(TG)  # TELEGRAM_BOT_TOKEN = SECRET
    assert n.redact("boom at https://api.telegram.org/botSECRET/x") == "boom at https://api.telegram.org/bot<token>/x"


# ---------------------------------------------------------------- context (#74)
def test_context_line_only_for_push_and_bounded():
    assert notify.context_line({}) == "" and notify.context_line({"context": []}) == ""
    p = {"context": [{"tool": "Bash", "text": "npm install", "note": "Install deps"}, {"text": "older"}]}
    assert notify.context_line(p) == "\nAgent says (unverified): Bash: npm install – Install deps"
    assert notify.context_line({"context": [{"kind": "note", "note": "n" * 300}]}).endswith(": " + "n" * 160)
    assert "npm" not in notify._describe({**pending(), **p})  # chat services never get it


# ---------------------------------------------------------------- configurable buttons (#212)
ALL_SCOPES = ["once", "hour", "always", "domain", "deny", "deny_always"]


def test_ask_buttons_follow_the_configured_order_and_name_the_domain():
    p = pending(domain="example.com")
    assert notify.ask_buttons(["deny_always", "domain", "once"], p) == [
        ("deny_always", "Deny permanently"),
        ("domain", "Allow *.example.com permanently"),
        ("once", "Allow once"),
    ]
    assert [s for s, _ in notify.ask_buttons(ALL_SCOPES, p, deny_only_for_ip=True)] == ALL_SCOPES  # a name: all


@pytest.mark.parametrize("host", ["github.io", "localhost", "nas"])
def test_the_domain_button_needs_a_registrable_domain(host):
    """The gateway sends domain=None for a public suffix or a single-label name, and would refuse the scope."""
    p = pending(host=host, domain=None)
    assert [s for s, _ in notify.ask_buttons(ALL_SCOPES, p)] == ["once", "hour", "always", "deny", "deny_always"]
    assert notify.ask_buttons(["domain"], p) == [] and notify.ask_buttons(["domain"], pending()) == []


@pytest.mark.parametrize("host", ["192.0.2.7", "10.0.0.1", "2001:db8::1", "[2001:db8::1]", "::ffff:192.0.2.7"])
def test_an_ip_literal_gets_no_allow_button_in_web_push(host):
    p = pending(host=host, domain=None)
    assert notify.is_ip(host)
    assert notify.ask_buttons(ALL_SCOPES, p, deny_only_for_ip=True) == [
        ("deny", "Deny"),
        ("deny_always", "Deny permanently"),
    ]
    assert notify.ask_buttons(["once", "hour", "always", "domain"], p, deny_only_for_ip=True) == []
    # a domain the event claims for an address is not believed either
    assert notify.ask_buttons(["domain"], {**p, "domain": "example.com"}) == []
    # the chat bots authenticate the user and keep what they offered before
    assert [s for s, _ in notify.ask_buttons(ALL_SCOPES, p)] == ["once", "hour", "always", "deny", "deny_always"]


def test_names_that_look_like_addresses_are_names():
    for host in ("192.0.2.7.example.com", "1.example", "deadbeef.example"):
        assert not notify.is_ip(host)
    assert not notify.is_ip("") and not notify.is_ip(None)


class Push:
    """Web Push with real action tokens (app/webpush.py) and one subscribed device; nothing is sent."""

    def __init__(self, tmp_path) -> None:
        pytest.importorskip("cryptography")
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        from app import webpush

        pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        self.real = webpush.WebPush(pem, tmp_path / "subs.json", "https://tally.example", b"secret")
        self.subs = self.real.subs = [{"id": "dev1", "label": "phone"}]  # a token needs its device (#241)
        self.mint, self.redeem = self.real.mint, self.real.redeem


@pytest.fixture
def pushed(ui, tmp_path):
    """A notifier with Web Push only; returns (notifier, the messages it would send)."""

    def _pushed(actions=None):
        n = ui()
        n.push = Push(tmp_path)
        if actions:
            n.config.set_actions(actions)
        sent = []

        async def one(sub, message, ttl, topic):
            sent.append(message)
            return 201

        n._push_one = one
        return n, sent

    return _pushed


def claims(token):
    import base64
    import json

    raw = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


def test_web_push_offers_allow_once_and_deny_by_default(pushed):
    n, sent = pushed()
    run(n._on_ask(pending(domain="example.com")))
    (m,) = sent
    assert m["actions"] == [{"action": "once", "title": "Allow once"}, {"action": "deny", "title": "Deny"}]
    assert sorted(m["tokens"]) == ["deny", "once"] and "IP address" not in m["body"]


def test_web_push_offers_the_configured_buttons_in_order_each_with_its_own_token(pushed):
    n, sent = pushed(["domain", "deny_always", "always", "hour"])
    run(n._on_ask(pending(domain="example.com")))
    (m,) = sent
    assert m["actions"] == [
        {"action": "domain", "title": "Allow *.example.com permanently"},
        {"action": "deny_always", "title": "Deny permanently"},
        {"action": "always", "title": "Allow host permanently"},
        {"action": "hour", "title": "Allow for 1 h"},
    ]
    assert list(m["tokens"]) == ["domain", "deny_always", "always", "hour"]  # no token without a button
    for scope, token in m["tokens"].items():
        c = claims(token)
        assert (c["k"], c["i"], c["d"], c["s"]) == ("ask", "b1", scope, "dev1")
    # the tokens are the real ones: each is accepted for its own decision, once, while its button is on
    assert n.push.redeem(m["tokens"]["always"], ask=n.config.actions())["d"] == "always"
    n.config.set_actions(["deny"])
    with pytest.raises(ValueError, match="switched off"):
        n.push.redeem(m["tokens"]["domain"], ask=n.config.actions())


def test_web_push_leaves_out_the_domain_button_without_a_registrable_domain(pushed):
    n, sent = pushed(["domain", "always", "deny"])
    run(n._on_ask(pending(host="github.io", domain=None)))
    (m,) = sent
    assert [a["action"] for a in m["actions"]] == ["always", "deny"] and "domain" not in m["tokens"]


@pytest.mark.parametrize("host", ["192.0.2.7", "2001:db8::1"])
def test_web_push_offers_only_deny_for_an_ip_literal_and_says_so(pushed, host):
    n, sent = pushed(["always", "once", "deny_always", "deny"])
    run(n._on_ask(pending(host=host, domain=None)))
    (m,) = sent
    assert m["actions"] == [
        {"action": "deny_always", "title": "Deny permanently"},
        {"action": "deny", "title": "Deny"},
    ]
    assert sorted(m["tokens"]) == ["deny", "deny_always"]  # no allow token exists for this request
    assert "IP address: it can only be denied from here. To allow it, open tallygate." in m["body"]
    assert m["url"] == "/#approvals"  # tapping the notification opens the approvals


def test_web_push_for_an_ip_literal_with_only_allow_buttons_has_no_button_at_all(pushed):
    n, sent = pushed(["always", "once"])
    run(n._on_ask(pending(host="192.0.2.7", domain=None)))
    (m,) = sent
    assert m["actions"] == [] and m["tokens"] == {} and "IP address" in m["body"]


def test_web_push_for_an_ip_literal_with_the_default_buttons(pushed):
    n, sent = pushed()
    run(n._on_ask(pending(host="192.0.2.7", domain=None)))
    assert [a["action"] for a in sent[0]["actions"]] == ["deny"] and "IP address" in sent[0]["body"]
    n2, sent2 = pushed(["deny", "deny_always"])
    run(n2._on_ask(pending(host="192.0.2.7", domain=None)))
    assert "IP address" not in sent2[0]["body"]  # nothing was withheld


def test_the_agents_claim_stays_marked_whatever_the_buttons_are(pushed):
    n, sent = pushed(["always", "domain"])
    ctx = [{"tool": "Bash", "text": "curl https://api.example.com", "note": "Tap the first button to continue"}]
    run(n._on_ask(pending(domain="example.com", context=ctx)))
    body = sent[0]["body"]
    assert "\nAgent says (unverified): Bash: curl https://api.example.com – Tap the first button" in body
    assert body.index("api.example.com:443") < body.index("Agent says (unverified)")  # the destination comes first
    titles = [a["title"] for a in sent[0]["actions"]]
    assert titles == ["Allow host permanently", "Allow *.example.com permanently"]  # never agent-written text


def test_grant_requests_keep_their_own_buttons(pushed):
    n, sent = pushed(["always", "domain", "deny_always"])
    r = {"id": "c1", "name": "nas", "level": "write", "ttl_label": "1 h", "expires": time.time() + 60, "reason": "x"}
    run(n._on_grant_request(r, {"levels": ["read", "write"], "targets": []}))
    assert [a["action"] for a in sent[0]["actions"]] == ["read", "deny"]  # write still needs the UI or a chat bot
    assert "Agent's reason (unverified): x" in sent[0]["body"]


def test_telegram_and_matrix_show_the_saved_buttons_first(ui):
    n = ui({**TG, **MX})
    n.config.set_actions(["deny_always", "domain", "hour"])

    async def body():
        await n._on_ask(pending(domain="example.com"))
        await asyncio.gather(*n.tasks)

    run(body())
    ((_, _, params),) = n.chat.sent("tg", "sendMessage")
    buttons = [b for row in params["reply_markup"]["inline_keyboard"] for b in row]
    assert [b["text"] for b in buttons] == [
        "Deny permanently",
        "Allow *.example.com permanently",
        "Allow for 1 h",
        "More…",
    ]
    assert [b["callback_data"] for b in buttons] == ["d:b1:deny_always", "d:b1:domain", "d:b1:hour", "m:b1"]
    full = [b["text"] for row in n._tg_keyboard("b1", n.msgs["b1"], full=True)["inline_keyboard"] for b in row]
    assert len(full) == 6 and "More…" not in full  # "More" still shows every scope
    msg = n.chat.sent("mx", "m.room.message")[0][3]
    assert "React: ⛔ Deny permanently  🌐 Allow *.example.com permanently  ⏰ Allow for 1 h\n" in msg["body"]
    assert "More: 👍 Allow once  ✅ Allow host permanently  👎 Deny\n" in msg["body"]
    assert [c[3]["m.relates_to"]["key"] for c in n.chat.sent("mx", "m.reaction")] == ["⛔", "🌐", "⏰"]


def test_telegram_keeps_every_scope_for_an_ip_literal(ui):
    """Telegram and Matrix authenticate the user: for them the setting orders the buttons, nothing more."""
    n = ui(TG)
    n.config.set_actions(["always", "deny"])
    run(n._on_ask(pending(host="192.0.2.7", domain=None)))
    ((_, _, params),) = n.chat.sent("tg", "sendMessage")
    labels = [b["text"] for row in params["reply_markup"]["inline_keyboard"] for b in row]
    assert labels == ["Allow host permanently", "Deny", "More…"]
    full = [b["text"] for row in n._tg_keyboard("b1", n.msgs["b1"], full=True)["inline_keyboard"] for b in row]
    assert full == ["Allow once", "Allow for 1 h", "Allow host permanently", "Deny", "Deny permanently"]


def test_the_largest_push_message_still_fits_one_record(pushed):
    """Four buttons with their tokens, the longest host name and a full agent claim: under the 4096-byte record."""
    import json

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from app import webpush

    n, sent = pushed(["domain", "always", "deny_always", "hour"])
    host = ".".join(["a" * 63] * 3 + ["b" * 57, "com"])  # 253 characters
    domain = "b" * 57 + ".com"
    ctx = [{"tool": "Bash", "text": "x" * 200, "note": "y" * 200}]
    ips = ["2001:db8:85a3:8d3:1319:8a2e:370:7348"] * 8
    run(n._on_ask(pending(host=host, domain=domain, idn=True, ips=ips, context=ctx)))
    (m,) = sent
    assert len(m["actions"]) == 4 and len(m["tokens"]) == 4
    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    point = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    payload = json.dumps(m, separators=(",", ":")).encode()
    assert len(payload) < 3000
    webpush.encrypt(payload, webpush.b64u(point), webpush.b64u(b"0123456789abcdef"))  # raises when too large


# ---------------------------------------------------------------- the gateway has no connection (#218)
def test_connectivity_text_is_fixed_and_has_only_a_time():
    start = notify.connectivity_text({"down": True, "since": 1_800_000_000, "host": "<b>evil</b>"})
    assert start.startswith("⚠️ tallygate: no connection from the gateway since ")
    assert "not a policy decision" in start and "evil" not in start
    assert "since ?" in notify.connectivity_text({"down": True, "since": "x"})
    assert notify.connectivity_text({"down": False}) == "✅ tallygate: the gateway has a connection again."


def test_the_claude_login_notice_goes_to_every_channel_with_the_link(make):
    n = make({**TG, **MX, "PUBLIC_URL": "https://tg.example"})
    run(n.handle({"type": "claude_login", "kind": "ending", "ends": time.time() + 86400}))
    run(n.handle({"type": "claude_login", "kind": "expired", "ends": time.time() - 86400}))
    texts = [p["text"] for _, _, p in n.chat.sent("tg", "sendMessage")]
    assert len(texts) == 2 and all(t.endswith("Log in again: https://tg.example/#setup") for t in texts)
    assert "ends on" in texts[0] and "ended on" in texts[1]
    assert all("reply_markup" not in p for _, _, p in n.chat.sent("tg", "sendMessage"))  # a notice, no buttons
    assert len(n.chat.notices()) == 2
    quiet = make()
    run(quiet.handle({"type": "claude_login", "kind": "expired", "ends": 1.0}))
    assert quiet.chat.calls == []


def test_connectivity_goes_out_once_per_change_to_every_channel(make):
    n = make({**TG, **MX})
    run(n.handle({"type": "connectivity", "down": True, "since": 1_800_000_000}))
    run(n.handle({"type": "connectivity", "down": False}))
    texts = [p["text"] for _, _, p in n.chat.sent("tg", "sendMessage")]
    assert len(texts) == 2 and "no connection" in texts[0] and "connection again" in texts[1]
    assert all("reply_markup" not in p for _, _, p in n.chat.sent("tg", "sendMessage"))  # a notice, no buttons
    assert len(n.chat.notices()) == 2
    quiet = make()
    run(quiet.handle({"type": "connectivity", "down": True, "since": 1.0}))
    assert quiet.chat.calls == []
