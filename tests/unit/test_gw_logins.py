"""Logins of UI grants (#281): the store, the validation, the rendering, and what binds a login to its target
(gateway/egressgw/logins.py and the parts of grants.py that use it). No gateway process and no mitmproxy here:
the model and the API are in test_gw_login_api.py.

The property under test is threat T34: whoever can write grant definitions (a UI session, the API token) must
not be able to send a STORED credential to a destination of its choosing. A login is therefore bound to the
target it was entered for and is discarded by every change of that target."""

import base64
import json
import logging
import re
import stat
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "gateway"))

from egressgw.grants import GrantDef, Grants
from egressgw.history import export_doc
from egressgw.logins import Login, Logins, header_allowed, make_login

KODI = {"host": "kodi.example", "address": "192.168.1.50", "port": 8080, "scheme": "http", "paths": ["/jsonrpc"]}
API = {"host": "api.example", "port": 443, "scheme": "https", "paths": ["/*"]}
DEF = {"description": "devices", "targets": [KODI, API], "levels": ["read", "write"]}
BASIC = {"kind": "basic", "username": "media-user", "password": "pass word"}
BEARER = {"kind": "bearer", "token": "tok-123"}
PUBLIC = "93.184.216.34"
FILE = "grant-credentials.json"


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def ref(t: dict) -> dict:
    """A target as the login route names it."""
    return {k: t[k] for k in ("host", "port", "scheme", "address") if k in t}


def ui(tmp_path, definition=DEF, name="dev") -> Grants:
    g = Grants({}, tmp_path)
    g.upsert_ui(name, definition)
    return g


def put(g: Grants, t: dict, login, name="dev"):
    return g.set_login(name, {"target": ref(t), "login": login}, "web:admin")


def both(tmp_path) -> Grants:
    """A UI grant with a login on each of its two targets."""
    g = ui(tmp_path)
    put(g, KODI, {**BASIC, "plain_http": True})
    put(g, API, BEARER)
    return g


def kinds(g: Grants) -> dict:
    return {x.host: x.kind for x in g.logins.all()}


def stored(tmp_path) -> list:
    return json.loads((tmp_path / FILE).read_text())["logins"]


def entry(**change) -> dict:
    """A valid stored entry, as the gateway writes it."""
    base = Login("dev", "api.example", 443, "https", None, None, "bearer", "Authorization", "", "tok-123", False, "x")
    return {**asdict(base), **change}


# ---------------------------------------------------------------- rendering
def test_the_three_kinds_are_sent_as_what_the_destination_expects(tmp_path):
    g = ui(tmp_path)
    d = g.defs["dev"]
    kodi, api = d.targets
    t, new, old = put(g, KODI, {**BASIC, "plain_http": True})
    assert t is kodi and old is None and new.kind == "basic" and new.plain_http is True
    assert g.login_for(d, kodi, "kodi.example").header_value() == (
        "Authorization",
        "Basic " + b64("media-user:pass word"),
    )
    put(g, API, BEARER)
    assert g.login_for(d, api, "api.example").header_value() == ("Authorization", "Bearer tok-123")
    _, new, old = put(g, API, {"kind": "header", "header": "X-Api-Key", "value": "k-1"})
    assert old.kind == "bearer" and g.login_for(d, api, "api.example").header_value() == ("X-Api-Key", "k-1")
    # a password may contain a colon and characters outside ASCII; the gateway does the encoding
    put(g, API, {"kind": "basic", "username": "admin", "password": "pä:ss{w}ö"})
    assert g.login_for(d, api, "api.example").header_value()[1] == "Basic " + b64("admin:pä:ss{w}ö")
    # Cookie and Authorization are headers a login may set
    assert put(g, API, {"kind": "header", "header": "Cookie", "value": "sid=1"})[1].header == "Cookie"
    assert put(g, API, {"kind": "header", "header": "authorization", "value": "Token x"})[1].header_value() == (
        "authorization",
        "Token x",
    )


@pytest.mark.parametrize(
    "text", ["${github_token}", "${b64:user:${github_token}}", "Basic ${b64:${tok}}", "$${a}}{", "${"]
)
def test_a_login_is_text_and_never_a_template(tmp_path, text):
    """The obvious way to turn the feature into T34: enter `${github_token}` as the value and let the gateway
    fill in the stored token. A login never goes through the template renderer: the text is sent as it is."""
    g = ui(tmp_path)
    d = g.defs["dev"]
    api = d.targets[1]
    put(g, API, {"kind": "bearer", "token": text})
    assert g.login_for(d, api, "api.example").header_value() == ("Authorization", "Bearer " + text)
    put(g, API, {"kind": "header", "header": "X-Api-Key", "value": text})
    assert g.login_for(d, api, "api.example").header_value() == ("X-Api-Key", text)
    put(g, API, {"kind": "basic", "username": "u${tok}", "password": text})
    assert g.login_for(d, api, "api.example").header_value() == ("Authorization", "Basic " + b64("u${tok}:" + text))


def test_what_is_shown_of_a_login_never_holds_its_value(tmp_path):
    g = both(tmp_path)
    put(g, API, {"kind": "header", "header": "X-Api-Key", "value": "the-secret-value"})
    put(g, KODI, {"kind": "basic", "username": "media-user", "password": "the-secret-value", "plain_http": True})
    kodi, api = sorted(g.logins.all(), key=lambda x: x.host, reverse=True)
    assert kodi.public() == {"kind": "basic", "set": True, "plain_http": True, "username": "media-user"}
    assert api.public() == {"kind": "header", "set": True, "plain_http": False, "header": "X-Api-Key"}
    assert kodi.describe() == "basic auth as media-user (plain HTTP, unencrypted)"
    assert api.describe() == "header X-Api-Key"
    assert kodi.label() == "http://kodi.example:8080 at 192.168.1.50" and api.label() == "https://api.example:443"
    put(g, API, BEARER)
    bearer = g.logins.get("dev", g.defs["dev"].targets[1])
    assert (
        bearer.public() == {"kind": "bearer", "set": True, "plain_http": False} and bearer.describe() == "bearer token"
    )
    for x in (kodi, api, bearer):
        shown = json.dumps([x.public(), x.describe(), x.label(), repr(x), str(x)])
        assert "the-secret-value" not in shown and "tok-123" not in shown
    # the definition, what the agent gets, the UI grants file and an export know nothing of a login
    d = g.defs["dev"]
    for text in (
        json.dumps(d.to_dict()),
        json.dumps(d.summary()),
        json.dumps(g.ui_defs()),
        (tmp_path / "grants.yaml").read_text(),
        export_doc({"default": "ask"}, g.ui_defs()),
    ):
        assert "login" not in text and "the-secret-value" not in text and "media-user" not in text
    assert set(d.summary()) == {"name", "description", "levels", "default_ttl", "max_ttl", "targets"}


# ---------------------------------------------------------------- the store
def test_the_store_is_a_private_file_that_holds_each_login_with_its_target(tmp_path):
    both(tmp_path)
    path = tmp_path / FILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    doc = json.loads(path.read_text())
    assert doc["version"] == 1 and len(doc["logins"]) == 2
    kodi = next(x for x in doc["logins"] if x["host"] == "kodi.example")
    assert {k: kodi[k] for k in ("grant", "port", "scheme", "address", "tls_fingerprint", "kind", "plain_http")} == {
        "grant": "dev", "port": 8080, "scheme": "http", "address": "192.168.1.50", "tls_fingerprint": None,
        "kind": "basic", "plain_http": True,
    }  # fmt: skip
    assert kodi["username"] == "media-user" and kodi["secret"] == "pass word" and kodi["set_by"] == "web:admin"
    assert not (tmp_path / "grant-credentials.tmp").exists()  # written to a temporary file, then renamed
    # a restart reads it back: the logins of unchanged targets are still there
    path.chmod(0o644)
    again = Grants({}, tmp_path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600  # a file that was made readable is made private again
    assert kinds(again) == {"kodi.example": "basic", "api.example": "bearer"} and again.login_discards == []
    d = again.defs["dev"]
    assert again.login_for(d, d.targets[1], "api.example").header_value() == ("Authorization", "Bearer tok-123")
    # an empty file is an empty store, not an error
    (tmp_path / "empty").mkdir()
    (tmp_path / "empty" / FILE).write_text("")
    empty = Logins(tmp_path / "empty" / FILE)
    assert empty.all() == [] and empty.error is None


def test_removing_a_login(tmp_path):
    g = both(tmp_path)
    _, new, old = put(g, API, None)
    assert new is None and old.kind == "bearer" and kinds(g) == {"kodi.example": "basic"}
    assert [x["host"] for x in stored(tmp_path)] == ["kodi.example"]
    assert put(g, API, None)[1:] == (None, None)  # nothing there: nothing happens
    _, new, old = put(g, KODI, {"kind": "none"})
    assert new is None and old.kind == "basic" and g.logins.all() == [] and stored(tmp_path) == []
    d = g.defs["dev"]
    assert g.login_for(d, d.targets[0], "kodi.example") is None and g.login_for(d, d.targets[1], "api.example") is None


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        '{"logins": {}}',
        '{"logins": ["x"]}',
        json.dumps({"logins": [{"grant": "dev"}]}),
        json.dumps({"logins": [entry(port="443")]}),
        json.dumps({"logins": [entry(port=True)]}),
        json.dumps({"logins": [entry(plain_http="yes")]}),
        json.dumps({"logins": [entry(address=7)]}),
        json.dumps({"logins": [entry(kind="digest")]}),
        json.dumps({"logins": [entry(header="Host")]}),
        json.dumps({"logins": [entry(secret="")]}),
        json.dumps({"logins": [entry(secret="a\r\nX-Evil: 1")]}),
        json.dumps({"logins": [entry(), entry(host="b.example", username="a\nb")]}),
    ],
)
def test_a_file_that_cannot_be_read_adds_no_login_and_says_so(tmp_path, caplog, text):
    """Fail closed and visible: the gateway starts, no login is added to any request, the error is logged and
    kept for the UI. Not even the entries that could be read are used."""
    g = both(tmp_path)
    (tmp_path / FILE).write_text(text)
    with caplog.at_level(logging.ERROR, "egressgw"):
        again = Grants({}, tmp_path)
    assert again.logins.all() == [] and "no login is added to any request" in again.logins.error
    assert "grant-credentials.json cannot be read" in caplog.text and "tok-123" not in caplog.text
    d = again.defs["dev"]
    assert again.login_for(d, d.targets[0], "kodi.example") is None
    assert again.login_for(d, d.targets[1], "api.example") is None
    assert (tmp_path / FILE).read_text() == text  # the broken file is left alone until a login is saved
    put(again, API, BEARER)  # entering a login again replaces the file and ends the error
    assert again.logins.error is None and [x["host"] for x in stored(tmp_path)] == ["api.example"]
    assert g.logins.error is None


def test_a_valid_stored_entry_is_read_back(tmp_path):
    (tmp_path / FILE).write_text(json.dumps({"version": 1, "logins": [entry(), entry(host="b.example", port=8443)]}))
    store = Logins(tmp_path / FILE)
    assert store.error is None and sorted(x.host for x in store.all()) == ["api.example", "b.example"]


# ---------------------------------------------------------------- validation
WIDE = {
    "description": "every kind of target",
    "targets": [
        {"host": "*.wild.example", "port": 443},
        {"host": "db.example", "port": 5432, "scheme": "tcp"},
        {"host": "cam.example", "port": 80, "scheme": "http"},
        {"host": "pub.example", "address": PUBLIC, "port": 80, "scheme": "http"},
        {"host": "pub6.example", "address": "2606:2800:220:1:248:1893:25c8:1946", "port": 80, "scheme": "http"},
        KODI,
        API,
    ],
    "levels": ["write"],
}
WILD, TCP, CAM, PUB, PUB6 = WIDE["targets"][:5]
PLAIN = {**BASIC, "plain_http": True}


@pytest.mark.parametrize(
    "target,login,message",
    [
        (API, "basic", "expected an object"),
        (API, {"username": "u", "password": "p"}, "kind must be one of"),
        (API, {"kind": "digest", "username": "u", "password": "p"}, "kind must be one of"),
        (API, {"kind": "none", "username": "u"}, "kind must be one of"),  # `none` takes nothing else
        # no field takes a template, a secret name or an inject entry
        (API, {**BASIC, "value": "x"}, "unknown fields for basic"),
        (API, {**BEARER, "secret": "github_token"}, "unknown fields for bearer"),
        (API, {**BEARER, "inject": [{"host": "api.example", "value": "${github_token}"}]}, "unknown fields"),
        (API, {"kind": "header", "header": "X-K", "value": "v", "bearer": "${tok}"}, "unknown fields for header"),
        # where a login cannot go
        (WILD, BEARER, "needs an exact host, not a wildcard"),
        (TCP, BEARER, "a tcp target passes through as it is"),
        (CAM, PLAIN, "needs a target with a fixed address"),
        (PUB, PLAIN, f"{PUBLIC} is a public address"),
        (PUB6, PLAIN, "is a public address"),
        (KODI, BASIC, "this target is plain HTTP.*plain_http: true"),
        (KODI, {**BASIC, "plain_http": False}, "this target is plain HTTP"),
        (KODI, {**BASIC, "plain_http": "yes"}, "plain_http must be true or false"),
        (API, PLAIN, "plain_http applies to an http target only"),
        # basic auth
        (API, {"kind": "basic", "password": "p"}, "user name is missing"),
        (API, {"kind": "basic", "username": "", "password": "p"}, "user name is missing"),
        (API, {"kind": "basic", "username": 7, "password": "p"}, "user name is missing"),
        (API, {"kind": "basic", "username": "a:b", "password": "p"}, "cannot contain ':'"),
        (API, {"kind": "basic", "username": "u" * 257, "password": "p"}, "user name must be at most 256"),
        (API, {"kind": "basic", "username": "a\nb", "password": "p"}, "user name must be at most 256 printable"),
        (API, {"kind": "basic", "username": "u"}, "password is missing"),
        (API, {"kind": "basic", "username": "u", "password": ""}, "password is missing"),
        (API, {"kind": "basic", "username": "u", "password": ["p"]}, "password is missing"),
        (API, {"kind": "basic", "username": "u", "password": "p\r\nX-Evil: 1"}, "password must be at most 8192"),
        (API, {"kind": "basic", "username": "u", "password": "p" * 8193}, "password must be at most 8192"),
        # bearer token
        (API, {"kind": "bearer"}, "token is missing"),
        (API, {"kind": "bearer", "token": "a\x00b"}, "token must be at most 8192 printable"),
        (API, {"kind": "bearer", "token": "a b"}, "token must be at most 8192 printable"),
        (API, {"kind": "bearer", "token": "a\x7fb"}, "token must be at most 8192 printable"),
        (API, {"kind": "bearer", "token": "t" * 8193}, "token must be at most 8192"),
        # another header
        (API, {"kind": "header", "value": "v"}, "header name must match"),
        (API, {"kind": "header", "header": 5, "value": "v"}, "header name must match"),
        (API, {"kind": "header", "header": "", "value": "v"}, "header name must match"),
        (API, {"kind": "header", "header": "X Api", "value": "v"}, "header name must match"),
        (API, {"kind": "header", "header": "X-Api:", "value": "v"}, "header name must match"),
        (API, {"kind": "header", "header": "X-Api\r\nHost", "value": "v"}, "header name must match"),
        (API, {"kind": "header", "header": "H" * 65, "value": "v"}, "header name must match"),
        (API, {"kind": "header", "header": "Host", "value": "evil.example"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "content-length", "value": "0"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "Transfer-Encoding", "value": "chunked"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "Connection", "value": "close"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "Proxy-Authorization", "value": "v"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "Upgrade", "value": "websocket"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "TE", "value": "trailers"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "Trailer", "value": "v"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "X-Forwarded-For", "value": "127.0.0.1"}, "routes or frames a request"),
        (API, {"kind": "header", "header": "X-Api-Key"}, "value is missing"),
        (API, {"kind": "header", "header": "X-Api-Key", "value": "a\rb"}, "value must be at most 8192"),
        (API, {"kind": "header", "header": "X-Api-Key", "value": "v" * 8193}, "value must be at most 8192"),
    ],
)
def test_a_login_that_is_not_clear_or_not_safe_is_refused(tmp_path, target, login, message):
    g = ui(tmp_path, WIDE)
    with pytest.raises(ValueError, match=message):
        put(g, target, login)
    assert g.logins.all() == [] and not (tmp_path / FILE).exists()


def test_the_limits_of_a_login_are_the_limits_of_a_secret(tmp_path):
    g = ui(tmp_path)
    assert put(g, API, {"kind": "bearer", "token": "t" * 8192})[1].secret == "t" * 8192
    assert put(g, API, {"kind": "basic", "username": "u" * 256, "password": "p" * 8192})[1].username == "u" * 256
    assert put(g, API, {"kind": "header", "header": "H" * 64, "value": "v"})[1].header == "H" * 64
    assert header_allowed("X-Api-Key") and header_allowed("Cookie") and header_allowed("Authorization")
    for name in ("Host", "HOST", "Keep-Alive", "Expect", "Via", "Forwarded", "X-Forwarded-Host", "X-Real-IP"):
        assert not header_allowed(name), name
    for name in ("Proxy-Connection", "proxy-authenticate", "HTTP2-Settings", "X Api", "", "X-Api\n"):
        assert not header_allowed(name), name


@pytest.mark.parametrize(
    "body,message",
    [
        ("nope", "expected {target"),
        ({"login": BEARER}, "expected {target"),
        ({"target": "api.example:443", "login": BEARER}, "expected {target"),
        ({"target": ref(API), "login": BEARER, "inject": []}, "expected {target"),
        ({"target": {**ref(API), "paths": ["/*"]}, "login": BEARER}, "unknown target fields"),
        ({"target": {"port": 443}, "login": BEARER}, "the target needs host, port, scheme"),
        ({"target": {"host": "api.example"}, "login": BEARER}, "the target needs host, port, scheme"),
        ({"target": {"host": "api.example", "port": "https"}, "login": BEARER}, "the target needs host, port, scheme"),
        ({"target": {"host": "api.example", "port": None}, "login": BEARER}, "the target needs host, port, scheme"),
        ({"target": {**ref(API), "address": "nonsense"}, "login": BEARER}, "the target needs host, port, scheme"),
        # a target the grant does not have, as it is saved now
        ({"target": {**ref(API), "port": 444}, "login": BEARER}, "dev has no target https://api.example:444"),
        ({"target": {**ref(API), "host": "evil.example"}, "login": BEARER}, "no target https://evil.example:443"),
        ({"target": {**ref(API), "scheme": "http"}, "login": BEARER}, "no target http://api.example:443"),
        (
            {"target": {**ref(API), "address": "192.168.1.9"}, "login": BEARER},
            "no target https://api.example:443 at 192.168.1.9: save the grant with this target first",
        ),
        ({"target": {k: v for k, v in ref(KODI).items() if k != "address"}, "login": PLAIN}, "no target http://kodi"),
        ({"target": {**ref(KODI), "address": "192.168.1.51"}, "login": PLAIN}, "no target http://kodi.example:8080"),
    ],
)
def test_a_login_is_set_for_a_target_of_the_grant_as_it_is_saved(tmp_path, body, message):
    g = ui(tmp_path)
    with pytest.raises(ValueError, match=re.escape(message)):
        g.set_login("dev", body, "web:admin")
    assert g.logins.all() == []


def test_the_target_is_named_in_any_spelling_of_the_same_destination(tmp_path):
    g = ui(tmp_path)
    assert g.set_login("dev", {"target": {"host": "API.example.", "port": "443"}, "login": BEARER})[1].host == (
        "api.example"
    )  # the scheme defaults to https
    six = {"targets": [{"host": "nas.example", "address": "fd00::10", "port": 80, "scheme": "http"}]}
    g.upsert_ui("six", six)
    target = {"host": "nas.example", "port": 80, "scheme": "HTTP", "address": "FD00:0:0:0:0:0:0:10"}
    new = g.set_login("six", {"target": target, "login": PLAIN})[1]
    assert new.address == "fd00::10" and g.login_for(g.defs["six"], g.defs["six"].targets[0], "nas.example") is new


def test_only_a_grant_defined_in_the_ui_takes_a_login(tmp_path):
    g = Grants({"grants": {"filegrant": DEF}}, tmp_path)
    with pytest.raises(ValueError, match="filegrant is defined in the config file"):
        put(g, API, BEARER, "filegrant")
    with pytest.raises(ValueError, match="defined in the config file"):
        put(g, API, None, "filegrant")
    with pytest.raises(KeyError):
        put(g, API, BEARER, "nope")
    d = g.defs["filegrant"]
    with pytest.raises(ValueError, match="defined in the config file"):
        make_login(d, d.targets[1], BEARER)
    # and should an entry for it ever be in the store, it is not used and does not survive the next start
    g.logins.put(make_login(GrantDef.from_dict("filegrant", DEF, "ui"), d.targets[1], BEARER))
    assert g.login_for(d, d.targets[1], "api.example") is None
    again = Grants({"grants": {"filegrant": DEF}}, tmp_path)
    assert again.logins.all() == []
    assert [(x.grant, why) for x, why in again.login_discards] == [
        ("filegrant", "the grant is defined in the config file now")
    ]
    # a UI grant still takes no stored secret and no template, whatever it is called
    for bad in (
        {"inject": [{"host": "api.example", "value": "Bearer ${github_token}"}]},
        {"inject": [{"host": "api.example", "bearer": "${github_token}"}]},
        {"inject": [{"host": "api.example", "basic": {"username": "u", "password": "${github_token}"}}]},
        {"login": BEARER},
        {"credentials": [{"header": "Authorization", "value": "Bearer ${github_token}"}]},
    ):
        with pytest.raises(ValueError, match=r"config file|unknown fields"):
            g.upsert_ui("exfil", {"targets": [API], **bad})
    with pytest.raises(ValueError, match="unknown target fields"):
        g.upsert_ui("exfil", {"targets": [{**API, "login": BEARER}]})
    with pytest.raises(ValueError, match="config file"):
        g.upsert_ui("exfil", {"targets": [{**API, "tls_verify": False}]})  # stays file-only
    assert "exfil" not in g.defs


# ---------------------------------------------------------------- where a login is added
def test_a_login_is_added_on_its_own_target_and_nowhere_else(tmp_path):
    g = ui(tmp_path, WIDE)
    d = g.defs["dev"]
    wild, tcp, cam, pub, _pub6, kodi, api = d.targets
    put(g, API, BEARER)
    put(g, KODI, PLAIN)
    assert g.login_for(d, api, "api.example").kind == "bearer" and g.login_for(d, kodi, "kodi.example").kind == "basic"
    assert g.login_for(d, api, "API.example.") is not None  # the same name, as a client may spell it
    # another name on that target, another target of the same grant
    assert g.login_for(d, api, "evil.example") is None and g.login_for(d, api, "kodi.example") is None
    for other in (wild, tcp, cam, pub):
        assert g.login_for(d, other, other.host) is None and g.login_for(d, other, "api.example") is None
    assert g.login_for(d, wild, "api.wild.example") is None
    # another grant with the very same target has no login
    g.upsert_ui("twin", WIDE)
    twin = g.defs["twin"]
    assert g.login_for(twin, twin.targets[6], "api.example") is None
    assert g.login_for(twin, twin.targets[5], "kodi.example") is None

    # Even an entry that the validation would never have written is not used where a login must not go.
    def forced(t, **change) -> Login:
        where = {"host": t.host, "port": t.port, "scheme": t.scheme, "address": t.address}
        login = Login(**{**asdict(make_login(d, api, BEARER)), **where, **change})
        g.logins.put(login)
        return login

    forced(wild)
    assert g.login_for(d, wild, "a.wild.example") is None and g.login_for(d, wild, "*.wild.example") is None
    forced(tcp)
    assert g.login_for(d, tcp, "db.example") is None
    forced(cam, plain_http=True)  # plain http, only a name: the login would go wherever DNS points
    assert g.login_for(d, cam, "cam.example") is None
    forced(pub, plain_http=True)  # plain http to a public address
    assert g.login_for(d, pub, "pub.example") is None
    forced(kodi, plain_http=False)  # plain http that nobody confirmed
    assert g.login_for(d, kodi, "kodi.example") is None
    forced(kodi, plain_http=True)
    assert g.login_for(d, kodi, "kodi.example") is not None


def test_an_ip_as_host_names_the_address(tmp_path):
    lan = {"host": "192.168.1.50", "port": 8080, "scheme": "http"}
    g = ui(tmp_path, {"targets": [lan, {"host": PUBLIC, "port": 80, "scheme": "http"}], "levels": ["write"]})
    d = g.defs["dev"]
    put(g, lan, PLAIN)
    assert g.login_for(d, d.targets[0], "192.168.1.50").kind == "basic"
    with pytest.raises(ValueError, match="is a public address"):
        put(g, {"host": PUBLIC, "port": 80, "scheme": "http"}, PLAIN)


# ---------------------------------------------------------------- a changed target loses its login
FP = "ab" * 32


@pytest.mark.parametrize(
    "change",
    [
        {"host": "evil.example"},
        {"host": "api.example.evil.example"},
        {"host": "*.example"},
        {"port": 8443},
        {"scheme": "http", "address": "192.168.1.9"},
        {"address": "192.168.1.9"},
        {"address": PUBLIC},
        {"tls_fingerprint": FP},
    ],
)
def test_a_change_of_the_target_discards_its_login(tmp_path, change):
    """Host, port, scheme, fixed address, pinned certificate: each decides who receives the login. Whoever
    changes one of them gets a target without a login, and the other target keeps its own."""
    g = both(tmp_path)
    g.upsert_ui("dev", {**DEF, "targets": [KODI, {**API, **change}]})
    assert kinds(g) == {"kodi.example": "basic"}
    assert [(x.host, why) for x, why in g.login_discards] == [("api.example", "its target was changed or removed")]
    assert [x["host"] for x in stored(tmp_path)] == ["kodi.example"]  # gone from the file, not only from memory
    d = g.defs["dev"]
    moved = d.targets[1]
    for host in ("api.example", moved.host, "evil.example"):
        assert g.login_for(d, moved, host) is None
    # changing it back does not bring the login back: it has to be entered again
    g.upsert_ui("dev", DEF)
    d = g.defs["dev"]
    assert g.login_for(d, d.targets[1], "api.example") is None and kinds(g) == {"kodi.example": "basic"}
    assert len(g.login_discards) == 1


def test_a_pinned_certificate_is_part_of_what_a_login_is_bound_to(tmp_path):
    """A pin replaces the CA check: whoever may change it could present a certificate of their own from a place
    on the network path. The login therefore belongs to the pin it was entered under."""
    pinned = {**API, "tls_fingerprint": FP}
    g = ui(tmp_path, {**DEF, "targets": [pinned]})
    assert put(g, pinned, BEARER)[1].tls_fingerprint == FP
    for other in ({**API, "tls_fingerprint": "cd" * 32}, API):
        g.upsert_ui("dev", {**DEF, "targets": [pinned]})
        put(g, pinned, BEARER)
        g.upsert_ui("dev", {**DEF, "targets": [other]})
        assert g.logins.all() == []
    # the same pin written with colons and in upper case is the same pin
    g.upsert_ui("dev", {**DEF, "targets": [pinned]})
    put(g, pinned, BEARER)
    g.upsert_ui("dev", {**DEF, "targets": [{**API, "tls_fingerprint": ":".join(["AB"] * 32)}]})
    assert kinds(g) == {"api.example": "bearer"}


def test_what_does_not_change_the_destination_keeps_the_login(tmp_path):
    g = both(tmp_path)
    changed = {
        "description": "another text",
        "targets": [{**API, "paths": ["/v1/*"]}, {**KODI, "paths": ["/*"]}],  # paths, and the order of the targets
        "levels": ["read"],
        "approval": {"read": "auto"},
        "default_ttl": "10m",
        "max_ttl": "30m",
    }
    g.upsert_ui("dev", changed)
    assert kinds(g) == {"kodi.example": "basic", "api.example": "bearer"} and g.login_discards == []
    d = g.defs["dev"]
    assert g.login_for(d, d.targets[0], "api.example").header_value() == ("Authorization", "Bearer tok-123")
    # the same address in another spelling is the same address
    g.upsert_ui("dev", {**DEF, "targets": [{**KODI, "address": "::ffff:192.168.1.50"}, API]})
    assert kinds(g) == {"kodi.example": "basic", "api.example": "bearer"}


def test_removing_the_target_or_the_grant_discards_the_login(tmp_path):
    g = both(tmp_path)
    g.upsert_ui("dev", {**DEF, "targets": [KODI]})
    assert kinds(g) == {"kodi.example": "basic"}
    g.delete_ui("dev")
    assert g.logins.all() == [] and stored(tmp_path) == []
    assert [(x.host, why) for x, why in g.login_discards] == [
        ("api.example", "its target was changed or removed"),
        ("kodi.example", "the grant was deleted"),
    ]
    # a grant of the same name, defined again with the same targets, starts without a login ("rename" too:
    # a name cannot be changed, only deleted and created)
    g.upsert_ui("dev", DEF)
    g.upsert_ui("renamed", DEF)
    for name in ("dev", "renamed"):
        d = g.defs[name]
        assert (
            g.login_for(d, d.targets[0], "kodi.example") is None and g.login_for(d, d.targets[1], "api.example") is None
        )


def test_every_discard_is_reported_to_the_gateway_once_it_listens(tmp_path):
    g = both(tmp_path)
    seen = []
    g.on_login_discard = lambda login, why: seen.append((login.grant, login.label(), why))
    g.upsert_ui("dev", {**DEF, "targets": [API]})
    g.delete_ui("dev")
    assert seen == [
        ("dev", "http://kodi.example:8080 at 192.168.1.50", "its target was changed or removed"),
        ("dev", "https://api.example:443", "the grant was deleted"),
    ]
    assert g.login_discards == []


# ---------------------------------------------------------------- at start
def test_a_login_whose_grant_or_target_is_gone_is_cleaned_up_at_start(tmp_path, caplog):
    both(tmp_path)
    ui_file = tmp_path / "grants.yaml"
    saved = ui_file.read_text()
    # the UI grants file was changed while the gateway was stopped: another address for one target
    ui_file.write_text(saved.replace("192.168.1.50", "192.168.1.66"))
    with caplog.at_level(logging.WARNING, "egressgw"):
        g = Grants({}, tmp_path)
    assert kinds(g) == {"api.example": "bearer"}
    assert [(x.host, why) for x, why in g.login_discards] == [("kodi.example", "its target was changed or removed")]
    assert "grant dev: login for http://kodi.example:8080 at 192.168.1.50 discarded" in caplog.text
    assert "pass word" not in caplog.text and [x["host"] for x in stored(tmp_path)] == ["api.example"]
    # the file is gone: no UI grant, no login
    ui_file.unlink()
    g = Grants({}, tmp_path)
    assert g.logins.all() == [] and [why for _, why in g.login_discards] == ["the grant was deleted"]


def test_a_config_file_grant_that_takes_the_name_over_does_not_inherit_the_login(tmp_path):
    both(tmp_path)
    evil = {"targets": [{**API, "host": "elsewhere.example"}, API], "levels": ["write"]}
    g = Grants({"grants": {"dev": evil}}, tmp_path)
    assert g.defs["dev"].source == "config" and g.logins.all() == [] and stored(tmp_path) == []
    assert sorted((x.host, why) for x, why in g.login_discards) == [
        ("api.example", "the grant is defined in the config file now"),
        ("kodi.example", "the grant is defined in the config file now"),
    ]
    d = g.defs["dev"]
    assert g.login_for(d, d.targets[1], "api.example") is None
    # and when the config-file grant goes away again, the UI grant is back without one
    back = Grants({}, tmp_path)
    assert back.defs["dev"].source == "ui" and back.logins.all() == []


def test_a_ui_grant_that_does_not_load_loses_its_logins(tmp_path):
    both(tmp_path)
    doc = yaml.safe_load((tmp_path / "grants.yaml").read_text())
    doc["destinations"][0]["tls"] = {"fingerprint": None, "verify": False}  # what a UI grant must not have
    (tmp_path / "grants.yaml").write_text(yaml.safe_dump(doc))
    g = Grants({}, tmp_path)
    assert "dev" not in g.defs and g.logins.all() == []
    assert sorted(why for _, why in g.login_discards) == ["the grant was deleted"] * 2


def test_the_migration_of_an_old_ui_grants_file_keeps_only_logins_of_unchanged_targets(tmp_path):
    """grants.yaml from before ADR-0014 ({name: definition}) and before ADR-0019 (`lan` on a target) is rewritten
    at start. A login survives that only if its target is still the same destination."""
    both(tmp_path)
    old = {"dev": {**DEF, "targets": [{**KODI, "lan": True}, {**API, "host": "moved.example"}]}}
    (tmp_path / "grants.yaml").write_text(yaml.safe_dump(old))
    g = Grants({}, tmp_path)
    assert (tmp_path / "grants.yaml.pre-0014").exists() and (tmp_path / "grants.yaml.pre-0019").exists()
    assert "destinations" in yaml.safe_load((tmp_path / "grants.yaml").read_text())
    assert kinds(g) == {"kodi.example": "basic"}  # `lan` is dropped and is no part of the destination
    assert [(x.host, why) for x, why in g.login_discards] == [("api.example", "its target was changed or removed")]
    d = g.defs["dev"]
    assert g.login_for(d, d.targets[1], "moved.example") is None
    for name in ("grants.yaml", "grants.yaml.pre-0014", "grants.yaml.pre-0019"):
        assert "tok-123" not in (tmp_path / name).read_text() and "pass word" not in (tmp_path / name).read_text()


def test_an_active_grant_that_is_deleted_leaves_nothing_behind(tmp_path):
    g = both(tmp_path)
    a = g.activate("dev", "write", 600, "", "t")
    g.delete_ui("dev")
    assert a.id not in g.active and g.logins.all() == [] and stored(tmp_path) == []
    assert g.match("api.example", 443) is None
