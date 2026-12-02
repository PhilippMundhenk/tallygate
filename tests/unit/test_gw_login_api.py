"""Logins of UI grants (#281) on a real Gateway object: what a request gets (model.py), the management API
(write-only, every write path that can change a target), the agent API, the log.

Threat T34 is the property: a UI session or the API token must not be able to send a stored credential to a
destination of its choosing. test_gw_logins.py has the store and the validation."""

import asyncio
import base64
import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "gateway"))

pytest.importorskip("mitmproxy")
pytest.importorskip("aiohttp")

from aiohttp.test_utils import TestClient, TestServer

from egressgw import agentapi, api, core
from egressgw.grants import GrantDef
from egressgw.logins import make_login
from egressgw.model import Req, Verdict

TOKEN = "t" * 32
PRESETS = Path(__file__).resolve().parents[2] / "gateway" / "presets"
STORED = "stored-secret-that-stays-where-it-is"
PASSWORD = "p4ss-w0rd-in-no-answer"
KEY = "k3y-in-no-answer"
PUBLIC = "93.184.216.34"
KODI = {"host": "kodi.example", "address": "192.168.1.50", "port": 8080, "scheme": "http", "paths": ["/jsonrpc"]}
CLOUD = {"host": "cloud.example", "port": 443, "scheme": "https", "paths": ["/api/*"]}
WILD = {"host": "*.wild.example", "port": 443, "scheme": "https", "paths": ["/*"]}
GRANT = {
    "description": "devices",
    "targets": [KODI, CLOUD, WILD],
    "levels": ["read", "write"],
    "approval": {"read": "ask", "write": "ask"},
}
BASIC = {"kind": "basic", "username": "media-user", "password": PASSWORD, "plain_http": True}
HEADER = {"kind": "header", "header": "X-Api-Key", "value": KEY}
FILEGRANT = {
    "targets": [{"host": "nas.example", "port": 443}],
    "levels": ["write"],
    "inject": [{"host": "nas.example", "value": "Bearer ${tok}"}],
}
CONFIG = {"inject": [{"host": "api.example", "value": "Bearer ${tok}"}], "grants": {"filegrant": FILEGRANT}}
NAMES = ("cloud.example", "moved.example", "nas.example")


def start(tmp_path, monkeypatch, config=CONFIG):
    """A gateway on this data directory (again: a restart)."""
    monkeypatch.setattr(core, "DATA_DIR", tmp_path)
    monkeypatch.setattr(core, "CONFIG_PATH", tmp_path / "config.yaml")
    monkeypatch.setattr(core, "PRESET_DIR", PRESETS)
    monkeypatch.setattr(core, "CA_EXPORT", tmp_path / "ca")
    monkeypatch.setattr(core, "STATIC_HOSTS", {})
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(config))
    if not (tmp_path / "policy.yaml").exists():
        (tmp_path / "policy.yaml").write_text(
            yaml.safe_dump(
                {"default": "ask", "seeded": [], "rules": [{"id": "ok", "action": "allow", "host": "ok.example"}]}
            )
        )
    g = core.Gateway()
    g.api_token = TOKEN

    async def resolve(host, port):  # no DNS in a unit test: these names are public, every other one is unknown
        if host not in NAMES:
            raise OSError("nxdomain")
        return [PUBLIC]

    g.resolve = resolve
    for name in ("tok", "github_token"):
        g.secrets.set(name, STORED)
    return g


@pytest.fixture
def gw(tmp_path, monkeypatch):
    return start(tmp_path, monkeypatch)


def call(app, method, path, body=None, headers=None, parse=True):
    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.request(method, path, json=body, headers=headers or {})
            return r.status, (await r.json() if parse else await r.text())

    return asyncio.run(go())


def admin(gw, method, path, body=None, by="web:admin", parse=True):
    headers = {"Authorization": f"Bearer {TOKEN}", "X-Tallygate-By": by}
    return call(api.build_app(gw), method, path, body, headers, parse)


def agent(gw, method, path, body=None):
    return call(agentapi.build_app(gw), method, path, body)


def ref(t: dict) -> dict:
    return {k: t[k] for k in ("host", "port", "scheme", "address") if k in t}


def set_login(gw, t, login, name="dev"):
    return admin(gw, "PUT", f"/destinations/grant/{name}/login", {"target": ref(t), "login": login})


def define(gw, definition=GRANT, name="dev"):
    status, body = admin(gw, "PUT", f"/destinations/grant/{name}", definition)
    assert status == 200, body


def logged_in(gw):
    """The UI grant `dev` with a login on its plain-http device and on its https API."""
    define(gw)
    assert set_login(gw, KODI, BASIC)[0] == 200
    assert set_login(gw, CLOUD, HEADER)[0] == 200


def logins(gw) -> dict:
    return {x.host: x.kind for x in gw.grants.logins.all()}


def login_events(gw) -> list[str]:
    return [e["reason"] for e in reversed(gw.events.recent(100, kind="admin", action="login"))]


def carry(gw, name="dev", i=0, level="write", host=None) -> Verdict:
    """The verdict of a connection that target `i` of the (now active) grant carries."""
    a = gw.grants.activate(name, level, 600, "", "t")
    t = gw.grants.defs[name].targets[i]
    return Verdict(host or t.host, t.port, a.id, t)


def req(method, path, host, scheme="https"):
    return Req(method, scheme, path, host, host)


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


KODI_BASIC = ("Authorization", "Basic " + b64(f"media-user:{PASSWORD}"))
DISCARDED = "discarded: its target was changed or removed. Enter it again in the grant editor if it is still needed"


# ---------------------------------------------------------------- what a request gets
def test_the_login_is_added_on_its_target_and_the_agents_own_credentials_are_removed(gw):
    logged_in(gw)
    check = gw.access.check
    out = check(carry(gw, i=1), req("POST", "/api/items", "cloud.example"))
    assert out.refuse is None and out.add == [("X-Api-Key", KEY)]
    assert {"Authorization", "Cookie", "X-Api-Key"} <= set(out.strip)  # what the agent sent itself is not forwarded
    out = check(carry(gw, i=0), req("POST", "/jsonrpc", "kodi.example", "http"))
    assert out.refuse is None and out.add == [KODI_BASIC] and {"Authorization", "Cookie"} <= set(out.strip)
    # the limits of the grant decide first: nothing is added to a request that does not go out
    for v, r in (
        (carry(gw, i=1), req("POST", "/admin", "cloud.example")),  # another path
        (carry(gw, i=1), req("POST", "/api/items", "evil.example")),  # another Host
        (carry(gw, i=1), req("POST", "/api/items", "cloud.example", "http")),  # plain http to the https target
        (carry(gw, i=0), req("POST", "/jsonrpc", "192.168.1.50", "http")),  # the address instead of the name
        (carry(gw, i=1, level="read"), req("POST", "/api/items", "cloud.example")),  # a write on the read level
    ):
        out = check(v, r)
        assert out.refuse is not None and out.add == []
    # the wildcard target of the same grant, and a connection the wildcard target carries, get nothing
    out = check(carry(gw, i=2, host="a.wild.example"), req("GET", "/", "a.wild.example"))
    assert out.refuse is None and out.add == [] and out.strip == ()
    # another grant for the very same destination has no login: the login belongs to grant and target
    define(gw, {**GRANT, "targets": [CLOUD]}, "twin")
    out = check(carry(gw, "twin"), req("POST", "/api/items", "cloud.example"))
    assert out.refuse is None and out.add == [] and out.strip == ()
    # a config-file grant keeps its own way: the stored secret, rendered from its template
    out = check(carry(gw, "filegrant"), req("GET", "/", "nas.example"))
    assert out.add == [("Authorization", f"Bearer {STORED}")]


@pytest.mark.parametrize("text", ["${tok}", "${github_token}", "${b64:x:${github_token}}", "Bearer ${tok}"])
def test_a_login_that_names_a_stored_secret_is_sent_as_that_text(gw, text):
    """T34 through the new door: a UI session enters `${github_token}` as the value for a destination of its
    choosing. The gateway knows a secret of that name, and must send the text, never the secret."""
    define(gw)
    assert gw.secrets.get("tok") == STORED and gw.secrets.get("github_token") == STORED
    check = gw.access.check
    r = req("GET", "/api/x", "cloud.example")
    assert set_login(gw, CLOUD, {"kind": "bearer", "token": text})[0] == 200
    assert check(carry(gw, i=1), r).add == [("Authorization", "Bearer " + text)]
    assert set_login(gw, CLOUD, {"kind": "header", "header": "Authorization", "value": text})[0] == 200
    assert check(carry(gw, i=1), r).add == [("Authorization", text)]
    assert set_login(gw, CLOUD, {"kind": "basic", "username": "u", "password": text})[0] == 200
    out = check(carry(gw, i=1), r)
    assert out.add == [("Authorization", "Basic " + b64("u:" + text))]
    assert STORED not in json.dumps(out.add) and b64(STORED) not in json.dumps(out.add)
    assert b64("u:" + STORED) not in json.dumps(out.add)


def test_a_login_in_the_store_is_not_added_where_the_validation_would_not_have_put_it(gw):
    """Defence in depth: even with an entry in the store, plain http gets a login only where it was confirmed
    for a target that names an address that is not public."""
    targets = [
        KODI,
        {"host": "cam.example", "port": 80, "scheme": "http"},  # only a name
        {"host": "pub.example", "address": PUBLIC, "port": 80, "scheme": "http"},  # a public address
    ]
    define(gw, {**GRANT, "targets": targets})
    d = gw.grants.defs["dev"]
    https = GrantDef.from_dict("dev", {**GRANT, "targets": [CLOUD]}, "ui")
    template = make_login(https, https.targets[0], {"kind": "bearer", "token": KEY})

    def forced(i, plain) -> list:
        t = d.targets[i]
        where = {"host": t.host, "port": t.port, "scheme": t.scheme, "address": t.address, "plain_http": plain}
        gw.grants.logins.put(type(template)(**{**template.__dict__, **where}))
        return gw.access.check(carry(gw, i=i), req("GET", "/jsonrpc", t.host, "http")).add

    assert forced(0, False) == [] and forced(1, True) == [] and forced(2, True) == []
    assert forced(0, True) == [("Authorization", f"Bearer {KEY}")]


def test_revoking_or_deleting_a_grant_with_a_login_leaves_nothing_usable(gw):
    logged_in(gw)
    v = carry(gw, i=1)
    r = req("GET", "/api/x", "cloud.example")
    assert gw.access.check(v, r).add == [("X-Api-Key", KEY)]
    gw.revoke_grant(v.grant, "t")
    out = gw.access.check(v, r)  # a connection that is still open
    assert out.refuse == "grant expired or revoked" and out.add == []
    # the emergency stop revokes every grant: the same
    v = carry(gw, i=0)
    api.emergency_stop(gw, "t")
    out = gw.access.check(v, req("POST", "/jsonrpc", "kodi.example", "http"))
    assert out.refuse == "grant expired or revoked" and out.add == [] and gw.grants.active == {}
    # an expired grant
    v = carry(gw, i=1)
    out = gw.access.check(v, r, now=gw.grants.active[v.grant].expires + 1)
    assert out.refuse == "grant expired or revoked" and out.add == []
    # deleted: the logins are gone from the store and from the file, and the open connection gets nothing
    assert admin(gw, "DELETE", "/destinations/grant/dev")[0] == 200
    assert gw.grants.logins.all() == [] and gw.access.check(v, r).add == []
    assert json.loads((core.DATA_DIR / "grant-credentials.json").read_text())["logins"] == []
    assert [e for e in login_events(gw) if "discarded" in e] == [
        "grant dev: login for http://kodi.example:8080 at 192.168.1.50 discarded: the grant was deleted. "
        "Enter it again in the grant editor if it is still needed",
        "grant dev: login for https://cloud.example:443 discarded: the grant was deleted. "
        "Enter it again in the grant editor if it is still needed",
    ]


# ---------------------------------------------------------------- the route
def test_setting_replacing_and_removing_a_login(gw):
    define(gw)
    status, body = set_login(gw, KODI, BASIC)
    assert status == 200 and body == {
        "grant": "dev",
        "target": KODI,
        "login": {"kind": "basic", "set": True, "plain_http": True, "username": "media-user"},
    }
    status, body = set_login(gw, KODI, {"kind": "bearer", "token": KEY, "plain_http": True})
    assert status == 200 and body["login"] == {"kind": "bearer", "set": True, "plain_http": True}
    status, body = set_login(gw, CLOUD, HEADER)
    assert status == 200 and body["login"] == {
        "kind": "header",
        "set": True,
        "plain_http": False,
        "header": "X-Api-Key",
    }
    assert logins(gw) == {"kodi.example": "bearer", "cloud.example": "header"}
    status, body = set_login(gw, KODI, {"kind": "none"})
    assert status == 200 and body["login"] is None and logins(gw) == {"cloud.example": "header"}
    assert set_login(gw, KODI, None) == (200, {"grant": "dev", "target": KODI, "login": None})  # nothing there
    assert set_login(gw, CLOUD, None)[0] == 200 and logins(gw) == {}
    assert login_events(gw) == [
        "grant dev: login for http://kodi.example:8080 set: basic auth as media-user (plain HTTP, unencrypted) "
        "by web:admin",
        "grant dev: login for http://kodi.example:8080 replaced: bearer token (plain HTTP, unencrypted) by web:admin",
        "grant dev: login for https://cloud.example:443 set: header X-Api-Key by web:admin",
        "grant dev: login for http://kodi.example:8080 removed by web:admin",
        "grant dev: login for https://cloud.example:443 removed by web:admin",
    ]
    assert PASSWORD not in json.dumps(login_events(gw)) and KEY not in json.dumps(login_events(gw))


def test_what_the_route_refuses(gw):
    define(gw)
    assert set_login(gw, KODI, BASIC, "nope") == (404, {"error": "not found"})
    status, err = set_login(gw, {"host": "nas.example", "port": 443}, HEADER, "filegrant")
    assert status == 400 and "filegrant is defined in the config file" in err["error"]
    for target, login, message in (
        (CLOUD, {"kind": "bearer", "token": "a\r\nX-Evil: 1"}, "printable characters"),
        (CLOUD, {"kind": "header", "header": "Host", "value": "evil.example"}, "routes or frames a request"),
        (CLOUD, {"kind": "bearer", "token": "t", "secret": "github_token"}, "unknown fields for bearer"),
        ({**CLOUD, "host": "evil.example"}, HEADER, "dev has no target https://evil.example:443"),
        (KODI, {**BASIC, "plain_http": False}, "this target is plain HTTP"),
        (WILD, HEADER, "needs an exact host"),
    ):
        status, err = set_login(gw, target, login)
        assert status == 400 and message in err["error"], err
        assert PASSWORD not in err["error"]
    status, err = admin(gw, "PUT", "/destinations/grant/dev/login", ["x"])
    assert status == 400 and "expected {target" in err["error"]
    assert logins(gw) == {} and login_events(gw) == []
    # one route, one method: nothing reads a login
    for method in ("GET", "POST", "PATCH", "DELETE"):
        assert admin(gw, method, "/destinations/grant/dev/login", {}, parse=False)[0] == 405, method
    assert call(api.build_app(gw), "PUT", "/destinations/grant/dev/login", {"target": ref(CLOUD), "login": HEADER}) == (
        401,
        {"error": "unauthorized"},
    )  # without the API token


def test_no_route_returns_a_value_and_the_agent_sees_nothing_at_all(gw):
    queue: asyncio.Queue = asyncio.Queue()
    gw.subscribers.add(queue)  # what the UI's live stream gets
    logged_in(gw)
    status, g = admin(gw, "GET", "/grants")
    dev = next(d for d in g["defs"] if d["name"] == "dev")
    assert [t["login"] for t in dev["targets"]] == [
        {"kind": "basic", "set": True, "plain_http": True, "username": "media-user"},
        {"kind": "header", "set": True, "plain_http": False, "header": "X-Api-Key"},
        None,
    ]
    assert g["logins_error"] is None and "inject" in dev and dev["inject"] == []
    filegrant = next(d for d in g["defs"] if d["name"] == "filegrant")
    assert "login" not in filegrant["targets"][0]  # a config-file grant has inject entries, not a login
    rows = {r["host"]: r for r in admin(gw, "GET", "/access")[1]["rows"]}
    assert rows["kodi.example"]["grants"][0]["credentials"] is True
    assert rows["cloud.example"]["grants"][0]["credentials"] is True
    assert rows["*.wild.example"]["grants"][0]["credentials"] is False
    paths = [
        "/grants", "/model", "/access", "/policy", "/policy/export", "/policy/history", "/events?limit=500",
        "/events/summary", "/destinations", "/destinations/detail?host=kodi.example&port=8080", "/info", "/secrets",
        "/settings", "/never-reachable", "/learning", "/rules/stats", "/suggestions", "/availability", "/pending",
        "/presets?details=1",
    ]  # fmt: skip
    paths += [f"/policy/history/{v['id']}" for v in admin(gw, "GET", "/policy/history")[1]["versions"]]
    for path in paths:
        status, data = admin(gw, "GET", path)
        text = json.dumps(data)
        assert status == 200, path
        assert PASSWORD not in text and KEY not in text and b64(f"media-user:{PASSWORD}") not in text, path
    published = []
    while not queue.empty():
        published.append(queue.get_nowait())
    assert published and PASSWORD not in json.dumps(published) and KEY not in json.dumps(published)
    # the model and the export do not even say that there is a login
    for path in ("/model", "/policy/export", "/policy"):
        text = json.dumps(admin(gw, "GET", path)[1])
        assert "media-user" not in text and "X-Api-Key" not in text and "login" not in text, path
    # the agent: the catalog, a request for the grant and its status say nothing about credentials
    status, catalog = agent(gw, "GET", "/v1/grants")
    entry = next(x for x in catalog["grants"] if x["name"] == "dev")
    assert status == 200 and set(entry) == {"name", "description", "levels", "default_ttl", "max_ttl", "targets"}
    assert entry["targets"] == [
        "http://kodi.example:8080 /jsonrpc",
        "https://cloud.example:443 /api/*",
        "https://*.wild.example:443",
    ]
    status, asked = agent(gw, "POST", "/v1/grants/dev/request", {"level": "read", "reason": "look"})
    seen = [catalog, asked, agent(gw, "GET", f"/v1/requests/{asked['id']}")[1]]
    for word in (PASSWORD, KEY, "media-user", "X-Api-Key", "login", "basic", "credential", "Authorization", "plain"):
        assert word not in json.dumps(seen), word


# ---------------------------------------------------------------- every write path that can change a target
def destination(t: dict, name="dev") -> dict:
    """One target of a grant in the destination form (POST /destinations, PATCH /destinations/grant:<name>)."""
    d = {
        "match": {"host": t["host"], "port": t["port"]},
        "access": "request",
        "scheme": t["scheme"],
        "paths": t["paths"],
        "request": {"name": name, "levels": ["read", "write"]},
    }
    if t.get("address"):
        d["address"] = t["address"]
    return d


def test_put_with_a_changed_target_discards_that_login_and_keeps_the_other(gw):
    logged_in(gw)
    define(gw, {**GRANT, "description": "another text", "targets": [KODI, {**CLOUD, "paths": ["/v2/*"]}]})
    assert logins(gw) == {"kodi.example": "basic", "cloud.example": "header"}  # paths and text: the same destination
    define(gw, {**GRANT, "targets": [KODI, {**CLOUD, "host": "moved.example"}]})
    assert logins(gw) == {"kodi.example": "basic"}
    out = gw.access.check(carry(gw, i=1), req("GET", "/api/x", "moved.example"))
    assert out.refuse is None and out.add == [] and out.strip == ()  # the new destination gets no login
    define(gw)  # back to the old host: the login does not come back
    assert gw.access.check(carry(gw, i=1), req("GET", "/api/x", "cloud.example")).add == []
    assert gw.access.check(carry(gw, i=0), req("POST", "/jsonrpc", "kodi.example", "http")).add == [KODI_BASIC]
    define(gw, {**GRANT, "targets": [{**KODI, "address": "192.168.1.66"}, CLOUD]})  # the device's address
    assert logins(gw) == {}
    assert [e for e in login_events(gw) if "discarded" in e] == [
        f"grant dev: login for https://cloud.example:443 {DISCARDED}",
        f"grant dev: login for http://kodi.example:8080 at 192.168.1.50 {DISCARDED}",
    ]
    # an old client that sends a login inside the definition, or a secret template: refused, nothing changes
    for bad in (
        {**GRANT, "targets": [{**CLOUD, "login": HEADER}]},
        {**GRANT, "login": HEADER},
        {**GRANT, "inject": [{"host": "cloud.example", "value": "Bearer ${github_token}"}]},
        {**GRANT, "inject": [{"host": "cloud.example", "bearer": "${github_token}"}]},
        {**GRANT, "targets": [{**CLOUD, "tls_verify": False}]},
    ):
        assert admin(gw, "PUT", "/destinations/grant/dev", bad)[0] == 400
        assert admin(gw, "PUT", "/destinations/grant/other", bad)[0] == 400
    assert "other" not in gw.grants.defs and gw.grants.defs["dev"].targets[0].address == "192.168.1.66"


def test_patch_post_and_delete_of_the_destination_form_discard_too(gw):
    logged_in(gw)
    # PATCH with the same single target: the other targets are removed with their logins
    assert admin(gw, "PATCH", "/destinations/grant:dev", destination(CLOUD))[0] == 200
    assert logins(gw) == {"cloud.example": "header"}
    # PATCH with a changed host
    assert admin(gw, "PATCH", "/destinations/grant:dev", destination({**CLOUD, "host": "moved.example"}))[0] == 200
    assert logins(gw) == {}
    # POST /destinations with the name of an existing UI grant replaces it
    logged_in(gw)
    assert admin(gw, "POST", "/destinations", destination({**CLOUD, "port": 8443}))[0] == 201
    assert logins(gw) == {}
    # a credential in the destination form is refused as before
    bad = {**destination(CLOUD), "credentials": [{"header": "Authorization", "value": "Bearer ${github_token}"}]}
    assert admin(gw, "POST", "/destinations", bad)[0] == 400
    assert admin(gw, "PATCH", "/destinations/grant:dev", bad)[0] == 400
    # DELETE by destination id
    logged_in(gw)
    assert admin(gw, "DELETE", "/destinations/grant:dev") == (200, {"ok": True})
    assert logins(gw) == {} and "dev" not in gw.grants.defs
    # a grant of the same name defined again has no login, and the route for a deleted grant is a 404
    assert set_login(gw, CLOUD, HEADER)[0] == 404
    define(gw)
    assert gw.access.check(carry(gw, i=1), req("GET", "/api/x", "cloud.example")).add == []


def test_an_import_never_carries_a_login_and_discards_those_of_changed_targets(gw):
    logged_in(gw)
    exported = admin(gw, "GET", "/policy/export")[1]["yaml"]
    assert "login" not in exported and KEY not in exported and "media-user" not in exported
    doc = yaml.safe_load(exported)
    assert set(doc["grants"]["dev"]) == {"description", "targets", "levels", "approval", "default_ttl", "max_ttl"}
    # the same grants imported again: nothing changed, the logins stay where they are
    status, done = admin(gw, "POST", "/policy/import", {"yaml": exported, "apply": True})
    assert status == 200 and done["applied"] and logins(gw) == {"kodi.example": "basic", "cloud.example": "header"}
    # an import cannot bring a login or a secret template: refused as a whole
    for change in (
        {"targets": [KODI, {**CLOUD, "login": HEADER}, WILD]},
        {"login": HEADER},
        {"inject": [{"host": "cloud.example", "value": "Bearer ${github_token}"}]},
    ):
        bad = {**doc, "grants": {"dev": {**doc["grants"]["dev"], **change}}}
        status, err = admin(gw, "POST", "/policy/import", {"yaml": yaml.safe_dump(bad), "apply": True})
        assert status == 400, err
    assert logins(gw) == {"kodi.example": "basic", "cloud.example": "header"}
    # a preview changes nothing
    moved = {**doc, "grants": {"dev": {**doc["grants"]["dev"], "targets": [KODI, {**CLOUD, "host": "moved.example"}]}}}
    status, preview = admin(gw, "POST", "/policy/import", {"yaml": yaml.safe_dump(moved)})
    assert status == 200 and preview["grants"]["changed"] == ["dev"] and len(logins(gw)) == 2
    # applied: the login of the target that changed is discarded, the import brings none for the new one
    status, done = admin(gw, "POST", "/policy/import", {"yaml": yaml.safe_dump(moved), "apply": True})
    assert status == 200 and done["applied"] and logins(gw) == {"kodi.example": "basic"}
    assert gw.access.check(carry(gw, i=1), req("GET", "/api/x", "moved.example")).add == []
    assert login_events(gw)[-1] == f"grant dev: login for https://cloud.example:443 {DISCARDED}"


def test_restoring_a_policy_version_does_not_touch_grants_or_logins(gw):
    """The policy history holds rules and the mode, never grants: a restore can neither bring back a target
    nor a login."""
    logged_in(gw)
    assert admin(gw, "PATCH", "/policy", {"default": "deny"})[0] == 200
    define(gw, {**GRANT, "targets": [KODI, {**CLOUD, "host": "moved.example"}]})
    versions = admin(gw, "GET", "/policy/history")[1]["versions"]
    for v in versions:
        text = json.dumps(admin(gw, "GET", f"/policy/history/{v['id']}")[1])
        assert "kodi.example" not in text and "login" not in text and KEY not in text
    assert admin(gw, "POST", f"/policy/history/{versions[-1]['id']}/restore")[0] == 200
    assert gw.policy.default == "ask" and logins(gw) == {"kodi.example": "basic"}
    assert gw.grants.defs["dev"].targets[1].host == "moved.example"


# ---------------------------------------------------------------- at start
def test_a_restart_keeps_the_logins_of_unchanged_targets(tmp_path, monkeypatch):
    first = start(tmp_path, monkeypatch)
    logged_in(first)
    again = start(tmp_path, monkeypatch)
    assert logins(again) == {"kodi.example": "basic", "cloud.example": "header"}
    assert again.access.check(carry(again, i=1), req("GET", "/api/x", "cloud.example")).add == [("X-Api-Key", KEY)]
    assert not [e for e in login_events(again) if "discarded" in e]


def test_a_config_file_grant_that_takes_the_name_over_gets_no_login_and_the_log_says_so(tmp_path, monkeypatch):
    first = start(tmp_path, monkeypatch)
    logged_in(first)
    takeover = {"targets": [{**CLOUD, "host": "elsewhere.example"}, CLOUD], "levels": ["write"]}
    again = start(tmp_path, monkeypatch, {**CONFIG, "grants": {**CONFIG["grants"], "dev": takeover}})
    assert again.grants.defs["dev"].source == "config" and logins(again) == {}
    for i, host in ((0, "elsewhere.example"), (1, "cloud.example")):
        out = again.access.check(carry(again, i=i), req("GET", "/api/x", host))
        assert out.refuse is None and out.add == []
    discarded = sorted(e for e in login_events(again) if "discarded" in e)
    assert discarded == [
        "grant dev: login for http://kodi.example:8080 at 192.168.1.50 discarded: the grant is defined in the "
        "config file now. Enter it again in the grant editor if it is still needed",
        "grant dev: login for https://cloud.example:443 discarded: the grant is defined in the config file now. "
        "Enter it again in the grant editor if it is still needed",
    ]
    assert set_login(again, CLOUD, HEADER)[0] == 400  # and it takes none


def test_a_login_file_that_cannot_be_read_starts_the_gateway_without_logins_and_shows_it(tmp_path, monkeypatch):
    first = start(tmp_path, monkeypatch)
    logged_in(first)
    (tmp_path / "grant-credentials.json").write_text('{"logins": [{"grant": "dev", "secret"')
    again = start(tmp_path, monkeypatch)
    error = admin(again, "GET", "/grants")[1]["logins_error"]
    assert error == "grant-credentials.json cannot be read (JSONDecodeError): no login is added to any request"
    assert login_events(again)[-1] == f"logins of UI grants: {error}"
    assert logins(again) == {}
    out = again.access.check(carry(again, i=1), req("GET", "/api/x", "cloud.example"))
    assert out.refuse is None and out.add == [] and out.strip == ()  # the request goes out without a login
    # entering a login again ends the error
    assert set_login(again, CLOUD, HEADER)[0] == 200
    assert admin(again, "GET", "/grants")[1]["logins_error"] is None
    assert again.access.check(carry(again, i=1), req("GET", "/api/x", "cloud.example")).add == [("X-Api-Key", KEY)]
