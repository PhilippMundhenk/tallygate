"""Logins of UI grants end to end (#281): a real gateway and a real control plane, requests through the proxy.

A grant defined through the API (as the grant editor does) gets a login for one target. The upstream echo
servers answer with the Authorization header they received, so the tests see what really left the gateway."""

import base64
import json

import pytest

from .conftest import CONTROL_PASSWORD
from .helpers import Api, proxy_request, tls_request

pytestmark = pytest.mark.usefixtures("gateway")

OWN = {"Authorization": "Bearer agent-own", "Cookie": "a=b"}  # what the agent sends by itself


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def https_target(upstream, host="uilogin.test") -> dict:
    """The https echo upstream as a device with a self-signed certificate: fixed address, pinned certificate."""
    return {
        "host": host,
        "address": "127.0.0.1",
        "port": upstream["https"],
        "scheme": "https",
        "tls_fingerprint": upstream["fingerprint"],
    }


def lan_target(upstream) -> dict:
    """The plain-http echo "device" on 127.0.0.2, which plays the local network in these tests."""
    return {"host": "uilan.test", "address": "127.0.0.2", "port": upstream["lan"], "scheme": "http"}


def ref(t: dict) -> dict:
    return {k: t[k] for k in ("host", "port", "scheme", "address") if k in t}


def define(api, name, target, prefix=""):
    body = {"description": "e2e login", "targets": [target], "levels": ["read", "write"]}
    status, saved, _ = api.call("PUT", f"{prefix}/destinations/grant/{name}", body)
    assert status == 200, saved


def set_login(api, name, target, login, prefix=""):
    status, body, _ = api.call(
        "PUT", f"{prefix}/destinations/grant/{name}/login", {"target": ref(target), "login": login}
    )
    return status, body


def activate(gw, name):
    status, body, _ = gw["api"].call("POST", f"/grants/{name}/activate", {"level": "write", "by": "e2e"})
    assert status == 200, body


def delete(gw, name):
    gw["api"].call("DELETE", f"/destinations/grant/{name}")


def shown(gw, name) -> list:
    """How the targets of a grant log in, as the management API tells the UI."""
    _, g, _ = gw["api"].call("GET", "/grants")
    return [t.get("login") for d in g["defs"] if d["name"] == name for t in d["targets"]]


def login_events(gw) -> list[str]:
    _, events, _ = gw["api"].call("GET", "/events?limit=200&kind=admin&action=login")
    return [e["reason"] for e in events]


def https_auth(gw, upstream, host="uilogin.test"):
    status, body = tls_request(gw["ports"]["http"], f"{host}:{upstream['https']}", host, gw["ca"], "POST", "/x", OWN)
    return status, (json.loads(body)["auth"] if status == 200 else None)


def test_a_ui_grant_logs_in_with_basic_auth_and_a_changed_host_loses_the_login(gateway, upstream):
    api, t = gateway["api"], https_target(upstream)
    define(api, "uilogin", t)
    try:
        status, body = set_login(
            api, "uilogin", t, {"kind": "basic", "username": "e2e-user", "password": "e2e pass:word"}
        )
        assert status == 200 and body["login"] == {
            "kind": "basic",
            "set": True,
            "plain_http": False,
            "username": "e2e-user",
        }
        assert shown(gateway, "uilogin") == [body["login"]]
        activate(gateway, "uilogin")
        # the upstream gets the login the gateway built, not the header the agent sent
        assert https_auth(gateway, upstream) == (200, "Basic " + b64("e2e-user:e2e pass:word"))

        # the host of the target is changed through the API: the login is discarded with it
        moved = https_target(upstream, "uilogin2.test")
        define(api, "uilogin", moved)
        assert shown(gateway, "uilogin") == [None]
        assert any(
            e.startswith("grant uilogin: login for https://uilogin.test:") and "discarded: its target was changed" in e
            for e in login_events(gateway)
        )
        # the next request, to the new host, carries no login: what the agent sent passes as on any grant without one
        assert https_auth(gateway, upstream, "uilogin2.test") == (200, "Bearer agent-own")
        # and changing the host back does not bring it back
        define(api, "uilogin", t)
        assert shown(gateway, "uilogin") == [None]
        assert https_auth(gateway, upstream) == (200, "Bearer agent-own")
    finally:
        delete(gateway, "uilogin")
    assert shown(gateway, "uilogin") == []


def test_a_plain_http_device_gets_the_login_only_with_the_confirmation(gateway, upstream):
    api, t = gateway["api"], lan_target(upstream)
    hp = f"uilan.test:{upstream['lan']}"
    define(api, "uilan", t)
    try:
        basic = {"kind": "basic", "username": "kodi", "password": "local-only"}
        status, err = set_login(api, "uilan", t, basic)  # without "send it unencrypted": refused
        assert status == 400 and "plain HTTP" in err["error"]
        assert shown(gateway, "uilan") == [None]
        status, body = set_login(api, "uilan", t, {**basic, "plain_http": True})
        assert status == 200 and body["login"]["plain_http"] is True
        activate(gateway, "uilan")
        status, got = proxy_request(gateway["ports"]["http"], hp, "/jsonrpc", "POST", OWN)
        assert status == 200 and json.loads(got)["auth"] == "Basic " + b64("kodi:local-only")
        # by its address the device is not reachable through the grant (#236): nothing is added there
        status, _ = proxy_request(gateway["ports"]["http"], f"127.0.0.2:{upstream['lan']}", "/jsonrpc", "POST", OWN)
        assert status in (403, 502)
        # removed again: the agent's own header passes, as on the target before it had a login
        assert set_login(api, "uilan", t, {"kind": "none"}) == (200, {**body, "login": None})
        status, got = proxy_request(gateway["ports"]["http"], hp, "/jsonrpc", "POST", OWN)
        assert status == 200 and json.loads(got)["auth"] == "Bearer agent-own"
        # a target that is only a name, or one with a public address, takes no login over plain http
        for name, target in (
            ("uilan-name", {"host": "uilan-name.test", "port": upstream["lan"], "scheme": "http"}),
            ("uilan-pub", {**t, "host": "uilan-pub.test", "address": "93.184.216.34"}),
        ):
            define(api, name, target)
            status, err = set_login(api, name, target, {**basic, "plain_http": True})
            assert status == 400, err
            delete(gateway, name)
    finally:
        delete(gateway, "uilan")


def test_a_login_that_names_a_stored_secret_is_sent_as_text(gateway, upstream):
    """Threat T34 through the new feature: the value `${github_token}` must reach the upstream as these
    characters, never as the secret of that name that the gateway holds."""
    api, t = gateway["api"], https_target(upstream, "uiliteral.test")
    assert api.call("PUT", "/secrets/e2e_login_probe", {"value": "stored-value-e2e"})[0] == 200
    _, names, _ = api.call("GET", "/secrets")
    assert "e2e_login_probe" in names["names"]
    define(api, "uiliteral", t)
    try:
        activate(gateway, "uiliteral")
        for login, expected in (
            ({"kind": "bearer", "token": "${e2e_login_probe}"}, "Bearer ${e2e_login_probe}"),
            ({"kind": "bearer", "token": "${github_token}"}, "Bearer ${github_token}"),
            (
                {"kind": "header", "header": "Authorization", "value": "Basic ${b64:u:${e2e_login_probe}}"},
                "Basic ${b64:u:${e2e_login_probe}}",
            ),
            (
                {"kind": "basic", "username": "u", "password": "${e2e_login_probe}"},
                "Basic " + b64("u:${e2e_login_probe}"),
            ),
        ):
            assert set_login(api, "uiliteral", t, login)[0] == 200
            status, auth = https_auth(gateway, upstream, "uiliteral.test")
            assert (status, auth) == (200, expected)
            assert "stored-value-e2e" not in auth and b64("stored-value-e2e") not in auth
        # a UI grant still cannot name a stored secret the config-file way
        inject = [{"host": "uiliteral.test", "value": "Bearer ${e2e_login_probe}"}]
        body = {"targets": [t], "levels": ["write"], "inject": inject}
        status, err, _ = api.call("PUT", "/destinations/grant/uiliteral", body)
        assert status == 400 and "config file" in err["error"]
    finally:
        delete(gateway, "uiliteral")
        api.call("PUT", "/secrets/e2e_login_probe", {"value": ""})


# ---------------------------------------------------------------- through the control plane, and the agent's view
@pytest.fixture
def ui(control):
    api = Api(control["base"], csrf_header="X-Tallygate")
    status, _, headers = api.call("POST", "/login", form={"password": CONTROL_PASSWORD})
    assert status == 302 and headers["Location"].endswith("/")
    return api


def test_the_relay_takes_a_login_only_with_a_session_and_the_agent_sees_nothing(ui, control, gateway, upstream):
    t = https_target(upstream, "uirelay.test")
    secret = "relay-token-in-no-answer"
    login = {"kind": "bearer", "token": secret}
    path = "/api/gw/destinations/grant/uirelay/login"
    define(ui, "uirelay", t, "/api/gw")
    try:
        # no session; a session without the CSRF header; a session from another origin
        anon = Api(control["base"], csrf_header="X-Tallygate")
        assert anon.call("PUT", path, {"target": ref(t), "login": login})[0] == 401
        no_header = Api(ui.base)
        no_header.jar, no_header.opener = ui.jar, ui.opener
        assert no_header.call("PUT", path, {"target": ref(t), "login": login})[1] == {"error": "csrf check failed"}
        status, data, _ = ui.call("PUT", path, {"target": ref(t), "login": login}, {"Origin": "https://evil.example"})
        assert status == 403 and data == {"error": "csrf check failed"}
        assert shown(gateway, "uirelay") == [None]
        # the relay allows this one method on this one path
        for method in ("GET", "DELETE", "POST"):
            assert ui.call(method, path, {})[0] == 404, method
        assert ui.call("PUT", path + "/value", {})[0] == 404

        status, body = set_login(ui, "uirelay", t, login, "/api/gw")
        assert status == 200 and body["login"] == {"kind": "bearer", "set": True, "plain_http": False}
        assert any(e.endswith("set: bearer token by web:admin") for e in login_events(gateway))  # who and what
        # no answer of the UI's API has the value
        for sub in ("/grants", "/model", "/access", "/policy/export", "/events?limit=100", "/secrets", "/info"):
            status, data, _ = ui.call("GET", "/api/gw" + sub)
            assert status == 200 and secret not in json.dumps(data), sub
        assert shown(gateway, "uirelay") == [body["login"]]
        # the agent's API shows the grant and nothing about its login
        status, catalog, _ = gateway["agent"].call("GET", "/v1/grants")
        entry = next(g for g in catalog["grants"] if g["name"] == "uirelay")
        assert set(entry) == {"name", "description", "levels", "default_ttl", "max_ttl", "targets"}
        assert entry["targets"] == [f"https://uirelay.test:{upstream['https']}"]
        text = json.dumps(entry)
        assert secret not in text and "login" not in text.replace("e2e login", "") and "bearer" not in text.lower()
        for route in ("/v1/grants/uirelay/login", "/v1/logins", "/destinations/grant/uirelay/login"):
            assert gateway["agent"].call("PUT", route, {"target": ref(t), "login": login})[0] in (404, 405), route
        # and it works: the upstream receives the token
        activate(gateway, "uirelay")
        assert https_auth(gateway, upstream, "uirelay.test") == (200, f"Bearer {secret}")
        # deleting the grant in the UI removes the login from the gateway's file
        assert ui.call("DELETE", "/api/gw/destinations/grant/uirelay")[0] == 200
        stored = json.loads((gateway["data"] / "grant-credentials.json").read_text())
        assert all(x["grant"] != "uirelay" for x in stored["logins"]) and secret not in json.dumps(stored)
        assert (gateway["data"] / "grant-credentials.json").stat().st_mode & 0o777 == 0o600
    finally:
        delete(gateway, "uirelay")
