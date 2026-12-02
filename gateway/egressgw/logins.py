"""Logins of UI grants (#281): a credential entered in the grant editor, bound to the target it was entered for.

A grant from the gateway config file names its credentials with `inject` and `${secret}` templates. A grant
defined in the UI cannot do that (threat T34: a UI session or the API token must not be able to send a STORED
secret to a host of its choosing). What it can have is a *login*: a user name and password, a bearer token or
one header, typed in for one target. It is kept here, apart from the named secrets, together with the target it
belongs to:

    grant name, host, port, scheme, fixed address, pinned certificate fingerprint

The gateway adds a login only to a request on a connection that is carried by exactly that target
(`Grants.login_for`). When a target changes in any of these, is removed, or its grant is deleted or taken over by
a config-file grant, the login is discarded (`Logins.reconcile`, run after every write of the UI grants and at
start): it has to be entered again. So whoever can write grants can send a login only to the destination it was
typed in for, which the person who typed it knew; nothing that is stored can be pointed somewhere else.

The values are write-only: nothing here returns one except `Login.header_value`, which the request path uses.
A login's text is sent as it is. It never goes through the `${name}` templates of `store.render`, so a value
that looks like `${github_token}` is that text, not the GitHub token.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from egressgw.policy import ip_addr
from egressgw.store import atomic_write

if TYPE_CHECKING:
    from egressgw.grants import GrantDef, Target

log = logging.getLogger("egressgw")

FORMAT = 1
KINDS = ("basic", "bearer", "header")
MAX_VALUE = 8192  # as for secrets
MAX_USERNAME = 256
HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
# Headers that say where a request goes or how its body is framed, and the hop-by-hop ones (RFC 9110 7.6.1):
# a login is a credential, it must not be a way to re-route or re-frame the agent's requests.
FORBIDDEN_HEADERS = frozenset(
    {
        "host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer",
        "expect", "via", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
        "x-forwarded-port", "x-real-ip", "http2-settings",
    }
)  # fmt: skip
FIELDS = {
    "basic": {"kind", "username", "password", "plain_http"},
    "bearer": {"kind", "token", "plain_http"},
    "header": {"kind", "header", "value", "plain_http"},
}
SECRET_FIELD = {"basic": "password", "bearer": "token", "header": "value"}


def header_allowed(name: str) -> bool:
    low = name.lower()
    return bool(HEADER_NAME.fullmatch(name)) and low not in FORBIDDEN_HEADERS and not low.startswith("proxy-")


def _text(what: str, v, limit: int) -> str:
    """A value that ends up in an HTTP header: text, not empty, bounded, and without any character that is not
    printable (CR, LF, NUL, other control characters, line and paragraph separators): no header injection."""
    if not isinstance(v, str) or not v:
        raise ValueError(f"login: {what} is missing")
    if len(v) > limit or not v.isprintable():
        raise ValueError(f"login: {what} must be at most {limit} printable characters (no line breaks)")
    return v


@dataclass(frozen=True)
class Login:
    grant: str
    host: str
    port: int
    scheme: str
    address: str | None
    tls_fingerprint: str | None
    kind: str  # basic | bearer | header
    header: str
    username: str
    secret: str = field(repr=False)  # never in a log line or an error message
    plain_http: bool = False
    set_by: str = ""
    set_at: float = 0.0

    @property
    def key(self) -> tuple:
        return (self.grant, self.host, self.port, self.scheme, self.address)

    def bound_to(self, grant: str, t: Target) -> bool:
        """True if `t` of grant `grant` is the target this login was entered for, unchanged."""
        return self.key == target_key(grant, t) and self.tls_fingerprint == (t.tls_fingerprint or None)

    def header_value(self) -> tuple[str, str]:
        """(header, value) as sent. The text is used as it is: no templates, no secret names."""
        if self.kind == "basic":
            token = base64.b64encode(f"{self.username}:{self.secret}".encode()).decode()
            return "Authorization", f"Basic {token}"
        if self.kind == "bearer":
            return "Authorization", f"Bearer {self.secret}"
        return self.header, self.secret

    def public(self) -> dict:
        """What the admin API shows: how it logs in, never with what."""
        d: dict = {"kind": self.kind, "set": True, "plain_http": self.plain_http}
        if self.kind == "basic":
            d["username"] = self.username
        if self.kind == "header":
            d["header"] = self.header
        return d

    def describe(self) -> str:
        """For the log: 'basic auth as kodi', 'bearer token', 'header X-Api-Key' (+ plain HTTP)."""
        what = {"basic": f"basic auth as {self.username}", "bearer": "bearer token"}.get(
            self.kind, f"header {self.header}"
        )
        return what + (" (plain HTTP, unencrypted)" if self.plain_http else "")

    def label(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}" + (f" at {self.address}" if self.address else "")


def target_key(grant: str, t: Target) -> tuple:
    return (grant, t.host, t.port, t.scheme, _address(t.address))


def _address(value) -> str | None:
    """A fixed address in one spelling (so `::1` and `0:0:0:0:0:0:0:1` are one address), None if there is none."""
    return str(ip_addr(str(value))) if value else None


def http_problem(t: Target) -> str | None:
    """Why a login cannot be sent to this plain-http target, or None. The same condition as `plain_http` of a
    config-file grant (#275): the target names its address, so no DNS answer decides where the login goes, and
    that address is not a public one."""
    ip = t.fixed()
    if ip is None:
        return (
            "over plain HTTP a login needs a target with a fixed address (or an IP as host): "
            "it must not follow a DNS answer"
        )
    if ip_addr(ip).is_global:
        return f"{ip} is a public address: a login is sent unencrypted only inside your own network. Use https"
    return None


def make_login(grant: GrantDef, t: Target, body: dict, by: str = "") -> Login:
    """Validate what the grant editor sends for one target and bind it to that target. Raises ValueError with a
    message for the person at the form."""
    if not isinstance(body, dict):
        raise ValueError("login: expected an object with kind and its fields")
    kind = body.get("kind")
    if kind not in KINDS:
        raise ValueError(f"login: kind must be one of {[*KINDS, 'none']}")
    unknown = set(body) - FIELDS[kind]
    if unknown:
        # also what keeps `${secret}` references and templates out: there is no field that takes one
        raise ValueError(f"login: unknown fields for {kind}: {sorted(unknown)}")
    if grant.source != "ui":
        raise ValueError(
            f"grant {grant.name} is defined in the config file: its credentials are `inject` entries there"
        )
    if t.host.startswith("*."):
        raise ValueError("login: needs an exact host, not a wildcard target")
    plain = body.get("plain_http", False)
    if not isinstance(plain, bool):
        raise ValueError("login: plain_http must be true or false")
    if t.scheme == "tcp":
        raise ValueError("login: a tcp target passes through as it is, nothing can be added to it")
    if t.scheme == "http":
        if why := http_problem(t):
            raise ValueError(f"login: {why}")
        if not plain:
            raise ValueError(
                "login: this target is plain HTTP. Anyone on the network path can read the login; confirm with "
                "plain_http: true (in the editor: Send the login unencrypted over plain HTTP)"
            )
    elif plain:
        raise ValueError("login: plain_http applies to an http target only; this one is https")
    header, username = "Authorization", ""
    if kind == "basic":
        username = _text("user name", body.get("username"), MAX_USERNAME)
        if ":" in username:
            raise ValueError("login: a basic auth user name cannot contain ':'")
    if kind == "header":
        header = body.get("header")
        if not isinstance(header, str) or not HEADER_NAME.fullmatch(header):
            raise ValueError("login: header name must match [A-Za-z0-9-]{1,64}")
        if not header_allowed(header):
            raise ValueError(f"login: the header {header} routes or frames a request and cannot be set as a login")
    secret = _text(SECRET_FIELD[kind], body.get(SECRET_FIELD[kind]), MAX_VALUE)
    return Login(
        grant=grant.name,
        host=t.host,
        port=t.port,
        scheme=t.scheme,
        address=_address(t.address),
        tls_fingerprint=t.tls_fingerprint or None,
        kind=kind,
        header=header,
        username=username,
        secret=secret,
        plain_http=plain,
        set_by=str(by)[:64],
        set_at=time.time(),
    )


def _from_file(d) -> Login:
    """One stored entry. Anything that is not exactly what `make_login` writes makes the file unreadable."""
    if not isinstance(d, dict) or set(d) != set(Login.__dataclass_fields__):
        raise ValueError("an entry has other fields than a login")
    types = {"port": int, "plain_http": bool, "set_at": (int, float)}
    for k, v in d.items():
        optional = k in ("address", "tls_fingerprint") and v is None
        if not optional and (not isinstance(v, types.get(k, str)) or (k == "port" and isinstance(v, bool))):
            raise ValueError(f"an entry has an invalid {k}")
    login = Login(**d)
    printable = all(s.isprintable() for s in (login.username, login.secret, login.header))
    if login.kind not in KINDS or not login.secret or not printable or not header_allowed(login.header):
        raise ValueError("an entry is not a valid login")
    return login


class Logins:
    """The store: `grant-credentials.json` in the gateway's data directory, mode 0600, written atomically.

    A file that cannot be read makes the store empty and sets `error`: the gateway starts, no login is added
    to any request (they go out without credentials and the device answers 401), and the UI shows the error.
    Stopping the gateway instead would take away the agent's whole network, and the UI's way to say why, for
    a file that only ever adds something. The broken file stays until the next login is saved."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.error: str | None = None
        self._items: dict[tuple, Login] = {}
        if not path.exists():
            return
        try:
            os.chmod(path, 0o600)
            doc = json.loads(path.read_text(encoding="utf-8") or "{}")
            if not isinstance(doc, dict) or not isinstance(doc.get("logins", []), list):
                raise ValueError("expected {logins: [...]}")
            for d in doc.get("logins", []):
                login = _from_file(d)
                self._items[login.key] = login
        except (OSError, ValueError, TypeError) as e:
            self._items = {}
            self.error = f"{path.name} cannot be read ({type(e).__name__}): no login is added to any request"
            log.error("%s: %s. Enter the logins again in the grant editor", path, self.error)

    def _save(self) -> None:
        doc = {"version": FORMAT, "logins": [asdict(x) for x in self._items.values()]}
        atomic_write(self.path, json.dumps(doc), 0o600)
        self.error = None

    def all(self) -> list[Login]:
        return list(self._items.values())

    def get(self, grant: str, t: Target) -> Login | None:
        """The login bound to exactly this target of this grant, or None."""
        login = self._items.get(target_key(grant, t))
        return login if login is not None and login.bound_to(grant, t) else None

    def put(self, login: Login) -> Login | None:
        """Store a login for its target. Returns the one it replaces, if any."""
        old = self._items.get(login.key)
        self._items[login.key] = login
        self._save()
        return old

    def remove(self, grant: str, t: Target) -> Login | None:
        old = self._items.pop(target_key(grant, t), None)
        if old is not None:
            self._save()
        return old

    def reconcile(self, defs: dict[str, GrantDef]) -> list[tuple[Login, str]]:
        """Discard every login whose target is not there any more, unchanged, in a grant defined in the UI.
        `defs` is every grant definition in force. Returns [(login, why)] of what was discarded."""
        gone: list[tuple[Login, str]] = []
        for key, login in list(self._items.items()):
            g = defs.get(login.grant)
            if g is None:
                why = "the grant was deleted"
            elif g.source != "ui":
                why = "the grant is defined in the config file now"
            elif not any(login.bound_to(g.name, t) for t in g.targets):
                why = "its target was changed or removed"
            else:
                continue
            del self._items[key]
            gone.append((login, why))
        if gone:
            self._save()
        return gone
