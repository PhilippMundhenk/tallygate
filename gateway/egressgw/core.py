"""mitmproxy addon: single enforcement point for all egress.

Every upstream connection (HTTP proxy CONNECT, plain HTTP, SOCKS5, reverse:tcp service
ports) passes through `server_connect`, where the policy is evaluated on the requested
host:port *and* its resolved IPs (one ordered rule list, first match wins: ADR-0019). Hostnames
are decided on the name first where no address can change the result, and are only resolved once the
policy (or a human) allows them, so denied/pending names never leak through DNS.
Allowed hostnames are pinned to the checked IP to defeat DNS rebinding. TLS is passed through
untouched when its SNI matches the checked name, except for hosts configured for credential injection
or read-only access, which are intercepted (the agent never sees injected secrets; its own credentials
for those hosts are stripped). HTTP requests must name the checked target in their Host header.

What is checked when (#236):
- per upstream connection, in `server_connect`: the whole decision (locked ranges, the rule list on the name
  and on every address, grants, the prompt). Its result is a `Verdict`, stored for that connection.
- per request, in `requestheaders`/`request`: the limits of the connection's verdict. A request with no
  connection yet (a plain-HTTP proxy request) is decided on its own destination, and the connection that
  will carry it must be one that was checked for exactly that destination: a pooled connection that was
  checked for another one never carries it, and a new one is decided by `server_connect`.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import functools
import inspect
import logging
import os
import socket
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from mitmproxy import ctx, dns, http, tls
from mitmproxy.net.dns import response_codes
from mitmproxy.proxy import server_hooks

from egressgw import api, destinations
from egressgw import connectivity as conn_state
from egressgw.activity import Activity
from egressgw.availability import Availability, Unavailable
from egressgw.connectivity import Connectivity
from egressgw.github import RepoScope
from egressgw.grants import Grants
from egressgw.history import PolicyHistory
from egressgw.learning import REASON as LEARNING
from egressgw.learning import Learning, parse_ports
from egressgw.model import INTERCEPT, Access, Req, Verdict
from egressgw.policy import (
    DEFAULT_NEVER,
    LOCKED,
    Decision,
    Exception_,
    Policy,
    builtin_blocks,
    ip_addr,
    is_ip,
    is_pre_0019,
    load_preset,
    parse_never,
    policy_from_any,
    registrable_domain,
    rule_for_approval,
    valid_hostname,
)
from egressgw.readonly import parse_readonly
from egressgw.settings import Settings
from egressgw.store import EventLog, Secrets, atomic_write

log = logging.getLogger("egressgw")

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
CONFIG_PATH = Path(os.environ.get("GW_CONFIG", DATA_DIR / "config.yaml"))
PRESET_DIR = Path(os.environ.get("PRESET_DIR", Path(__file__).resolve().parent.parent / "presets"))
CA_EXPORT = Path(os.environ.get("CA_EXPORT_DIR", "/ca"))
NEG_CACHE_SECONDS = 60
DUP_WINDOW = 2.0  # identical events within this window are counted, not stored (log-flood protection)
# TEST ONLY: "name=ip,name=ip" static resolution used by the e2e test-suite instead of /etc/hosts.
# Never set this in production; the gateway logs a loud warning when it is active.
STATIC_HOSTS = dict(kv.split("=", 1) for kv in os.environ.get("GW_TEST_STATIC_HOSTS", "").split(",") if "=" in kv)
# TEST ONLY: while this file exists, every lookup fails like an outage (e2e tests of #218). Never set in production.
TEST_DNS_DOWN = os.environ.get("GW_TEST_DNS_DOWN_FILE", "")
# TEST ONLY: with a configured `never` list the built-in blocks are not seeded (the e2e upstreams live on
# 127.0.0.1). Never set this in production; the gateway logs a loud warning when it is active.
FLOOR_REPLACE = os.environ.get("GW_TEST_FLOOR_REPLACE") == "1"


def fail_closed(hook):
    """mitmproxy only logs an exception raised in an addon hook and then carries on, i.e. the connection
    would go out unchecked. Every hook is therefore wrapped: any error refuses the connection or flow."""

    def refuse(self, data) -> None:
        log.exception("%s failed - refusing the connection (fail closed)", hook.__name__)
        if isinstance(data, server_hooks.ServerConnectionHookData):
            data.server.error = "egress policy: internal error (fail closed)"
        elif isinstance(data, tls.ClientHelloData):
            data.ignore_connection = False  # no passthrough; the TLS handshakes are then failed on purpose
            with contextlib.suppress(Exception):
                self.tls_refused.add(data.context.server.id)
        elif getattr(data, "killable", False):
            data.kill()  # http/tcp/websocket/dns flows

    if inspect.iscoroutinefunction(hook):

        @functools.wraps(hook)
        async def wrapper(self, data):
            try:
                return await hook(self, data)
            except Exception:  # noqa: BLE001 - any error must refuse, never pass traffic through
                refuse(self, data)

    else:

        @functools.wraps(hook)
        def wrapper(self, data):
            try:
                return hook(self, data)
            except Exception:  # noqa: BLE001 - any error must refuse, never pass traffic through
                refuse(self, data)

    return wrapper


def _refusing_tls(server_side: bool):
    """A TLS connection object that cannot complete a handshake (no certificate, no SNI): used to refuse
    a TLS connection from the TLS hooks, which offer no other way to close it."""
    from OpenSSL import SSL

    conn = SSL.Connection(SSL.Context(SSL.TLS_METHOD))
    if server_side:
        conn.set_accept_state()
    else:
        conn.set_connect_state()
    return conn


def _body_buffered(req: http.Request) -> bool:
    """True if mitmproxy reads this request's whole body before forwarding it, so that a 403 can be sent
    instead. Bodies over stream_large_bodies (already marked `stream`) and bodies of unknown size (chunked,
    HTTP/2 without Content-Length) may be streamed upstream before the `request` hook."""
    if req.stream or "transfer-encoding" in req.headers:
        return False
    length = req.headers.get("content-length")
    if length is None:
        return req.http_version.startswith("HTTP/1")  # HTTP/1 without either header has no body
    return length.strip().isdigit()


@dataclass
class Upstream:
    """An upstream connection that `server_connect` allowed: what it was checked for and where it goes."""

    client: str  # id of the client connection it belongs to (mitmproxy pools per client connection)
    verdict: Verdict
    address: tuple[str, int]  # where it really goes: the pinned address
    seq: int  # order of admission, to tell a connection opened for a request from an older one


@dataclass(frozen=True)
class Gated:
    """What the request gate assumed for a plain-HTTP proxy request (kept in the flow's metadata)."""

    host: str
    port: int
    grant: str | None
    seq: int  # connections admitted before the request was checked
    reuse: bool  # an open connection that was checked for this very destination will carry it


GATED = "tallygate_gated"  # key in flow.metadata
UPSTREAMS_KEPT = 1024  # closed upstream connections that are remembered for responses still on their way


def _addr_key(host: str, port: int) -> tuple:
    """An address as a comparable key: IP literals by value (so `::ffff:a.b.c.d` equals `a.b.c.d`)."""
    host = str(host).strip("[]").lower().rstrip(".")
    try:
        return ip_addr(host), port
    except ValueError:
        return host, port


@dataclass
class Pending:
    host: str
    port: int
    ips: list[str]
    proto: str
    client: str
    timeout: int
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    created: float = field(default_factory=time.time)
    attempts: int = 1
    future: asyncio.Future | None = None
    context: list = field(default_factory=list)  # what the agent said it was doing (#74): a claim, untrusted

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "host": self.host,
            "domain": None if is_ip(self.host) else registrable_domain(self.host),
            "idn": any(label.startswith("xn--") for label in self.host.split(".")),
            "port": self.port,
            "ips": self.ips,
            "proto": self.proto,
            "client": self.client,
            "created": self.created,
            "expires": self.created + self.timeout,
            "attempts": self.attempts,
            "context": self.context,
        }


class Gateway:
    def __init__(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.config = yaml.safe_load(CONFIG_PATH.read_text()) if CONFIG_PATH.exists() else {}
        self.config = self.config or {}
        self._read_destinations()  # ADR-0014: a `destinations:` block feeds the old keys the parsers expect
        self.policy_path = DATA_DIR / "policy.yaml"
        # The blocks that are seeded once as ordinary `deny` rules at the bottom of the rule list (ADR-0019):
        # the built-in ranges and `never` from the (read-only mounted) config; the old keys hard_deny_floor and
        # grants_never are still read. Validated here: a broken entry must stop the gateway.
        self.blocks_config, self.old_never_keys = parse_never(self.config)
        self.blocks_builtin = [] if FLOOR_REPLACE and self.blocks_config else builtin_blocks()
        self.blocks_config = [c for c in self.blocks_config if c not in self.blocks_builtin]
        # ADR-0015: behaviour tunables live in a backend-owned settings.yaml, edited in the UI (not file-only).
        self.settings = Settings(DATA_DIR / "settings.yaml", self.config)
        self.history = PolicyHistory(DATA_DIR / "policy-history.db", int(self.settings.get("policy_history_keep")))
        # Before the policy: the grants know the locked ranges (the stack's own networks and listeners), which
        # every policy that is adopted gets attached.
        self.grants = Grants(self.config, DATA_DIR)
        self.grants.request_timeout = int(self.settings.get("grant_request_timeout"))
        self.grants.max_requests = int(self.settings.get("grant_max_pending"))
        migration: list[str] | None = None
        if not self.policy_path.exists():
            initial = self.config.get("initial_preset", "baseline")
            preset = PRESET_DIR / f"{initial}.yaml"
            policy, rewrite = (load_preset(preset)[1] if preset.exists() else Policy()), True
            what = f"initial policy (preset {initial})"
        else:
            policy, rewrite, migration = self._load_policy_file()
            what = (
                "policy.yaml changed while the gateway was stopped"
                if self.history.latest
                else "policy at gateway start"
            )
            if migration is not None:
                what = "policy migrated to one ordered rule list (ADR-0019)"
        self.adopt(policy)
        if rewrite or self.seeded_changed:
            self._write_policy_file()
        self._history("gateway", what)  # nothing is stored when it equals the latest version
        self.events = EventLog(
            DATA_DIR / "events.db",
            int(self.settings.get("log_keep_days")),
            int(self.settings.get("log_max_events")),
        )
        self.secrets = Secrets(DATA_DIR / "secrets.json")
        self.learning = Learning(
            self.events.db,
            parse_ports(self.settings.get("learning_ports")),
            int(self.settings.get("learning_max_minutes")),
        )
        self.inject = [dict(i) for i in self.config.get("inject") or []]
        self.inject_hosts = {i["host"].lower().rstrip(".") for i in self.inject}
        self.readonly = parse_readonly(self.config.get("readonly") or [])
        self.github = RepoScope(self.config)  # github_repos (#78); an invalid entry stops the gateway
        self.strip_headers = [str(h) for h in self.config.get("inject_strip_headers") or ["Authorization", "Cookie"]]
        # the read-only config's destination properties as one model (ADR-0014); built once, the config does
        # not change at runtime. A destination's own request limits are decided from this (decide.host_limits).
        self.file_model = destinations.file_destinations(self.readonly, self.github, self.inject)
        self.max_pending = int(self.settings.get("max_pending"))
        # rule usage (#70): matches per rule id since the last flush to the event log, as [count, last ts]
        self.hits: dict[str, list] = {}
        # name rules that an address deny rule below them blocked (ADR-0019), since the last flush:
        # {name rule id: {count, last, address, by, range}}
        self.shadows: dict[str, dict] = {}
        self.stale_days = int(self.settings.get("rule_stale_days"))
        self.suggest_min = int(self.settings.get("suggest_min_approvals"))
        self.suggest_days = int(self.settings.get("suggest_window_days"))
        self._dups: dict[tuple, list] = {}
        self.availability = Availability(self.config, DATA_DIR)
        self.activity = Activity()
        # Does the gateway have a connection at all (#218)? Fed by its own lookup/connect results, see connectivity.py
        self.connectivity = self._build_connectivity()
        self.probe_hosts = self._probe_hosts()
        self._probing = False
        self._check_task: asyncio.Task | None = None
        self._unavailable = self.availability.mode()[0]  # last state seen by availability_tick
        self._grant_events: dict[str, asyncio.Event] = {}
        self.pending: dict[tuple[str, int], Pending] = {}
        self.neg_cache: dict[tuple[str, int], float] = {}
        # server connection ids whose TLS is refused (SNI does not match the checked name): both handshakes fail
        self.tls_refused: set[str] = set()
        # What was decided per upstream connection (server connection id -> Verdict), and the one model that
        # says what follows from it: interception, and what each request may do (ADR-0014, model.py).
        self.verdicts: dict[str, Verdict] = {}
        # The same connections with what binds a request to them (#236): every allowed upstream connection by
        # its id (kept a while after it closed), the open ones per client connection (mitmproxy's pool), and
        # what the request gate assumed for a plain-HTTP request whose connection is still to be opened.
        self.upstreams: dict[str, Upstream] = {}
        self.pool: dict[str, dict[str, Upstream]] = {}
        self.gated: dict[str, dict[tuple, str | None]] = {}
        self._closed: collections.deque[str] = collections.deque()
        self._admitted = 0
        self.access = Access(self)
        # IPs the configured intercept hosts (inject / read-only / scoped GitHub) resolve to. Interception is
        # keyed on the NAME, so an IP-literal connection to one of these would skip credential strip/injection
        # and the read-only check, with no SNI needed (#108, no-SNI variant). Such connections are refused so
        # the agent must use the name. Filled proactively, on a timer, and as intercept hosts are used by name.
        self.intercept_ips: set = set()
        self.subscribers: set[asyncio.Queue] = set()
        self.api_token = os.environ.get("GW_API_TOKEN", "")
        self._tasks: list[asyncio.Task] = []
        # Logins of UI grants (#281): what was discarded at start, and that the file could not be read, belong
        # in the log the operator reads; from here on every discard is recorded as it happens.
        for login, why in self.grants.login_discards:
            self._login_discarded(login, why)
        self.grants.on_login_discard = self._login_discarded
        if self.grants.logins.error:
            self.record(kind="admin", action="login", reason=f"logins of UI grants: {self.grants.logins.error}")
        if migration is not None:  # in the log the operator reads, not only in the container output
            for n in self.grants.local_notes(self.policy, self._old_never()):
                log.warning("grants: %s", n)
            self.record(
                kind="admin",
                action="policy",
                reason="policy.yaml migrated to one ordered rule list (ADR-0019): "
                + ("; ".join([*migration, *self.grants.local_notes(self.policy, self._old_never())]) or "ok"),
            )

    def _login_discarded(self, login, why: str) -> None:
        self.record(
            kind="admin",
            action="login",
            host=login.grant,
            reason=f"grant {login.grant}: login for {login.label()} discarded: {why}. "
            "Enter it again in the grant editor if it is still needed",
        )

    def _write_policy_file(self) -> None:
        """Write policy.yaml in the destinations form (ADR-0014)."""
        atomic_write(self.policy_path, yaml.safe_dump(destinations.policy_to_file(self.policy), sort_keys=False))

    def _load_policy_file(self) -> tuple[Policy, bool, list[str] | None]:
        """Load policy.yaml in any form it ever had: (policy, the file must be rewritten, migration notes).

        A pre-0014 file (with `rules`) and a pre-0019 file (no `seeded`; `hard_deny`/`never`, `floor_open`) are
        migrated once: the old file is kept next to it as `*.pre-0014` / `*.pre-0019`, written BEFORE anything
        is changed, and the caller rewrites the file. A file that cannot be translated, or a backup that cannot
        be written, raises and stops the gateway (fail closed) with the old file untouched."""
        text = self.policy_path.read_text()
        raw = yaml.safe_load(text)
        if raw is not None and not isinstance(raw, dict):
            raise ValueError(f"{self.policy_path}: expected a mapping")
        doc = destinations.policy_from_file(raw)
        pre14 = not (raw or {}).get("destinations") and bool((raw or {}).get("rules"))
        pre19 = is_pre_0019(doc)
        policy, notes = policy_from_any(doc, self.blocks_builtin, self.blocks_config)
        for suffix, needed in ((".pre-0014", pre14), (".pre-0019", pre19)):
            backup = self.policy_path.with_suffix(self.policy_path.suffix + suffix)
            if needed and not backup.exists():
                atomic_write(backup, text)
        if pre14:
            log.warning("migrated %s to the destinations form (the old file is kept as *.pre-0014)", self.policy_path)
        if pre19:
            log.warning(
                "migrated %s to one ordered rule list (ADR-0019); the old file is kept as *.pre-0019",
                self.policy_path,
            )
            for n in notes:
                log.warning("policy migration: %s", n)
        return policy, pre14 or pre19, notes if pre19 else None

    def _read_destinations(self) -> None:
        """ADR-0014 §5: a `destinations:` block in the gateway config is an alternative to the old property
        keys. It is translated in memory into those keys (`readonly`/`inject`/`github_*`/`grants`) so the
        rest of the gateway is unchanged. To keep the meaning unambiguous it may not be mixed with them; a
        broken entry stops the gateway (fail closed), as the old keys do. `python -m egressgw.convert` writes
        a config in this form."""
        entries = self.config.get("destinations")
        if not entries:
            return
        clash = [k for k in destinations.CONFIG_KEYS if self.config.get(k)]
        if clash:
            raise ValueError(
                f"`destinations:` cannot be combined with the old keys {clash}; convert the whole file "
                "(python -m egressgw.convert <config>)"
            )
        if not isinstance(entries, list):
            raise ValueError("destinations: expected a list of entries")
        dests = [destinations.Destination.from_dict(e) for e in entries]
        self.config.update(destinations.destinations_to_config(dests))
        del self.config["destinations"]

    def adopt(self, policy: Policy) -> Policy:
        """Make a policy loaded from file/API the one in force. Attaches what is never part of a stored
        policy - the locked ranges (the stack's own networks and listeners, denied before the rule list) and
        the service exceptions - and seeds the built-in and config blocks it does not remember as seeded, as
        `deny` rules at the bottom (ADR-0019). The caller saves it."""
        policy.locked_nets = list(self.grants.internal)
        policy.locked_socks = list(self.grants.own)
        remembered = list(policy.seeded)
        self.seeded_now = policy.seed_blocks(self.blocks_builtin, self.blocks_config)
        self.seeded_changed = policy.seeded != remembered  # also when a range that left the config was forgotten
        if self.seeded_now:
            log.warning("blocks seeded as deny rules at the bottom: %s", ", ".join(r.cidr for r in self.seeded_now))
        self.policy = policy
        self._apply_service_exceptions()
        if note := self.opened_note():  # at every start and every replacement: also a `never` entry added
            log.warning("policy: %s", note)  # later stands below the address rules that were there before
        return policy

    def read_policy(self, doc: dict) -> tuple[Policy, list[str]]:
        """A policy document from the API, an import or the history, in the current or a pre-0019 form, as a
        validated Policy plus what the migration changed. Not in force until `adopt`."""
        return policy_from_any(doc, self.blocks_builtin, self.blocks_config)

    def preview_policy(self, doc: dict) -> Policy:
        """`doc` as the policy it would be once adopted: migrated if it is a pre-0019 document, and with the
        blocks seeded that it does not remember. Nothing is put in force."""
        policy, _notes = self.read_policy(doc)
        policy.locked_nets, policy.locked_socks = list(self.grants.internal), list(self.grants.own)
        policy.seed_blocks(self.blocks_builtin, self.blocks_config)
        return policy

    def restore_blocks(self) -> list[dict]:
        """Add the built-in and config blocks that are missing back at the bottom (ADR-0019)."""
        return [r.to_dict() for r in self.policy.restore_blocks(self.blocks_builtin, self.blocks_config)]

    def _old_never(self) -> list[str]:
        """What no grant could reach before ADR-0019: the built-in never list and the config's entries."""
        return [*DEFAULT_NEVER, *self.blocks_config]

    def opened_above(self) -> list[dict]:
        """Address rules above a built-in or config block that open part of it (`Policy.opened_above`)."""
        return self.policy.opened_above(self.blocks_builtin, self.blocks_config)

    def adopted_note(self, notes: list[str] | None = None) -> str:
        """For the admin event after a whole policy was put in force (PUT, restore, import): what a migration
        changed, and which built-in or config blocks are NOT in force in it. A document can leave blocks out
        without anyone deleting them one by one, so the record says it."""
        parts = list(notes or [])
        if missing := self.policy.blocks_missing(self.blocks_builtin, self.blocks_config):
            parts.append(f"built-in block(s) not in force: {', '.join(missing)}")
        if note := self.opened_note():
            parts.append(note)
        return "".join(f"; {p}" for p in parts)

    def opened_note(self, policy: Policy | None = None) -> str:
        """Which address rules stand above a built-in or config block and reach into it, in one line, or ""."""
        policy = policy or self.policy
        opened = {o["rule"]: o for o in policy.opened_above(self.blocks_builtin, self.blocks_config)}
        if not opened:
            return ""
        return "open inside blocked ranges: " + ", ".join(
            f"{o['cidr']} ({o['action']} rule {r})" for r, o in opened.items()
        )

    def never_reachable(self) -> list[dict]:
        """What no rule, grant or API call can open: the locked ranges (the stack's own networks and the
        gateway's own listeners). Everything else that is blocked is a rule in the list. Read-only."""
        return destinations.locked_rows(self)

    def shadow_stats(self) -> dict[str, dict]:
        """Per name rule: how often an address deny rule below it blocked what the name resolved to, with the
        latest case (stored and not yet flushed). Only for rules that still exist."""
        ids = {r.id for r in self.policy.rules}
        out = {rid: dict(s) for rid, s in self.events.shadow_stats().items() if rid in ids}
        for rid, s in self.shadows.items():
            if rid in ids:
                out[rid] = {**s, "count": s["count"] + out.get(rid, {}).get("count", 0)}
        return out

    async def check_grant(self, name: str, defn: dict, policy: Policy | None = None):
        """Validate a UI grant definition before it is stored (ADR-0019). A target that is only a name is a
        name rule and cannot open a blocked range: if the name resolves into an address `deny` rule now, the
        definition is refused with the address to pin. A name that does not resolve now is accepted - every
        connection is checked again when it is made."""
        g = self.grants.check_ui(name, defn)
        policy = policy or self.policy
        for t in g.targets:
            if t.fixed() or t.host.startswith("*."):
                continue
            try:
                ips = await self.resolve(t.host, t.port)
            except OSError:
                continue
            for ip in ips:
                if why := policy.locked(ip, t.port):
                    raise ValueError(f"grant {name}: {t.host} resolves to {ip}; {why}")
                if block := policy.blocked_by(ip, t.port):
                    raise ValueError(
                        f"grant {name}: {t.host} resolves to {ip}, inside blocked range {block.cidr} (rule {block.id}). "
                        f"A target that is only a name cannot open a blocked range: set the fixed address {ip} on "
                        "this target (or use the IP as its host)"
                    )
        return g

    def _apply_service_exceptions(self) -> None:
        self.policy.exceptions = []
        for s in self.config.get("services") or []:
            if s.get("allow_private"):
                host, port = s["target"].rsplit(":", 1)
                self.policy.exceptions.append(Exception_(host=host.strip("[]"), port=int(port)))

    # ------------------------------------------------------------------ lifecycle
    async def running(self) -> None:
        if STATIC_HOSTS:
            log.warning("GW_TEST_STATIC_HOSTS is set - test-only name resolution is ACTIVE: %s", STATIC_HOSTS)
        if FLOOR_REPLACE:
            log.warning("GW_TEST_FLOOR_REPLACE is set - the built-in blocks are NOT seeded (test only)")
        if self.old_never_keys:
            log.warning(
                "gateway config: %s still work, but are read as plain `never` entries now; see "
                "docs/configuration.md (python -m egressgw.convert prints the file in the new form)",
                " and ".join(self.old_never_keys),
            )
        if len(self.api_token) < 24:
            log.warning("GW_API_TOKEN missing or shorter than 24 chars - API disabled")
        else:
            host = os.environ.get("GW_API_HOST", "127.0.0.1")
            port = int(os.environ.get("GW_API_PORT", "8081"))
            await api.start(self, host, port)
            log.warning("egressgw API listening on %s:%s", host, port)
        from egressgw import agentapi

        ahost = os.environ.get("GW_LISTEN_HOST", "127.0.0.1")
        aport = int(os.environ.get("GW_GRANTS_PORT", "8079"))
        await agentapi.start(self, ahost, aport)
        log.warning("grant request API for the agent listening on %s:%s", ahost, aport)
        self._export_ca()
        await self._refresh_intercept_ips()  # know the intercept hosts' IPs before the first connection
        self._tasks.append(asyncio.create_task(self._housekeeping()))

    def done(self) -> None:
        for t in self._tasks:
            t.cancel()

    def _export_ca(self) -> None:
        src = Path(ctx.options.confdir).expanduser() / "mitmproxy-ca-cert.pem"
        try:
            CA_EXPORT.mkdir(parents=True, exist_ok=True)
            (CA_EXPORT / "egress-gw-ca.pem").write_bytes(src.read_bytes())
        except OSError as e:
            log.warning("could not export CA cert: %s", e)

    async def _housekeeping(self) -> None:
        last_ip_refresh = time.monotonic()
        while True:
            await asyncio.sleep(15)
            try:
                self._housekeep()
                await self.connectivity_check()
                if time.monotonic() - last_ip_refresh > 600:  # re-resolve intercept hosts (CDN IPs rotate)
                    last_ip_refresh = time.monotonic()
                    await self._refresh_intercept_ips()
            except Exception:  # keep the loop alive; the error is logged
                log.exception("housekeeping failed")

    def _housekeep(self) -> None:
        if self.policy.prune_expired():
            self.save_policy("gateway", "expired rules removed")
        now = time.time()
        self.neg_cache = {k: v for k, v in self.neg_cache.items() if v > now}
        self._expire_pending(now)
        self._flush_dups(now)
        self.flush_hits()
        if self.learning.expired():
            self.end_learning("gateway", "time is up")
        self.events.enforce_cap()
        expired, timed_out = self.grants.prune()
        for a in expired:
            self.record(kind="grant", host=a.name, action="expired", reason=f"grant {a.name} ({a.level}) expired")
        for r in timed_out:
            self.record(kind="grant", host=r.name, action="deny", reason=f"grant request {r.id} timed out")
            self._grant_resolved(r)
        if expired:
            self.publish({"type": "grants"})
        self.availability_tick(now)

    # ------------------------------------------------------------------ availability (#73)
    def availability_tick(self, now: float | None = None) -> None:
        """Called by housekeeping and after every change: when nobody can answer any more, what is waiting
        is denied; when the operator is back (or periodically while away), the digest goes out."""
        now = time.time() if now is None else now
        if self.availability.expire_away(now):
            self.record(kind="admin", action="availability", reason="away period ended")
        mode = self.availability.mode(now)[0]
        was, self._unavailable = self._unavailable, mode
        if mode != "available" and was == "available":
            self._deny_waiting(self.availability.blocking(now) or mode)
            self.publish({"type": "availability"})
        elif mode == "available" and was != "available":
            self._digest("away ended" if was == "away" else "quiet hours ended")
            self.publish({"type": "availability"})
        elif mode != was:  # quiet hours <-> away
            self.publish({"type": "availability"})
        elif self.availability.digest_due(now):
            self._digest("while away")

    def _deny_waiting(self, why: str) -> None:
        """Deny held connections and grant requests that wait for a human: nobody will answer them."""
        for key, p in list(self.pending.items()):
            if self.pending.pop(key, None) is not p:
                continue
            self.availability.note("conn", p.host, p.port, why)
            if p.future is not None and not p.future.done():
                p.future.set_result(Decision("deny", why))
            self.publish({"type": "resolved", "id": p.id, "action": "deny", "reason": why.split(":", 1)[0]})
        for r in self.grants.pending():
            self.availability.note("grant", r.name, 0, why)
            r.status, r.decided_by = "denied", "availability"
            self.record(kind="grant", host=r.name, action="deny", reason=f"grant request for {r.name}: {why}")
            self._grant_resolved(r)

    def _digest(self, why: str) -> None:
        items, dropped = self.availability.take()
        if items or dropped:
            self.publish({"type": "digest", "why": why, "items": items, "more": dropped})

    # ------------------------------------------------------------------ events
    def publish(self, ev: dict) -> None:
        for q in list(self.subscribers):
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(ev)

    def record(self, **ev) -> dict | None:
        """Store + publish an event. Identical connection/DNS events inside DUP_WINDOW are only
        counted (a looping or hostile agent cannot fill the disk or drown the live log)."""
        if ev.get("kind") in ("conn", "dns"):
            key = (
                ev.get("kind"),
                ev.get("proto"),
                ev.get("client"),
                ev.get("host"),
                ev.get("port"),
                ev.get("action"),
                ev.get("reason"),
            )
            now = time.time()
            seen = self._dups.get(key)
            if seen and now - seen[0] < DUP_WINDOW:
                seen[1] += 1
                return None
            if seen and seen[1]:
                self._emit_repeats(seen[2], seen[1])  # not flushed by housekeeping yet: don't lose the count
            self._dups[key] = [now, 0, ev]
        ev = self.events.add(ev)
        self.publish({"type": "event", "event": ev})
        return ev

    def _flush_dups(self, now: float) -> None:
        for key, (ts, count, ev) in list(self._dups.items()):
            if now - ts >= DUP_WINDOW:
                del self._dups[key]
                if count:
                    self._emit_repeats(ev, count)

    def _emit_repeats(self, ev: dict, count: int) -> None:
        rep = {k: v for k, v in ev.items() if k not in ("id", "ts")}
        rep["reason"] = f"{ev.get('reason')} (repeated {count}x)"
        self.publish({"type": "event", "event": self.events.add(rep)})

    def _hit(self, dec: Decision) -> None:
        """Count a match of a rule (hot path: one dict update, flushed to the event log by housekeeping), and
        remember when a name rule was blocked by an address deny rule below it (ADR-0019)."""
        now = time.time()
        if dec.rule_id and dec.rule_id != LOCKED:
            h = self.hits.get(dec.rule_id)
            if h is None:
                self.hits[dec.rule_id] = [1, now]
            else:
                h[0] += 1
                h[1] = now
        if sh := dec.shadow:
            n = self.shadows.get(sh["rule"], {}).get("count", 0)
            self.shadows[sh["rule"]] = {
                "count": n + 1,
                "last": now,
                "address": sh["address"],
                "by": sh["by"],
                "range": sh["range"],
            }

    def flush_hits(self) -> None:
        ids = [r.id for r in self.policy.rules]
        hits, self.hits = self.hits, {}
        self.events.flush_hits(hits, ids)
        shadows, self.shadows = self.shadows, {}
        self.events.flush_shadows(shadows, ids)

    def start_learning(self, minutes, ports, by: str) -> dict:
        s = self.learning.start(minutes, ports, by)
        until = time.strftime("%H:%M", time.localtime(s["until"]))
        self.record(
            kind="admin", action="learning", reason=f"learning mode on until {until}, ports {s['ports']}, by {by}"
        )
        self.publish({"type": "learning"})
        return s

    def end_learning(self, by: str, why: str) -> dict | None:
        s = self.learning.end(by, why)
        if s:
            self.record(kind="admin", action="learning", reason=f"learning mode ended: {why} ({by})")
            self.publish({"type": "learning"})
        return s

    def apply_settings(self, changes: dict, by: str = "api") -> list[str]:
        """Persist UI behaviour settings (ADR-0015) and apply the live-reloadable ones at once. Returns the
        keys that only take effect after a restart."""
        restart = self.settings.update(changes)
        self.max_pending = int(self.settings.get("max_pending"))
        self.stale_days = int(self.settings.get("rule_stale_days"))
        self.suggest_min = int(self.settings.get("suggest_min_approvals"))
        self.suggest_days = int(self.settings.get("suggest_window_days"))
        self.grants.request_timeout = int(self.settings.get("grant_request_timeout"))
        self.grants.max_requests = int(self.settings.get("grant_max_pending"))
        self.record(kind="admin", action="settings", reason=f"settings changed by {by}: {sorted(changes)}")
        return restart

    def save_policy(self, by: str = "api", what: str = "policy changed") -> None:
        self._write_policy_file()  # destinations form (ADR-0014)
        self._history(by, what)
        self.publish({"type": "policy"})

    def _history(self, by: str, what: str) -> None:
        """Keep the saved policy as a version. Best effort: the policy itself is already saved, and a broken
        history must not break approvals or the emergency stop."""
        try:
            self.history.record(self.policy.to_dict(), by, what)
        except Exception:
            log.exception("policy history: version not stored")

    # ------------------------------------------------------------------ decisions
    async def resolve(self, host: str, port: int) -> list[str]:
        if is_ip(host):
            return [host.strip("[]")]
        try:
            infos = await self._lookup(host, port)
        except OSError as e:
            self._lookup_failed(host, e)
            raise
        ips: list[str] = []
        for fam, *_rest, sockaddr in infos:
            if fam in (socket.AF_INET, socket.AF_INET6) and sockaddr[0] not in ips:
                ips.append(sockaddr[0])
        if ips:
            self._network_ok()
        return ips

    async def _lookup(self, host: str, port: int) -> list:
        """The resolver (getaddrinfo). The TEST-ONLY static hosts and the TEST-ONLY outage switch live here so
        that the connectivity probe uses the very same path as the connections it judges."""
        if TEST_DNS_DOWN and Path(TEST_DNS_DOWN).exists():
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        if (ip := STATIC_HOSTS.get(host.lower())) is not None:
            return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
        return await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)

    # ------------------------------------------------------------------ connectivity (#218)
    def _build_connectivity(self) -> Connectivity:
        c = self.config
        return Connectivity(
            DATA_DIR / "connectivity.json",
            min_failures=int(c.get("connectivity_min_failures", conn_state.MIN_FAILURES)),
            min_names=int(c.get("connectivity_min_names", conn_state.MIN_NAMES)),
            window=float(c.get("connectivity_window", conn_state.WINDOW)),
            min_age=float(c.get("connectivity_min_age", conn_state.MIN_AGE)),
            probe_interval=float(c.get("connectivity_probe_interval", conn_state.PROBE_INTERVAL)),
        )

    def _probe_hosts(self) -> list[tuple[str, int]]:
        """The fixed names the control probe uses: operator-configured (`connectivity_probe_hosts`, `name` or
        `name:port`), never anything the agent chose."""
        out = []
        for entry in self.config.get("connectivity_probe_hosts") or conn_state.PROBE_HOSTS:
            name, _, port = str(entry).partition(":")
            if not valid_hostname(name) or (port and not (port.isdigit() and 0 < int(port) < 65536)):
                raise ValueError(f"connectivity_probe_hosts: {entry!r} is not a host name or host:port")
            out.append((name, int(port or 443)))
        return out

    def _lookup_failed(self, host: str, e: OSError) -> None:
        """A lookup failed. Not a policy decision, so it counts toward an outage - unless the resolver answered
        (the name does not exist)."""
        now = time.time()
        self.connectivity.failure(host, conn_state.classify(e), now)
        self._connectivity_soon(now)

    def _reason(self, e: OSError) -> str:
        """The reason of a refused connection whose lookup failed; tagged while the outage is on, so that a
        filter for denies can tell an outage from a policy."""
        tag = conn_state.PREFIX if self.connectivity.down and conn_state.classify(e) else ""
        return f"{tag}dns failure: {e}"

    def _network_ok(self) -> None:
        now = time.time()
        if self.connectivity.success(now):
            self._outage_ended(now)

    def _connectivity_soon(self, now: float) -> None:
        """Run the check at once when the pattern is there, instead of waiting for the next housekeeping."""
        c = self.connectivity
        if (self._check_task is None or self._check_task.done()) and not c.down and c.suspect(now) and c.probe_due(now):
            self._check_task = asyncio.get_running_loop().create_task(self.connectivity_check(now))

    async def _probe(self) -> bool:
        """The control probe: resolve a fixed name and open a TCP connection to it, like a connection would."""
        for name, port in self.probe_hosts:
            try:
                infos = await asyncio.wait_for(self._lookup(name, port), 10)
                addr = infos[0][4][0]
                _, writer = await asyncio.wait_for(asyncio.open_connection(addr, port), 5)
            except (OSError, TimeoutError, IndexError):
                continue
            writer.close()
            return True
        return False

    async def connectivity_check(self, now: float | None = None) -> None:
        """Step 2 (connectivity.py): probe when the failures look like an outage - or, while one is on, to see
        that it is over. At most one probe per `probe_interval`, whatever the agent asks for."""
        now = time.time() if now is None else now
        c = self.connectivity
        if self._probing or not c.probe_due(now) or not (c.down or c.suspect(now)):
            return
        self._probing, c.last_probe, seen_ok = True, now, c.last_ok
        try:
            ok = await self._probe()
        finally:
            self._probing = False
        if ok:
            if c.success(now):
                self._outage_ended(now)
        elif not c.down and c.last_ok == seen_ok:  # nothing worked meanwhile: the network is down
            c.begin(now)
            self.record(
                kind="admin",
                action="connectivity",
                reason="no connection from the gateway: lookups and connections fail "
                f"({', '.join(sorted(c.kinds))}); a problem of the host's network, not a policy decision",
            )
            self.publish({"type": "connectivity", **c.status()})

    def _outage_ended(self, now: float) -> None:
        since, count = self.connectivity.end(now)
        mins = (now - since) / 60
        took = f"{mins / 60:.1f} h" if mins >= 120 else f"{max(1, round(mins))} min"
        self.record(
            kind="admin",
            action="connectivity",
            reason=f"connection from the gateway is back after {took} ({count} failed lookups or connections)",
        )
        self.publish({"type": "connectivity", **self.connectivity.status()})

    async def decide(
        self, host: str, port: int, ips: list[str], proto: str, client: str, learning: bool = False
    ) -> Decision:
        """Full decision with known IPs (the model), asking you if it says `ask`. Your approval adds a rule
        at the top; what it means for THESE addresses is decided by the list again, so that an approved name
        still cannot open a blocked range (ADR-0019)."""
        dec = self.access.on_addresses(host, port, ips, proto, learning)
        if dec.action != "ask":
            return dec
        answer = await self.ask(host, port, ips, proto, client)
        if answer.action != "allow":
            return answer
        dec = self.access.on_addresses(host, port, ips, proto, learning)
        if dec.action == "allow":
            return answer
        return dec if dec.action == "deny" else Decision("deny", f"{dec.reason} (still not allowed after approval)")

    async def ask(self, host: str, port: int, ips: list[str], proto: str, client: str) -> Decision:
        key = (host.lower(), port)
        if why := self.availability.blocking():
            # Nobody can answer (away / quiet hours): refuse at once instead of holding the connection, and
            # remember it for the digest. Never allowed automatically (fail closed).
            self.availability.note("conn", host.lower(), port, why)
            return Decision("deny", why)
        if self.neg_cache.get(key, 0) > time.time():
            return Decision("deny", "approval timed out recently")
        p = self.pending.get(key)
        if p is None and len(self.pending) >= self.max_pending:
            # Approval flooding guard: a hostile agent cannot bury the human in prompts.
            return Decision("deny", f"too many pending approvals (max_pending={self.max_pending})")
        if p is None:
            p = Pending(
                host=host.lower(),
                port=port,
                ips=ips,
                proto=proto,
                client=client,
                timeout=self.policy.ask_timeout,
                context=self.activity.recent(client),
            )
            self.record(  # first: if the log cannot be written, nothing is left pending
                kind="ask",
                proto=proto,
                client=client,
                host=host,
                port=port,
                ips=ips,
                action="ask",
                reason="awaiting approval",
                extra={"pending_id": p.id, "context": p.context} if p.context else {"pending_id": p.id},
            )
            p.future = asyncio.get_running_loop().create_future()
            self.pending[key] = p
            self.publish({"type": "ask", "pending": p.to_dict()})
        else:
            p.attempts += 1
        try:
            return await asyncio.wait_for(asyncio.shield(p.future), timeout=p.timeout - (time.time() - p.created))
        except TimeoutError:
            self._time_out(key, p)
            return p.future.result()

    def _time_out(self, key: tuple[str, int], p: Pending) -> bool:
        """End a request nobody answered in time: denied, gone from the list, not asked again for a while."""
        if self.pending.pop(key, None) is not p:
            return False
        self.neg_cache[key] = time.time() + NEG_CACHE_SECONDS
        if p.future is not None and not p.future.done():
            p.future.set_result(Decision("deny", "approval timed out"))
        self.publish({"type": "resolved", "id": p.id, "action": "deny", "reason": "timeout"})
        return True

    def _expire_pending(self, now: float) -> None:
        """Requests whose time is over but which are still listed. The timeout above runs in the connection
        that waits for the answer; when the client gives up first (`curl -m 20` against a 60 s timeout), that
        wait is cancelled and nothing ever removed the request: it stayed in the list as "denied in 0 s" and
        kept one of the `max_pending` places. A second of grace leaves a live connection its own timeout."""
        for key, p in list(self.pending.items()):
            if now >= p.created + p.timeout + 1 and self._time_out(key, p):
                self.record(
                    kind="conn",
                    proto=p.proto,
                    client=p.client,
                    host=p.host,
                    port=p.port,
                    ips=p.ips,
                    action="deny",
                    reason="approval timed out (the client had given up waiting)",
                )

    def answer(self, pending_id: str, scope: str, by: str, ttl: int | None = None) -> dict:
        for key, p in list(self.pending.items()):
            if p.id == pending_id:
                rule = rule_for_approval(p.host, p.port, scope, ttl)
                if (
                    rule.cidr
                    and rule.action == "allow"
                    and (now := self.policy.evaluate(p.host, p.port, [p.host])).action == "deny"
                ):
                    # An address the list refuses without a question (a block, a deny rule) should not have a
                    # request. An approval must never be the rule that opens a blocked range: that takes a rule
                    # for the address, added on Destinations by someone who sees which range it is in. An
                    # address that the list only ASKS about (your own ask rule above a block) can be approved.
                    raise ValueError(
                        f"{p.host} is refused by the list ({now.reason}): an approval cannot open it. Deny the "
                        "request; to reach the address, add an allow rule for it on Destinations"
                    )
                self.policy.add_rule(rule, top=True)
                self.save_policy(by, f"approval {scope} for {p.host}:{p.port}")
                dec = Decision(rule.action, f"{scope} by {by}", rule.id)
                del self.pending[key]
                if not p.future.done():
                    p.future.set_result(dec)
                self.publish({"type": "resolved", "id": p.id, "action": rule.action, "scope": scope, "by": by})
                try:  # for rule suggestions; the decision itself is already made
                    self.events.add_approval(p.host, p.port, scope, by)
                except Exception:
                    log.exception("approval not stored for rule suggestions")
                return {"rule": rule.to_dict()}
        raise KeyError(pending_id)

    # ------------------------------------------------------------------ mitmproxy hooks
    # ------------------------------------------------------------------ grants
    def _grant_resolved(self, r) -> None:
        self.publish({"type": "grant_resolved", "request": r.to_dict()})
        self.publish({"type": "grants"})
        ev = self._grant_events.pop(r.id, None)
        if ev:
            ev.set()

    def request_grant(self, name: str, level: str, ttl, reason: str, client: str):
        """Called by the agent API. Returns the request (auto-approved levels are active immediately)."""
        g = self.grants.defs.get(name)
        if not g:
            raise KeyError(name)
        if g.approval.get(level) == "auto" and not self.grants.auto_suspended:  # emergency stop suspends it
            # Automatic approval stays in force while the operator is away or in quiet hours: they authorised
            # this level beforehand, and away mode is about requests that need a person. It is not silent,
            # though: the activation is listed in the digest, as its own kind and without the agent's reason (#237).
            r = self.grants.new_request(name, level, ttl, reason, client)
            self._approve(r, level, "auto")
            if self.availability.mode()[0] != "available":
                self.availability.note_auto(name, level)
                self.publish({"type": "availability"})
            return r
        if why := self.availability.blocking():
            self.availability.note("grant", name, 0, why)
            self.record(kind="grant", client=client, host=name, action="deny", reason=f"grant {name} ({level}): {why}")
            raise Unavailable(why)
        r = self.grants.new_request(name, level, ttl, reason, client)
        if r.id not in self._grant_events:
            self._grant_events[r.id] = asyncio.Event()
            self.record(
                kind="grant",
                client=client,
                host=name,
                action="ask",
                reason=f"agent requests grant {name} ({level}, {r.ttl // 60} min): {r.reason}",
            )
            self.publish({"type": "grant_request", "request": r.to_dict(), "grant": g.summary()})
        return r

    def _approve(self, r, level: str, by: str, ttl: int | None = None):
        a = self.grants.activate(r.name, level, ttl or r.ttl, r.reason, by)
        r.status, r.decided_by, r.grant_id, r.granted_level = "approved", by, a.id, level
        self.record(
            kind="grant",
            host=r.name,
            action="allow",
            reason=f"grant {r.name} ({level}) active until {time.strftime('%H:%M', time.localtime(a.expires))} by {by}",
        )
        self._grant_resolved(r)
        return a

    def decide_grant(self, rid: str, decision: str, by: str, ttl=None) -> dict:
        r = self.grants.requests.get(rid)
        if not r or r.status != "pending":
            raise KeyError(rid)
        g = self.grants.defs.get(r.name)
        if decision == "deny" or not g:
            r.status, r.decided_by = "denied", by
            self.record(kind="grant", host=r.name, action="deny", reason=f"grant request for {r.name} denied by {by}")
            self._grant_resolved(r)
            return r.to_dict()
        level = "read" if decision == "read" else r.level
        if level not in g.levels:
            raise ValueError(f"grant {g.name} has no {level} level")
        from egressgw.grants import parse_ttl

        self._approve(r, level, by, parse_ttl(ttl) if ttl else None)
        return r.to_dict()

    def activate_grant(self, name: str, level: str, ttl, by: str) -> dict:
        from egressgw.grants import parse_ttl

        g = self.grants.defs[name]
        a = self.grants.activate(name, level, parse_ttl(ttl) if ttl else g.default_ttl, "activated by admin", by)
        self.record(kind="grant", host=name, action="allow", reason=f"grant {name} ({level}) activated by {by}")
        self.publish({"type": "grants"})
        return a.to_dict()

    def revoke_grant(self, active_id: str, by: str) -> dict:
        a = self.grants.revoke(active_id)
        self.record(kind="grant", host=a.name, action="deny", reason=f"grant {a.name} revoked by {by}")
        self.publish({"type": "grants"})
        return a.to_dict()

    async def wait_grant(self, rid: str, timeout: float) -> None:
        ev = self._grant_events.get(rid)
        if ev:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(ev.wait(), timeout)

    async def _grant_connect(self, data, host: str, port: int, proto: str, client: str, block, gated=...) -> bool:
        """Handle a connection covered by an active grant. Returns True if handled (allowed or blocked).
        `gated`: the grant the request gate assumed for a plain-HTTP request, see `_gate_changed`."""
        m = self.access.grant_for(host, port)
        if not m:
            return False
        a, g, t = m
        ips = self.access.grant_addresses(t, host)
        if ips is None:
            try:
                ips = await self.resolve(host, port)
            except OSError as e:
                block(self._reason(e))
                return True
        if problem := self.access.grant_problem(g, t, host, port, ips) or self._gate_changed(gated, a.id):
            block(problem, ips)
            return True
        self.record(
            kind="conn",
            proto=proto,
            client=client,
            host=host,
            port=port,
            ips=ips,
            action="allow",
            reason=f"grant {g.name} ({a.level})",
        )
        data.server.address = (ips[0], port)
        if t.scheme == "https" and not is_ip(host):
            data.server.sni = host
        self._admit(data, Verdict(host, port, a.id, t))
        return True

    def _gated(self, data, host: str, port: int):
        """What the request gate assumed for the plain-HTTP request this connection is opened for: the id of
        the grant that carries the destination or None; `...` if no request announced the connection (a
        CONNECT tunnel, SOCKS5, a service port)."""
        return self.gated.get(data.client.id, {}).pop(_addr_key(host, port), ...)

    @staticmethod
    def _gate_changed(gated, grant: str | None) -> str | None:
        """The request gate checked a plain-HTTP request against the limits it found then (`_verdict_for`).
        If the destination is carried by another grant now, or by none, those were the wrong limits for the
        connection that is opened for it: refuse, the client sends the request again."""
        if gated is ... or gated == grant:
            return None
        return "the grants for this destination changed while the request was checked: send it again"

    def _admit(self, data, v: Verdict) -> None:
        """Store what was decided for an allowed upstream connection. Called after the address was pinned."""
        self._admitted += 1
        up = Upstream(data.client.id, v, (str(data.server.address[0]), data.server.address[1]), self._admitted)
        self.verdicts[data.server.id] = v
        self.upstreams[data.server.id] = up
        self.pool.setdefault(up.client, {})[data.server.id] = up

    def _pooled(self, client: str, host: str, port: int) -> list[Upstream]:
        """The open upstream connections of this client connection that mitmproxy may reuse for a request to
        host:port. mitmproxy reuses a connection whose address equals the request's host and port (as text;
        IP literals are compared by value here, which finds more, never less)."""
        key = _addr_key(host, port)
        return [up for up in self.pool.get(client, {}).values() if _addr_key(*up.address) == key]

    @fail_closed
    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        if data.server.address is None:
            data.server.error = "egress policy: no destination"
            return
        host, port = data.server.address
        host = str(host)
        proto = getattr(data.client.proxy_mode, "type_name", "?")
        client = data.client.peername[0] if data.client.peername else "?"

        def block(reason: str, ips: list[str] | None = None) -> None:
            data.server.error = f"egress policy: blocked ({reason})"  # first: recording may fail
            self.record(
                kind="conn", proto=proto, client=client, host=host, port=port, ips=ips, action="deny", reason=reason
            )

        if is_ip(host):
            gated = self._gated(data, host, port)
            if await self._grant_connect(data, host, port, proto, client, block, gated):
                return
            ips = [host.strip("[]")]
            # the address of an active grant's target is reached by the target's name, where the grant's
            # limits apply: the address is not asked about (#236)
            if hint := self.access.grant_address_hint(host, port) or self.access.grant_hint(host, port):
                dec = self.access.on_addresses(host, port, ips, proto)
                if dec.action != "allow":
                    self._hit(dec)
                    return block(f"{dec.reason}; {hint}", ips)
            dec = await self.decide(host, port, ips, proto, client)
        else:
            name = self.access.checked_name(host)
            if name is None:
                return block("invalid hostname")
            host = name
            gated = self._gated(data, host, port)
            if await self._grant_connect(data, host, port, proto, client, block, gated):
                return
            # 1) decide on the name alone, where no address can change the result (`early`): denied and
            #    not-yet-approved names are then never resolved
            pre = self.access.on_name(host, port)
            hint = self.access.grant_hint(host, port)
            if pre.early:
                if hint:
                    self._hit(pre)
                    return block(f"{pre.reason}; {hint}")
                if pre.action == "ask":
                    pre = await self.ask(host, port, [], proto, client)
                if pre.action != "allow":
                    self._hit(pre)
                    return block(f"{pre.reason} (not resolved)")
            # 2) resolve and decide with the addresses (the whole rule list); pin to the checked IP
            try:
                ips = await self.resolve(host, port)
            except OSError as e:
                return block(self._reason(e))
            if not ips:
                return block("no address")
            learning = pre.reason == LEARNING
            if hint:
                dec = self.access.on_addresses(host, port, ips, proto, learning)
                if dec.action != "allow":
                    self._hit(dec)
                    return block(f"{dec.reason}; {hint}", ips)
            dec = await self.decide(host, port, ips, proto, client, learning=learning)
        if dec.action == "allow" and (changed := self._gate_changed(gated, None)):
            dec = Decision("deny", changed)
        reason = dec.reason
        self._hit(dec)
        if dec.action != "allow":
            data.server.error = f"egress policy: blocked ({dec.reason})"
            if hint := self.access.grant_hint(host, port):
                reason = f"{reason}; {hint}"
        self.record(
            kind="conn", proto=proto, client=client, host=host, port=port, ips=ips, action=dec.action, reason=reason
        )
        if dec.action != "allow":
            return
        # Pin to the checked address (anti DNS-rebinding: no second resolution after the decision).
        # For intercepted hosts the upstream SNI is set explicitly, so the upstream certificate is
        # still verified against the hostname, not the IP.
        if not is_ip(host):
            data.server.address = (ips[0], port)
            if self.access.intercepted(host):
                data.server.sni = host
                self._note_intercept_ips(ips)  # record the IPs so an IP-literal route to them is refused
        self._admit(data, Verdict(host, port))

    def _intercept_names(self) -> set[str]:
        """Exact (resolvable) host names that are intercepted; wildcards and IP literals are skipped."""
        names = set(self.inject_hosts) | {r.host for r in self.readonly}
        if self.github.patterns:  # GitHub hosts are intercepted only when repo-scoping is active
            names |= set(self.github.hosts)
        return {n for n in names if n and "*" not in n and not is_ip(n) and valid_hostname(n)}

    def _note_intercept_ips(self, ips: list[str]) -> None:
        with contextlib.suppress(ValueError):
            self.intercept_ips.update(ip_addr(i) for i in ips)
        if len(self.intercept_ips) > 4096:  # bound memory under CDN IP churn; the next refresh rebuilds it
            self.intercept_ips = set()

    def _is_intercept_ip(self, host: str) -> bool:
        try:
            return ip_addr(host) in self.intercept_ips
        except ValueError:
            return False

    async def _refresh_intercept_ips(self) -> None:
        """Resolve the configured intercept host names so an IP-literal connection to one can be refused."""
        found: set = set()
        for name in self._intercept_names():
            try:
                for ip in await self.resolve(name, 443):
                    with contextlib.suppress(ValueError):
                        found.add(ip_addr(ip))
            except OSError:
                continue  # transient DNS failure: keep what we have and try again next cycle
        self.intercept_ips |= found

    @fail_closed
    def server_disconnected(self, data: server_hooks.ServerConnectionHookData) -> None:
        self.verdicts.pop(data.server.id, None)
        self.tls_refused.discard(data.server.id)
        # Out of the pool at once. What it was checked for is kept a while: the hook for a response that
        # arrived just before the connection closed may run after this one (`responseheaders`).
        if (up := self.upstreams.get(data.server.id)) is not None and data.server.id not in self._closed:
            mine = self.pool.get(up.client, {})
            mine.pop(data.server.id, None)
            if not mine:
                self.pool.pop(up.client, None)
            self._closed.append(data.server.id)
            while len(self._closed) > UPSTREAMS_KEPT:
                self.upstreams.pop(self._closed.popleft(), None)

    @fail_closed
    def client_disconnected(self, client) -> None:
        self.gated.pop(client.id, None)

    @fail_closed
    def server_connected(self, data: server_hooks.ServerConnectionHookData) -> None:
        self._network_ok()  # an upstream connection was established: the gateway has a connection

    @fail_closed
    def server_connect_error(self, data: server_hooks.ServerConnectionHookData) -> None:
        # an allowed connection whose upstream connect fails never gets server_disconnected
        self.server_disconnected(data)
        err = str(getattr(data.server, "error", None) or "")
        addr = getattr(data.server, "address", None)
        if err and addr and not err.startswith("egress policy"):  # a real connect failure, not a decision
            now = time.time()
            self.connectivity.failure(str(addr[0]), conn_state.classify_connect(err), now)
            self._connectivity_soon(now)

    @fail_closed
    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        sid = data.context.server.id
        v = self.verdicts.get(sid)
        sni = (getattr(data.client_hello, "sni", None) or "").lower().rstrip(".")
        mode, why = self.access.tls(v, sni)
        if mode == INTERCEPT:
            # A destination with limits (credentials, read-only, repositories, a grant) is always intercepted,
            # whatever the SNI says: its requests are checked one by one. The upstream SNI is the checked name.
            return
        if why:
            # No passthrough: on a shared CDN, the SNI picks the site (domain fronting). Both TLS handshakes
            # are failed on purpose in tls_start_client/tls_start_server.
            self.tls_refused.add(sid)
            client = data.context.client.peername[0] if data.context.client.peername else "?"
            port = data.context.server.address[1] if data.context.server.address else 0
            host = v.host if v else "?"
            self.record(kind="conn", proto="tls", client=client, host=host, port=port, action="deny", reason=why)
            return
        data.ignore_connection = True  # end-to-end TLS, untouched

    @fail_closed
    def tls_start_client(self, data: tls.TlsData) -> None:
        if data.context.server.id in self.tls_refused:
            data.ssl_conn = _refusing_tls(server_side=True)

    @fail_closed
    def tls_start_server(self, data: tls.TlsData) -> None:
        """Per-target upstream TLS for grant targets: pinned leaf fingerprint (self-signed LAN services)
        or, if explicitly configured, no verification."""
        if data.context.server.id in self.tls_refused:
            data.ssl_conn = _refusing_tls(server_side=False)  # no SNI, no data: the handshake cannot succeed
            return
        v = self.verdicts.get(data.context.server.id)
        t = v.target if v else None
        if t is None or (not t.tls_fingerprint and t.tls_verify):
            return
        if data.ssl_conn is None:  # script addons run before the built-in TlsConfig: let it build the
            tlsconfig = ctx.master.addons.get("tlsconfig")  # connection, then adjust verification
            tlsconfig.tls_start_server(data)
        if t.tls_fingerprint:
            from cryptography.hazmat.primitives import hashes
            from OpenSSL import SSL

            want = t.tls_fingerprint

            def verify(_conn, cert, _errno, depth, _ok) -> bool:
                if depth > 0:
                    return True  # chain is irrelevant: the leaf itself is pinned
                return cert.to_cryptography().fingerprint(hashes.SHA256()).hex() == want

            data.ssl_conn.set_verify(SSL.VERIFY_PEER, verify)
        elif not t.tls_verify:
            from OpenSSL import SSL

            data.ssl_conn.set_verify(SSL.VERIFY_NONE, None)

    @fail_closed
    def tcp_start(self, flow) -> None:
        v = self.verdicts.get(flow.server_conn.id)
        if why := self.access.raw_problem(v):
            self._refuse_raw(flow, v, why)

    @fail_closed
    def websocket_start(self, flow: http.HTTPFlow) -> None:
        v = self.verdicts.get(flow.server_conn.id)
        if why := self.access.websocket_problem(v):
            self._refuse_raw(flow, v, why)

    @fail_closed
    def tcp_message(self, flow) -> None:
        # A raw tunnel stays open after its grant is revoked or expires; cut it on the next message, so no
        # more data flows once the grant has ended (#137). Killing it here, inside a message hook, closes it.
        v = self.verdicts.get(flow.server_conn.id)
        if v and v.grant and not self.access.grant_live(v):
            self._refuse_raw(flow, v, "grant ended: tunnel closed")

    @fail_closed
    def websocket_message(self, flow: http.HTTPFlow) -> None:
        v = self.verdicts.get(flow.server_conn.id)
        if v and v.grant and not self.access.grant_live(v):
            self._refuse_raw(flow, v, "grant ended: websocket closed")

    def _refuse_raw(self, flow, v: Verdict, reason: str) -> None:
        flow.kill()
        self.record(
            kind="conn",
            proto="grant",
            client=flow.client_conn.peername[0] if flow.client_conn.peername else "?",
            host=v.host,
            port=v.port,
            action="deny",
            reason=reason,
        )

    def _checks(self, flow: http.HTTPFlow) -> tuple[str, int, str] | None:
        """The one check for every request: asks the model, then strips and adds the credentials it names.
        Returns (host, port, reason) to refuse the request, or None."""
        req = flow.request
        v, refuse = self._verdict_for(flow)
        if refuse:
            return (req.host or "?").lower().rstrip("."), req.port, refuse
        out = self.access.check(
            v,
            Req(
                req.method,
                req.scheme,
                req.path,
                req.host_header,
                req.pretty_host,
                req.headers.get("connection", ""),
                # HTTP/1 absolute-form inside a tunnel: mitmproxy forwards the request line as it is. (For a
                # plain proxy request it has made it origin-form by now; in HTTP/2 it is the Host.)
                req.authority if req.http_version.startswith("HTTP/1") else "",
            ),
        )
        if out.refuse:
            return v.host, (v.port if v.grant else req.port), out.refuse
        for name in out.strip:
            req.headers.pop(name, None)
        for name, value in out.add:
            req.headers[name] = value
        return None

    def _verdict_for(self, flow: http.HTTPFlow) -> tuple[Verdict | None, str | None]:
        """(verdict, None), or (None, reason) to refuse.

        A request on a connection with a stored verdict (a CONNECT tunnel, SOCKS5, a streamed request whose
        connection was just opened) is checked against that verdict.

        A request with none is a plain-HTTP proxy request: its hooks run before mitmproxy picks the upstream
        connection, and mitmproxy picks an open one of this client connection whose address equals the host
        and port the request names, without `server_connect`. So the request is decided here on its own
        destination (`Access.request_without_verdict`), and it is bound to the connection that will carry it
        (#236):
        - an open connection that was checked for ANOTHER destination (a name that was pinned to this
          address, a grant target) never carries it: refused;
        - an open connection that was checked for this destination carries it with that connection's
          verdict, if the policy still lets the request through by itself (no prompt is asked here);
        - otherwise mitmproxy opens a new connection, and `server_connect` decides it in full, prompt
          included. What was assumed here is handed to it (`_gate_changed`) and checked again when the
          response arrives (`responseheaders`)."""
        req = flow.request
        gate: Gated | None = flow.metadata.get(GATED)
        v = self.verdicts.get(flow.server_conn.id)
        if v is not None:
            if gate is not None and (why := self._unbound(flow, gate)):
                return None, why  # a streamed request: the connection it got is not the one it was checked for
            return v, None
        host = (req.host or "").lower().rstrip(".")
        proto = getattr(flow.client_conn.proxy_mode, "type_name", "")
        v, problem = self.access.request_without_verdict(host, req.port, req.scheme, proto)
        if v is None:
            return None, problem
        client = flow.client_conn.id
        pooled = self._pooled(client, req.host or "", req.port)
        if pooled:
            here = f"{v.host}:{v.port}"
            for up in pooled:
                if _addr_key(up.verdict.host, up.verdict.port) != _addr_key(v.host, v.port):
                    why = f"request for {here} on a connection that was checked for {up.verdict.host}:{up.verdict.port}"
                    return None, f"{why}; {here} itself: {problem}" if problem else why
            if problem:
                return None, f"{here} is not allowed on this connection any more: {problem}"
            if any(up.verdict.grant != v.grant for up in pooled):
                return None, f"the grants for {here} changed: use a new connection"
            v = pooled[0].verdict
        else:
            self.gated.setdefault(client, {})[_addr_key(v.host, v.port)] = v.grant
        flow.metadata[GATED] = Gated(v.host, v.port, v.grant, self._admitted, bool(pooled))
        return v, None

    def _unbound(self, flow: http.HTTPFlow, gate: Gated) -> str | None:
        """Why the upstream connection of this plain-HTTP request is not one that was checked for it, or
        None: it must have been checked for the destination and with the grant the request was checked
        with, and be either the open connection the gate saw or one that was opened after the gate."""
        up = self.upstreams.get(flow.server_conn.id)
        if up is None:
            return "the connection was not checked"
        v = up.verdict
        if _addr_key(v.host, v.port) != _addr_key(gate.host, gate.port) or v.grant != gate.grant:
            return f"request for {gate.host}:{gate.port} on a connection that was checked for {v.host}:{v.port}"
        if not gate.reuse and up.seq <= gate.seq:
            return f"request for {gate.host}:{gate.port} on a connection that was open before it was checked"
        return None

    def _enforce(self, flow: http.HTTPFlow, early: bool) -> None:
        refusal = self._checks(flow)
        if refusal is None:
            return
        host, port, why = refusal
        req = flow.request
        flow.metadata.pop(GATED, None)  # answered here: no upstream connection carries it
        if req.stream or (early and not _body_buffered(req)):
            # A response cannot replace a streamed body: mitmproxy refuses to combine the two, and a body
            # that grows past stream_large_bodies later would be streamed. Cut the request instead.
            flow.kill()
        else:
            flow.response = http.Response.make(403, f"egress policy: {why}\n".encode(), {"Content-Type": "text/plain"})
        self.record(
            kind="conn",
            proto="http",
            client=flow.client_conn.peername[0] if flow.client_conn.peername else "?",
            host=host,
            port=port,
            action="deny",
            reason=f"{why}: {req.method} {req.path[:120]}",
        )

    @fail_closed
    def requestheaders(self, flow: http.HTTPFlow) -> None:
        """First line: runs before anything is sent upstream. Bodies larger than stream_large_bodies are
        streamed right after this hook, so the `request` hook would come too late for them."""
        self._enforce(flow, early=True)

    @fail_closed
    def request(self, flow: http.HTTPFlow) -> None:
        """Second line, with the complete request. A response set here means: refused in requestheaders."""
        if flow.response is None:
            self._enforce(flow, early=False)

    @fail_closed
    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """Last line for a plain-HTTP proxy request (#236). No hook runs between mitmproxy picking the upstream
        connection and sending the request, so the request gate works out beforehand which connection that
        will be. Here the connection is known: if it is not one that was checked for this request, the
        response is withheld and the event is logged. This cannot happen as long as mitmproxy pools
        connections the way `_pooled` assumes; it is here in case that changes."""
        gate: Gated | None = flow.metadata.get(GATED)
        if gate is None:
            return
        if why := self._unbound(flow, gate):
            flow.kill()
            self.record(
                kind="conn",
                proto="http",
                client=flow.client_conn.peername[0] if flow.client_conn.peername else "?",
                host=gate.host,
                port=gate.port,
                action="deny",
                reason=f"response withheld: {why}: {flow.request.method} {flow.request.path[:120]}",
            )

    @fail_closed
    def dns_request(self, flow: dns.DNSFlow) -> None:
        flow.response = flow.request.fail(response_codes.NXDOMAIN)
        q = flow.request.question
        name = q.name if q else "?"
        client = flow.client_conn.peername[0] if flow.client_conn.peername else "?"
        self.record(
            kind="dns",
            proto="dns",
            client=client,
            host=name,
            port=53,
            action="deny",
            reason="agent DNS is disabled (NXDOMAIN); use the proxy",
        )
