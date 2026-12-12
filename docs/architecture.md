# Architecture

tallygate runs an AI coding agent (Claude Code with Remote Control) in a container that has **no
route to anything** except one gateway. The gateway decides every outbound connection against a policy,
can hold a connection while a human decides, and injects credentials the agent never sees. A separate
control plane provides the UI, notifications and web consoles.

- [Goals and non-goals](#goals-and-non-goals)
- [Components](#components)
- [Network topology](#network-topology)
- [Request flows](#request-flows)
- [Policy model](#policy-model)
- [State and persistence](#state-and-persistence)
- [Process model](#process-model)
- [Ports and addresses](#ports-and-addresses)
- [Design decisions](#design-decisions)

## Goals and non-goals

**Goals**

1. Let an agent run unattended (`bypassPermissions`) while keeping **network egress** under policy and,
   where wanted, under explicit human approval.
2. Enforce isolation through **topology** (Docker networks), not through firewall rules the agent's
   container could influence.
3. Keep **secrets out of the agent**: credentials are added in flight by the gateway.
4. Provide a complete **operator experience**: web UI, phone approvals (Telegram/Matrix/Web Push), web consoles,
   guided setup, an audit log.
5. Stay **small and auditable**: three containers, ~2k lines of application code, pinned dependencies.

**Non-goals**

- Kernel-level isolation (microVMs). The design runs on a shared kernel; see the
  [threat model](threat-model.md#residual-risks).
- Content inspection/DLP of allowed traffic. Allowed destinations remain possible exfiltration channels.
- Multi-tenant operation. One stack serves one operator (optionally multiple agent sessions).

## Components

```mermaid
flowchart LR
    subgraph host["Docker host"]
        subgraph agentnet["agent-net (internal)"]
            A["agent<br/>Claude Code · gh · git<br/>tmux · ttyd · status"]
        end
        G["egress-gw<br/>mitmproxy + policy engine<br/>proxy · SOCKS5 · service ports · DNS<br/>event log · secrets · API"]
        C["control<br/>web UI · approvals<br/>Telegram/Matrix bots<br/>console proxy · setup wizard"]
    end
    A -- "HTTP(S) proxy / SOCKS5 / TCP / DNS" --> G
    G -- "allowed connections" --> I((Internet))
    C -- "management API (control-net)" --> G
    C -- "ttyd / status (agent-net, outbound only)" --> A
    U["Operator<br/>browser · Claude app"] -- "HTTPS via reverse proxy" --> C
    P["Phone<br/>Telegram / Matrix"] <-- "bot APIs" --> C
    A -. "Remote Control (via gateway)" .-> R["claude.ai"]
    U -. "Remote Control session" .-> R
```

| Component | Responsibility | Trust |
|---|---|---|
| **agent** | Runs `claude remote-control` (server mode) in tmux plus interactive consoles; holds the workspace and Claude's own login. | **Untrusted.** Assume it can be fully controlled by a prompt injection. |
| **egress-gw** | The **only** enforcement point. Evaluates every upstream connection, holds `ask` connections, injects credentials, answers DNS with NXDOMAIN, logs everything, stores secrets. | Trusted, minimal. No UI, no outbound integrations except the forwarded traffic. |
| **control** | Operator surface: UI, approvals, notifications, web console proxy, setup wizard. Relays a restricted set of gateway API calls. | Trusted. Has the gateway API token; cannot be reached from the agent. |

The split between gateway and control is deliberate ([ADR-0004](adr/0004-separate-gateway-and-control-plane.md)):
a bug in the UI, the bots or their dependencies cannot weaken enforcement, because the gateway only accepts
policy changes through its authenticated API and contains no UI code.

## Network topology

```mermaid
flowchart TB
    subgraph egress["egress (bridge, 172.31.13.0/24)"]
        G1["egress-gw"]
    end
    subgraph agentnet["agent-net (internal, 172.31.10.0/24)"]
        G2["egress-gw .2<br/>:3128 :1080 :53 + service ports"]
        AG["agent .10<br/>:7680 status · :7681-7683 ttyd"]
        C2["control .3<br/>(binds nothing here)"]
    end
    subgraph controlnet["control-net (internal, 172.31.11.0/24)"]
        G3["egress-gw .2<br/>:8081 API"]
        C3["control .3"]
    end
    subgraph mgmt["mgmt (bridge, 172.31.12.0/24)"]
        C4["control .3<br/>:8080 UI"]
    end
    G1 --- G2 --- G3
    C2 --- C3 --- C4
```

Key properties:

| Property | Mechanism |
|---|---|
| Agent has no route out | `agent-net` is `internal: true`: Docker creates no default gateway for it. The agent is attached to this network only. |
| Agent can only talk to the gateway's enforcement ports | The gateway binds proxy/SOCKS/DNS/service ports to its `agent-net` address and the API to its `control-net` address only. |
| Agent cannot reach the UI | Control is on `agent-net` (to reach ttyd/status) but binds its HTTP server to its `mgmt` address only (`CONTROL_BIND_HOST` is mandatory). |
| Agent cannot use control as a way out | Control is the one container with a foot in `agent-net` and a route to the LAN and the internet (`mgmt`). It only ever makes the requests it built itself: its HTTP clients never follow a redirect (any 3xx from the agent's status server or ttyd is a `502` for the browser), and the client for the agent connects to `AGENT_HOST` on the status and ttyd ports only, the one for the gateway to `GW_URL` only (threat T49). |
| Agent cannot run code in the UI | Control serves the console page and its xterm.js client itself and relays only the ttyd WebSocket, filtered (browser → input/resize, agent → terminal output). No agent-supplied HTML/JS is ever served on the UI origin; strict CSP everywhere. |
| Agent cannot reach the stack itself via the gateway | The stack's own networks (`GW_INTERNAL_NETS`) and the gateway's own listeners are **locked**: denied before the rule list, for every literal and resolved address, whatever a rule or grant says ([rules.md](rules.md#locked-ranges)). |
| Agent cannot reach the LAN or host via the gateway, by default | The built-in blocks: `deny` rules for RFC1918, loopback, link-local, CGNAT, ULA etc. at the bottom of the rule list, checked on every **resolved** IP; Docker's own subnets (172.16/12) are included. A rule for a name never opens them; the operator can open an address with a rule that names it ([rules.md](rules.md#built-in-blocks)). |
| No DNS exfiltration | The agent's resolver is the gateway, which answers NXDOMAIN to everything. The gateway resolves a name only **after** the policy (or a human) allowed it, so denied or pending names never reach a resolver ([ADR-0011](adr/0011-decide-on-names-before-resolving.md)). |
| No IPv6 side door | `enable_ipv6: false` on all networks and IPv6 disabled by sysctl in every container (no link-local `fe80::`); IPv6 targets are decided by the same rule list (IPv6 built-in blocks, IPv4-mapped addresses normalised). |

Why topology instead of iptables: [ADR-0001](adr/0001-network-topology-instead-of-iptables.md).

## Request flows

### Allowed HTTPS (end-to-end TLS, untouched)

```mermaid
sequenceDiagram
    participant A as agent
    participant G as egress-gw
    participant S as api.anthropic.com
    A->>G: CONNECT api.anthropic.com:443
    G->>G: name valid · rules on name → allow (rule "anthropic")
    G->>G: resolve → [160.79.104.10] · not locked · rule list for the address → allow
    G->>G: log decision · pin address to 160.79.104.10
    G->>S: TCP connect (pinned IP)
    G-->>A: 200 Connection established
    A->>S: TLS ClientHello (SNI api.anthropic.com)
    G->>G: tls_clienthello: not an injection host · SNI == checked name → pass through
    A-->>S: end-to-end TLS (gateway sees only bytes)
```

The SNI and the HTTP `Host` pick the site on a shared CDN or virtual-host server. So they are bound to the
name that was checked ([ADR-0013](adr/0013-sni-and-host-bound-to-the-checked-name.md), #57):

- TLS is passed through only if the SNI (lower case, without a trailing dot) equals the CONNECT name. A
  missing SNI, another name or an ECH outer name is refused: both TLS handshakes are failed on purpose.
- For a CONNECT to an IP literal, no SNI is normal and passes. An SNI name passes only if the rules allow
  that name by itself on that port, so it reaches nothing the rules do not allow anyway.
- Every HTTP request the gateway sees (plain-HTTP proxy requests, plain HTTP in a CONNECT tunnel or over
  SOCKS5, intercepted TLS) is refused with `403` if its `Host` (or `:authority`) is not the checked target.
  A request without `Host` goes to the upstream's default site and passes. Raw TCP grants are not checked.

### Unknown destination with human in the loop

```mermaid
sequenceDiagram
    participant A as agent
    participant G as egress-gw
    participant C as control
    participant H as Operator (UI / Telegram / Matrix)
    A->>G: CONNECT pypi.example.org:443
    G->>G: rules on name → ask (name NOT resolved yet: no DNS leak)
    G->>G: create pending request (dedupe by host:port, max_pending), hold connection
    G-->>C: SSE event "ask"
    C-->>H: UI card / Telegram buttons / Matrix message
    H->>C: "Allow for 1 h"
    C->>G: POST /pending/{id}/decide {scope: hour, by: telegram:philipp}
    G->>G: insert rule at top (expires in 1 h) · release held connections
    G->>G: resolve · rule list for every resolved IP (a blocked range still denies) · pin IP
    G->>A: 200 Connection established
    Note over G: No answer within ask_timeout → deny,<br/>then 60 s negative cache for that host:port
```

### Credential injection (GitHub)

```mermaid
sequenceDiagram
    participant A as agent (gh / git, placeholder token)
    participant G as egress-gw
    participant S as api.github.com
    A->>G: CONNECT api.github.com:443
    G->>G: policy allow · remember the verdict (checked name api.github.com) · pin IP · set upstream SNI
    A->>G: ClientHello SNI = api.github.com
    G->>G: the checked name has limits (credentials) → intercept (whatever the SNI says)
    G-->>A: TLS with certificate from the tallygate CA (trusted by the agent)
    A->>G: GET /user · Authorization: token injected-by-egress-gateway
    G->>G: strip agent Authorization/Cookie · Host == checked name → set "Bearer <real token>"
    G->>S: TLS (verified against api.github.com) · real token
    S-->>A: response
```

With `github_repos` set, the request is also refused with `403` unless its path names an allowed repository
(`/repos/<owner>/<repo>/…` on the API, `/<owner>/<repo>[.git]/…` for git), before the token is added (#78).

The double check (CONNECT target **and** Host header must both match the configured host) means an agent
cannot obtain the token by connecting to another server while claiming to be GitHub
([ADR-0005](adr/0005-credential-injection-by-tls-interception.md)). TLS to injection and read-only hosts is
always intercepted: a missing, trailing-dot or different SNI must not turn it into an untouched passthrough
that skips credential stripping and the read-only check. Both directions are covered by e2e tests.

The per-request checks (read-only hosts, credential stripping and injection, grant method/path/Host) run in
mitmproxy's `requestheaders` hook, before anything is sent upstream, and again in `request` as a second line.
Bodies over `stream_large_bodies` (1 MB) are streamed upstream right after the headers, so a check in
`request` alone would come too late for them. A refused request whose body is small and of known size gets a
`403`; one whose body is streamed or of unknown size (chunked) is cut instead, because mitmproxy cannot send
a response while it streams the body (#56).

#### What is checked per connection and what per request

| When | Hook | What is decided |
|---|---|---|
| An upstream connection is opened | `server_connect` | The whole decision for the destination: locked ranges, the rule list on the name and on every address, grants, your answer to a prompt. The result is a *verdict* (the checked name or IP literal, and the grant that carries the connection), stored for that connection, which is pinned to the checked address. |
| A request arrives | `requestheaders`, `request` | The limits that follow from the verdict of the connection that carries the request: `Host` (and, for HTTP/1, the authority in the request line) must be the checked target; read-only, repositories, grant paths and level, credentials. |
| A response arrives (plain-HTTP proxy requests) | `responseheaders` | The connection that carried the request must be one that was checked for it; otherwise the response is withheld and logged. |

In a CONNECT tunnel, over SOCKS5 and on intercepted TLS (HTTP/2 streams included) the connection exists
before the first request, so every request on it has that one verdict. A **plain-HTTP proxy request** is
different: its hooks run *before* mitmproxy picks the upstream connection, and mitmproxy picks an open one of
the same client connection whose address equals the host and port the request names, without
`server_connect`. Because a connection is pinned to the checked address, a request that names that address
would ride a connection that was checked for a name (#236). The request gate therefore

1. decides the request on **its own destination** with the policy (nothing is resolved, nobody is asked);
2. works out which open connection would carry it: one that was checked for **another** destination never
   does (`403 request for … on a connection that was checked for …`); one that was checked for the same
   destination (an IP literal) does, with that connection's verdict, while the policy still allows the
   destination by itself. No prompt can be asked for a request, so `ask` is refused there;
3. otherwise lets mitmproxy open a new connection, which `server_connect` decides in full, with the prompt.
   That is the normal case and it is unchanged: a first request to a destination you are asked about is held
   until you answer.

A name never shares an upstream connection: mitmproxy looks for the name and the connection is known by its
address, so each request to a name gets a connection of its own and its own `server_connect`. Only requests
to an IP literal reuse one.

### DNS

The agent's `/etc/resolv.conf` points at Docker's embedded resolver, which forwards non-container names to
the gateway's DNS listener. The gateway answers every query with NXDOMAIN and logs it
([ADR-0006](adr/0006-dns-nxdomain-for-the-agent.md)). Tools work because proxy-aware clients let the proxy
resolve names (`HTTPS_PROXY`, `socks5h://`).

### Non-HTTP traffic

| Path | How the agent uses it | Policy granularity |
|---|---|---|
| CONNECT tunnel | Any TCP protocol via the HTTP proxy (e.g. SSH `ProxyCommand`) | host:port |
| SOCKS5 | `ALL_PROXY=socks5h://…` or `proxychains` | host:port |
| Service port | Connect to `egress-gw:<listen>`; forwarded to a fixed `target` | target host:port |
| UDP / ICMP | Not available (no route) | – |

All four paths go through the same `server_connect` hook ([ADR-0003](adr/0003-single-enforcement-hook.md)).

## Policy model

The policy is **one ordered rule list**: checked from the top, the first matching rule decides, the default
is the last line ([ADR-0019](adr/0019-one-ordered-rule-list.md)). The reference for the decision, with the
operator's view and worked examples, is [rules.md](rules.md); this is how the gateway runs it
(`policy.py`: `evaluate_name`, `evaluate`, `_walk`) for a connection attempt to `host:port`:

1. **Validate** the name (strict DNS syntax, ASCII/punycode only, ≤ 253 chars) — otherwise deny.
2. **Active grant.** If an active grant carries the destination, it decides, as rules at the top of the
   list for its targets ([Grants](#grants)).
3. **The name** (no DNS yet, [ADR-0011](adr/0011-decide-on-names-before-resolving.md)): the first name rule
   that matches, else the default; address rules are not looked at. `deny` → refuse without resolving;
   `ask` → hold and ask the human first. Both always: no address rule can turn them into `allow`. An `allow`
   is never final here.
4. **Resolve** the name (IP literals skip 3–4).
5. **For each address** (the literal, or every resolved one):
   1. **Locked ranges** (`GW_INTERNAL_NETS`, the gateway's own listeners, also behind a NAT64, 6to4 or
      IPv4-compatible IPv6 form): deny, before the list and whatever it says. They are not rules and not
      part of the stored policy.
   2. **IP-literal destination** (`_walk`): the list from the top; the first address rule that contains the
      address is final; nothing matched: the default. A catch-all name rule (`*`) above it does not change
      that: with `deny` it is final, with `allow`/`ask` the address rule below it decides, and only when no
      address rule contains the address does the `*` rule.
   3. **Name destination** (`_walk_name`): a name `deny` is final wherever it stands. Otherwise the first
      address rule with `allow` or `deny` that contains the address says whether the address is open: `deny`
      blocks it, with a reason that names both rules; `allow`, or no such rule, leaves the result of the name
      (its rule, or the default). Address `ask` rules are skipped. An address `allow` therefore never lets a
      name through by itself ([ADR-0013](adr/0013-sni-and-host-bound-to-the-checked-name.md)).
   4. Rules whose port does not match or whose time is up are skipped throughout.
6. **The most restrictive result over all addresses wins** (`deny` > `ask` > `allow`). On `ask` the human is
   asked; the approval adds a rule at the top and the list is walked again for these addresses, so an
   approved name still cannot open a blocked range. The connection is pinned to the checked address
   ([ADR-0007](adr/0007-hard-deny-on-resolved-ips-and-pinning.md)).

The **built-in blocks** (private, loopback, link-local/metadata, CGNAT, multicast and special ranges) and the
`never` entries of the gateway config are ordinary `deny` rules, seeded once at the bottom of the list
(`source: builtin` / `config`) and remembered in `seeded`, so a deleted block is not added again. A seeded
block takes no `expires`, and one whose action is changed becomes an ordinary rule (`source: user`). A
service-port target with `allow_private` skips exactly these seeded blocks, on that port only; every other
rule and the locked ranges apply to it.

Approvals and shortcuts (preset files) are inserted at the top; rules saved from learning mode below the
operator's rules, above the seeded blocks. Expired rules are ignored and pruned every 15 s.

While **learning mode** runs, a host name on one of its ports that no rule matched (and no grant is defined
for) is allowed instead of the default, in step 3 and again in step 5; the locked ranges and every rule,
the built-in blocks among them, still decide first. It is time-limited, held in memory only, and ends on the
emergency stop and on restart (#69).

The gateway counts, per name rule, how often an address `deny` stopped it (`shadowed`), and the
model marks address rules that an earlier one covers completely (`covered_by`); the UI shows both
([rules.md](rules.md#marks-in-the-table)).

At most `max_pending` approvals are open at once; identical log events are coalesced.

Rule matching:

| Field | Semantics |
|---|---|
| `host` | A **name rule**. Case-insensitive glob. `*.example.com` matches `example.com` **and** all subdomains. `*` matches everything, IP literals included. |
| `cidr` | An **address rule**. Matches when the address being checked is inside the range. For an IP-literal destination the first match decides (`allow`, `ask`, `deny`); for a name it only says whether a resolved address is open (`allow`) or blocked (`deny`), and `ask` is skipped. |
| `port` | `443`, `[80, 443]`, `"8000-8100"` or `*` (default). |
| `expires` | Unix timestamp; omitted = permanent. |

Approval scopes map to rules:

| Scope | Rule |
|---|---|
| `once` | allow exact host:port for 2 min (covers follow-up connections of the same operation) |
| `hour` | allow exact host:port for 1 h |
| `allow` + `ttl` | allow exact host:port for the given time (1 min … 30 days; the web UI's *Allow for 5 min* / *Allow for … min*) |
| `always` | allow exact host:port permanently |
| `domain` | allow `*.<registrable domain>`:port permanently. The registrable domain comes from the Public Suffix List **including its private section**, so `foo.github.io` widens to `*.foo.github.io`, never `*.github.io`; not offered for public suffixes or IPs. |
| `deny` | deny exact host:port for 2 min, or for a given `ttl` (*Deny for … min*) |
| `deny_always` | deny exact host:port permanently |

An approval for a name adds a name rule; an approval for an IP literal adds an address rule for exactly that
address and port.

Concurrent connections to the same `host:port` share one pending request (one notification).

An `ask` carries the agent's recent activity (the tool call a Claude Code hook reported, or a
`tallygate note`) as untrusted context for the human. It never influences the decision itself (#74).

While the operator is **away** or in **quiet hours**, an `ask` never waits: it becomes an immediate
`deny` with a message for the agent, and grant requests that need approval are refused the same way (#73).
It never becomes an `allow`. Refused destinations are collected and sent as one digest later.

## State and persistence

| Data | Location | Owner | Notes |
|---|---|---|---|
| Policy | `gateway-data`: `policy.yaml` | egress-gw (uid 10001) | Written atomically; created from the `baseline` preset on first start, with the built-in blocks added at the bottom. A file from before ADR-0019 is migrated once (backup `policy.yaml.pre-0019`, [operations](operations.md#upgrade-to-the-ordered-rule-list)). |
| Event log | `gateway-data`: `events.db` | egress-gw | SQLite/WAL, pruned after `log_keep_days`. Also holds the per-rule hit counters (counted in memory, written every 15 s), the approvals of the last `log_keep_days` and dismissed suggestions. |
| Policy history | `gateway-data`: `policy-history.db` | egress-gw | Every saved policy as a version (time, author, what), the last `policy_history_keep`. Same content as `policy.yaml`: the rules in order (the built-in blocks among them) and `seeded`; no locked ranges, no secrets. |
| Secrets | `gateway-data`: `secrets.json` | egress-gw | Mode 0600, never returned by the API. Named secrets, used by the gateway config (`inject`) and by config-file grants only. |
| Logins of UI grants | `gateway-data`: `grant-credentials.json` | egress-gw | Mode 0600, written atomically, never returned by the API. Each login with the target it is bound to (grant, host, port, scheme, fixed address, pinned certificate); discarded when that target changes (ADR-0020). Unreadable: the gateway starts and adds no login. |
| Gateway CA | `gateway-data`: `mitmproxy/` | egress-gw | Public cert exported to the `ca` volume for the agent. |
| Static gateway config | `/etc/egressgw/config.yaml` (default from `config/gateway.yaml` in the image) | operator | Read-only (override by mounting your own file): injection hosts, read-only hosts, service ports, `never` ranges (seeded once as rules), config grants. |
| Learning mode | memory (`events.db`: session records) | egress-gw | The running session lives in memory only: a restart ends it. Sessions (start, end, ports, who) are kept for the summary. |
| UI-defined grants | `gateway-data`: `grants.yaml` | egress-gw | Active grants and pending requests live in memory (a restart ends them: fail closed). |
| Agent home | `agent-home` | agent (uid 1000) | Claude login, settings, skills, `.gitconfig`, tmux/shell history. |
| Workspace | `workspace` | agent | Repositories. |
| Control | `control-data`: `session-secret`, `password-hash`, `vapid-private.pem`, `push-subscriptions.json`, `login-notice.json` (the end date the Claude-login notices were sent for, `loginwatch.py`, #289), `notify.json` (notification channels saved in the UI, ADR-0018) | control (uid 10002) | Created on first start unless set by environment. Sessions in memory (a restart logs everyone out). Without a writable volume, Web Push is off and the notification channels are environment-only. |
| Shared secrets | `gw-token` (gateway rw, control ro), `ttyd` (control rw, agent ro) | – | API token and console credential, created on first start. The agent never mounts `gw-token`. |

## Process model

| Container | PID 1 | Processes |
|---|---|---|
| egress-gw | `python run.py` → `exec mitmdump` | mitmproxy event loop with the tallygate addon and the aiohttp API server on the same loop |
| control | `python -m app.main` | aiohttp server, gateway SSE subscriber, Telegram long-poll, Matrix `/sync` loop; outbound Web Push, ntfy, Gotify and Pushover requests |
| agent | `tini` → `entrypoint.sh` | supervisor loop (5 s) restarting: tmux session `rc` (`rc-loop.sh`: `claude remote-control` in a restart loop that keeps the environment), ttyd × 3, `status.py` |

## Grants

Grants are named, time-limited bundles of destinations that the agent requests and the operator approves,
such as LAN services ([user documentation](grants.md), [ADR-0012](adr/0012-grants-for-scoped-temporary-access.md)).
They are under the same rules as everything else: while a grant is active, its targets behave like rules at
the top of the list. A target that names an address (an IP as host, or a fixed `address`) is an address rule
and may be local; a target that is only a name is checked like a name rule, so the address rules of the
list still apply to what it resolves to (a `deny` blocks it, an `allow` above the block opens it). The
locked ranges are refused for every grant.

```mermaid
sequenceDiagram
    participant A as agent (tallygate CLI)
    participant G as egress-gw
    participant C as control / bots
    participant H as Operator
    A->>G: POST :8079/v1/grants/homeassistant/request {write, 30m, reason}
    G-->>C: SSE grant_request
    C->>H: card / Telegram buttons / Matrix message
    H->>C: Approve read-only
    C->>G: POST /grant-requests/{id}/decide {read}
    G-->>A: (long poll) approved, granted_level=read
    A->>G: GET http://ha.lan:8123/api/states (via proxy)
    G->>G: active grant → fixed address of the target (no lookup), not locked, pin IP
    G->>G: per request: Host == ha.lan, path /api/*, method GET ✔
    A->>G: POST /api/services/light/turn_off
    G-->>A: 403 grant homeassistant is read-only
```

An active grant is consulted **before** the rules, but only when the rules would not already allow the
name (a target with a fixed address and an IP destination always use the grant): grants add access, they
never narrow it. HTTP(S) grant targets are always intercepted, so method,
path and Host can be enforced on every request. Non-HTTP bytes on such targets are cut, and `tcp`
targets are passed through.

## Ports and addresses

| Service | Address | Port | Reachable from |
|---|---|---|---|
| HTTP(S) proxy | 172.31.10.2 | 3128 | agent-net |
| SOCKS5 | 172.31.10.2 | 1080 | agent-net |
| DNS (NXDOMAIN) | 172.31.10.2 | 53/udp | agent-net |
| Service ports | 172.31.10.2 | per config | agent-net |
| Gateway API | 172.31.11.2 | 8081 | control-net (control only) |
| Grant request API | 172.31.10.2 | 8079 | agent-net (list / request / poll grants, report activity) |
| Control UI | 172.31.12.3 | 8080 | mgmt / published to `CONTROL_PUBLISH` (default: the host's loopback address) |
| Agent status | 172.31.10.10 | 7680 | agent-net (control) |
| ttyd rc/bash/claude | 172.31.10.10 | 7681–7683 | agent-net (control) |

## Design decisions

See [docs/adr/](adr/README.md) for the architecture decision records.
