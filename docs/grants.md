# Grants: controlled access to your home network and other sensitive services

Approving single connections works for the open internet. It is the wrong unit for "let the agent check
Home Assistant" or "let it SSH into the NAS for ten minutes". A **grant** is a named, scoped,
time-limited bundle of access that you define once. The agent requests it with a reason, and you approve
it with one tap. When the time runs out, the rule list alone decides again.

A grant is a **bundle of destinations under the same rules as everything else**: while it is active, its
targets behave like rules at the top of the [one ordered rule list](rules.md#how-a-destination-is-decided),
with paths, access levels and a time limit on top. It is not a way around the list.
[How access works](access.md) shows where grants sit next to rules.

```text
agent:  tallygate request homeassistant --write --ttl 30m --reason "turn off the living room lights"
you:    grant homeassistant (write) for 30m   [Allow write for 30m]  [Allow read-only]  [Deny]
agent:  granted: homeassistant (read) for 30 min
        note: you asked for write but were granted read only
```

![Grant request on the approvals page](images/approvals.png)

## What a grant contains

| Part | Meaning |
|---|---|
| **targets** | `host:port` plus `scheme`. `https`/`http` targets are inspected per request (method, path, Host). `tcp` passes raw traffic through (SSH, databases, MQTT …). Hosts can be exact, `*.lan` wildcards or IPs. A wildcard covers subdomains only: unlike in rules, `*.example.lan` does not include `example.lan`. |
| **paths** | HTTP path patterns (`/api/*`): globs in which `*` also matches `/`, compared case-sensitively with the path without its query. Paths are matched after rejecting traversal tricks: `.` and `..` segments, `//`, backslashes, spaces and control characters, an encoded `.`, `/`, `\` or NUL (`%2e`, `%2f`, `%5c`, `%00`), any of these hidden by repeated encoding, more than three layers of encoding, and a `%` that is left after decoding. |
| **levels** | `read` = `GET`/`HEAD`/`OPTIONS` only, no WebSocket upgrades. `write` = every method. A grant can offer one or both. `tcp` targets are only usable at `write`. |
| **approval** | Per level: `ask` (a human decides) or `auto` (granted at once, still logged and shown). A common choice is `read: auto, write: ask`. `auto` also applies while you are away or in quiet hours (see the notes below). |
| **address** | Fixed IP for the target (*Fixed IP* in the UI): the gateway connects to this address instead of resolving the name. It is what lets a target with a name be a device on the local network, see [Local targets and name-only targets](#local-targets-and-name-only-targets). |
| **tls_fingerprint** | SHA-256 of the service's certificate: lets the gateway trust a self-signed cert (Proxmox, a NAS, a router) **without** turning verification off. `tls_verify: false` exists (config-file grants only), but avoid it. |
| **login** (a grant defined in the UI) | What the gateway adds to every request so that the destination lets it in: Basic auth with a user name and a password, a bearer token, or one other header. You choose the kind per target in the grant editor and enter the values there ([Logins in the UI](#logins-in-the-ui)). The login is kept by the gateway for exactly that target, the agent never sees it, and the agent's own `Authorization`/`Cookie` are stripped. |
| **inject** (a grant in the config file) | The same for a grant in `config/gateway.yaml`: Basic auth, a bearer token, or any other header, written with the names of stored secrets ([How credentials are added](#how-credentials-are-added)). The secret lives in the gateway, and the agent never sees it. On a host with an inject rule, the agent's own `Authorization`/`Cookie` (`inject_strip_headers`) are stripped. For exact-host `https` targets; for a plain-`http` device on your own network see [Credentials over plain HTTP](#credentials-over-plain-http). While a referenced secret is missing, the request goes out without the header. **Config-file grants only**: a UI grant has a login instead. |
| **default_ttl / max_ttl** | How long an approval lasts (1 min … 7 days). The agent may ask for less or more; the duration is capped at `max_ttl`. |

Defaults and limits:

- The name matches `[a-z0-9][a-z0-9_-]{0,47}`; the description is cut at 300 characters. Unknown fields are
  rejected. A grant needs at least one target.
- `scheme` defaults to `https`, `paths` to `["/*"]`. A path pattern starts with `/` and has at most 200
  characters.
- `levels` defaults to `[read]`. `approval` defaults to `ask`; one word (`approval: auto`) applies to every
  level.
- **`approval: auto` and away mode.** An `auto` level is granted at once even while you are away or in quiet
  hours: you authorised it beforehand, and [away mode](user-guide.md#away-mode-and-quiet-hours) only refuses
  what needs a person. Each such activation is listed under *While you were away* and in the digest as
  *activated automatically* (grant, level, how often, when last). The emergency stop suspends automatic
  approval, also while you are away; then the request is refused like any other.
- `default_ttl` defaults to `1h`, `max_ttl` to `4h`. Durations are written `90s`, `30m`, `4h`, `2d` or as
  seconds. A requested duration below one minute is raised to one minute.
- `tcp` targets take no `paths` and no TLS options, `http` targets no TLS options. A grant with only `tcp`
  targets cannot be `[read]`.
- `address` must be an IP and needs an exact host (no wildcard).
- An `inject` entry names a `host` and one way to log in: `basic`, `bearer`, or `header` + `value`
  ([How credentials are added](#how-credentials-are-added)). The `host` must be an
  exact `https` target of the grant. With `plain_http: true` it applies to an exact `http` target instead
  ([Credentials over plain HTTP](#credentials-over-plain-http)).
- A grant in the config file wins over a UI grant with the same name.

## Defining grants

### In the config file (`config/gateway.yaml`)

```yaml
grants:
  homeassistant:
    description: Home Assistant REST API
    targets:
      # a local device by name: the fixed address is what opens it
      - {host: ha.lan, address: 192.168.1.20, port: 8123, scheme: http, paths: ["/api/*"]}
    levels: [read, write]
    approval: {read: auto, write: ask}
    default_ttl: 1h
    max_ttl: 4h
    # no `inject` here: credentials go over https (next example) or, for a device that has
    # no https, with plain_http: true (the kodi example below)

  proxmox:
    description: Proxmox VE API, read-only
    targets:
      - host: pve.lan
        address: 192.168.1.30
        port: 8006
        paths: ["/api2/json/*"]
        tls_fingerprint: "AB:CD:…"       # openssl s_client -connect pve.lan:8006 </dev/null | openssl x509 -noout -fingerprint -sha256
    levels: [read]
    inject:
      - {host: pve.lan, header: Authorization, value: "PVEAPIToken=${pve_token}"}   # Proxmox's own scheme

  kodi:
    description: Kodi JSON-RPC (plain HTTP with Basic auth)
    targets:
      - {host: kodi.lan, address: 192.168.1.50, port: 8080, scheme: http, paths: ["/jsonrpc"]}
    levels: [write]
    inject:
      # the secret kodi_password is the password as it is; it crosses your network unencrypted
      - {host: kodi.lan, basic: {username: kodi, password: "${kodi_password}"}, plain_http: true}

  nas-ssh:
    description: SSH to the NAS
    targets: [{host: 192.168.1.40, port: 22, scheme: tcp}]    # an IP as host names the address too
    levels: [write]
    default_ttl: 30m
    max_ttl: 1h
```

Store the referenced secrets (`pve_token`, `kodi_password`) in the UI under **Grants → Secrets for grants from
the config file**: enter the name exactly as it is written in the template (lower-case letters, digits and
`_`) and the value, then *Save secret*. A grant that refers to a secret that is not saved yet says so on its
card, with a *Set …* button that opens the form with the name filled in. Secrets are write-only: the list
shows the names with *value saved*, never a value. *Replace value* on a row, or saving under the same name
again, overwrites it. Only grants from the config file can refer to them. A grant you define in the UI needs
none of this: its login is entered in the editor ([Logins in the UI](#logins-in-the-ui)).

### In the UI

**Grants → Create grant…** asks for five things: a name, the address (`192.168.1.20:8123`, or a URL such as
`https://api.example.com/v1/`, whose path then limits the grant), the type (HTTPS, HTTP, or TCP for SSH and
databases), read-only or full access, and for how long each approval lasts. Everything else (automatic
approval, separate default and maximum durations, paths, several targets, a fixed IP, a pinned certificate)
is under **Advanced options** and keeps its defaults until you change it; a grant that uses those settings
says so in the simple form. Between the two is **Login**: how the destination wants to be logged in to
([Logins in the UI](#logins-in-the-ui)). Grants from the config file are shown read-only. UI grants are stored
in `grants.yaml` in the `gateway-data` volume, their logins in `grant-credentials.json` next to it. The
*Grants* tab holds the defined grants with the editor, the active grants and the secrets of config-file
grants.

![Grants tab](images/grants.png)

![Grant editor](images/grant-editor.png)

**Quick settings → Local network** is the short form for the most common case, one device on your network:
name, IP address, port, type (HTTP, HTTPS or TCP), read-only or full access, and the duration. *Create grant*
defines a grant for exactly that address and port, with every use approved by you; edit or delete it on the
*Grants* tab. The form is always available. Enter the device's IP address: if you enter a name that resolves
into a blocked range, the gateway refuses the grant and the message under the form names the address to
enter instead.

### Logins in the UI

Many destinations want a login: a NAS, Home Assistant, Kodi's web server, an API with a key. In the grant
editor every target has a **Login** choice, and the fields follow it:

| Login | You enter | The gateway sends |
|---|---|---|
| **None** | nothing | nothing; what the agent sends itself passes |
| **Basic auth** | a user name and a password | `Authorization: Basic …`, with both encoded as Basic auth wants it |
| **Bearer token** | the token | `Authorization: Bearer <token>` |
| **Other header** | a header name (`X-Api-Key`) and its value | that header with that value |

Enter the password, token or key as it is. There are no secret names and no templates to write, and nothing
to encode by hand. *Save grant* saves the grant and its logins. From then on the gateway adds the login to
every request the agent makes **through this grant** to that target, after the grant's checks (Host, path,
level), and removes the `Authorization` and `Cookie` headers the agent sent itself. The agent never sees the
login: not in a request, not in `tallygate grants`, not in an error.

**What you see afterwards.** The grant's card and the editor say how each target logs in (*basic auth as
kodi*, *bearer token*, *header X-Api-Key*) and *password saved*. A saved value is never shown again, anywhere:
the editor offers **Replace login** and **Remove login**, and the Log records who set, replaced or removed a
login and when one was discarded.

**A login belongs to the destination it was entered for.** The gateway keeps it together with the target's
host, port, type (`https`/`http`), fixed IP and pinned certificate, and adds it only on a connection that
this exact target of this grant carries: never on another target of the grant, never through a wildcard
target, never for another grant. If you change one of these on the target, remove the target, or delete the
grant, **the login is discarded and has to be entered again**; the editor says so before you save, and
changing the target back does not bring the login back. Paths, levels, approval, durations and the
description can be changed freely. This is what keeps the old rule true (threat T34): whoever gets hold of a
UI session or the API token cannot make the gateway send a saved login, or any other stored secret, to a
destination of their choosing. They can only enter a login of their own for a destination, which tells them
nothing new.

For the same reason a UI grant still **cannot use `inject`** or refer to a stored secret (`${name}`): the UI
and the API reject such a definition, and a UI grant saved by an older version with `inject` is ignored at
start (and logged). What you type as a login is sent exactly as typed: `${github_token}` is those characters,
never the GitHub token. `tls_verify: false` stays config-file only as well; pin the certificate's fingerprint
instead.

**Over plain HTTP** a login crosses the network unencrypted on every request, as it does when your browser
logs in to that device: anyone on the network path can read it. The editor therefore offers a login for an
`http` target only if the target names an address on your own network (an IP as host, or a *Fixed IP*; never
a public address, never only a name), and you have to tick **Send the login unencrypted over plain HTTP**.
Use a login that is good for this device only. The card then says *plain HTTP, unencrypted*.

Limits and details:

- A login needs an exact host and an `https` or `http` target. A wildcard target and a `tcp` target take none.
- One login per target. Values have at most 8192 printable characters, a user name at most 256 and no `:`.
  A header name has letters, digits and `-`; headers that route or frame a request (`Host`,
  `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Expect`, `Via`,
  `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Proxy-*`) cannot be set as a login; `Cookie` can.
- The login is added while the grant is active and carries the connection. A name that one of your rules
  already allows does not go through the grant ([Grants add access](#how-it-is-enforced)), so it gets no
  login either: give the target a fixed IP, or remove the rule.
- An export of the policy contains the UI grants **without** their logins, and an import never brings one.
  A grant whose targets are unchanged by an import keeps its logins; one whose target changed loses that
  login. The policy history holds rules, not grants or logins.
- The logins are kept in `grant-credentials.json` in the `gateway-data` volume (mode 0600), apart from the
  named secrets. If that file cannot be read, the gateway starts, adds no login to any request, and the
  *Grants* tab and the Log say so; enter the logins again. A login whose grant or target no longer exists
  (after a restore of older files, or when a config-file grant takes over the name) is removed at start.
- Defined in `config/gateway.yaml` instead? Use `inject`, below; the config file is the place for grants that
  should not be editable in the UI at all.

## Local targets and name-only targets

Whether a target may be a device on your local network follows from **what the target names**, exactly as
for rules ([name rules and address rules](rules.md#name-rules-and-address-rules)):

| Target | Counts as | May it be inside a blocked range? |
|---|---|---|
| an IP address as host (`192.168.1.40`) | an address rule at the top of the list | yes |
| a name with a fixed `address` (`ha.lan` at `192.168.1.20`) | an address rule at the top of the list; the name is not looked up | yes |
| only a name (`api.example.com`, `ha.lan`, `*.lan`) | a name rule at the top of the list | **not by itself**: every address the name resolves to is checked like for a name rule. If the first address rule with `allow` or `deny` that contains it is a `deny`, the connection is refused |

The reason is the one given for rules: a name points wherever its DNS says, so only a target that names the
address opens a blocked range ([why](rules.md#why-a-name-rule-cannot-open-a-blocked-range)). A name-only
target is checked like a name rule: set the fixed address on the target, or add an allow rule for the
address above the block on *Destinations*, which opens the address for the target too.

**A fixed address opens the name, not the address.** With `ha.lan` at `192.168.1.20`, the agent reaches
`http://ha.lan:8123/…`, where the grant's paths and level apply. `http://192.168.1.20:8123/…` is not part of
the grant: it is decided by the rule list like any IP, and refused without a prompt unless a rule allows the
address (`… is the address of ha.lan (grant …): reach a grant target by its name`). Only a target whose host
is the IP itself is reached by IP.

**A target that names an address is not subject to the blocked ranges or to your `deny` rules at all**, only
to the locked ranges. That includes addresses you may not think of as "a device": loopback (`127.0.0.1`, the
gateway container itself, on ports that are not its own listeners), the cloud metadata address
`169.254.169.254`, and the `never` entries of the gateway config. Earlier releases closed those to every
grant. A grant is still defined by you and, with `approval: ask`, approved per use; read the address of a
target before you save or approve it ([threat model](threat-model.md#residual-risks)).

What you see:

- **Saving in the UI or through the API** a target that is only a name and resolves into a blocked range now
  is refused: `grant ha: ha.lan resolves to 192.168.1.20, inside blocked range 192.168.0.0/16 (rule
  block-192.168.0.0_16). A target that is only a name cannot open a blocked range: set the fixed address
  192.168.1.20 on this target (or use the IP as its host)`. A name that does not resolve at that moment, and
  a wildcard, are accepted; every connection is checked again when it is made.
- **At connection time** (also for grants from the config file, which are not checked when the gateway
  starts): `grant ha: name allowed by the grant, but it resolves to 192.168.1.20, inside blocked range
  192.168.0.0/16 (rule block-192.168.0.0_16): set a fixed address on the grant target`.
- The [locked ranges](rules.md#locked-ranges) (the tallygate stack itself) apply to every grant. A UI grant
  whose target names a locked address is refused when it is saved.

A grant target on the local network is tagged *local* in the list of defined grants.

### Removed options

Earlier releases had a separate switch for local targets. It is gone; old files are still read:

| Option | What happens to it now |
|---|---|
| `lan: true` on a target | Ignored, logged once per target. A target with an IP or a fixed `address` keeps working. A target that is only a name no longer reaches a blocked range: add its `address`. |
| a target with an IP or a fixed `address` inside a blocked range that did **not** have `lan: true`, or - with or without it - inside the old never list (loopback, link-local/metadata, multicast, the `never` entries of `gateway.yaml`) | It could be saved before, but was always refused. Now it is reachable while its grant is active. The upgrade names each one in the log (`NOTE grant …: target … names the address … inside blocked range …`, and whether a level is approved automatically); delete the target if that is not wanted. |
| `grants_lan_allow` in `gateway.yaml` | Ignored, logged once at start. UI grants are no longer limited to listed ranges; delete the key. |
| `grants_never`, and the `never` scope `all+lan` | Read as plain `never` entries: blocked ranges seeded as rules. |
| *This is a device on my local network* in the grant editor | Removed. Nothing to tick: enter the IP, or set *Fixed IP*. |

Every removed key in one table: [configuration](configuration.md#removed-and-ignored-keys). What the upgrade
does to `grants.yaml`: [operations](operations.md#upgrade-to-the-ordered-rule-list).

### How credentials are added

The gateway adds credentials as an **HTTP request header**, on every request that passes the grant's checks.
It never changes the URL, the query string or the body, and it does not fill in login forms or keep cookies.
That holds for the [login of a UI grant](#logins-in-the-ui) and for the `inject` entries of a grant in the
config file. There are three ways to write an `inject` entry, one per entry:

| You write | The gateway sends | Save as the secret |
|---|---|---|
| `basic: {username: kodi, password: "${kodi_password}"}` | `Authorization: Basic …`, with the user name and the password encoded as Basic auth wants it | the password, as it is |
| `bearer: "${ha_token}"` | `Authorization: Bearer <token>` | the token |
| `header: X-Api-Key`, `value: "${nas_key}"` | that header with that value. `header` defaults to `Authorization`, for schemes of their own such as `value: "PVEAPIToken=${pve_token}"` | the key |

`${name}` stands for a secret saved under *Grants → Secrets*; you choose the name. Nothing has to be encoded by
hand. The user name of `basic` may be written out or be a secret too (`username: "${kodi_user}"`). While a
secret is not saved, the request goes out without the header, and the grant's card says which one is missing.

A service that wants its key in the URL (`?apikey=…`) or a login by form and cookie is not covered: the agent
would see such a URL in redirects and error pages, and a session cookie would have to be kept by the gateway.

### Credentials over plain HTTP

Some devices on a home network only speak plain HTTP and still want a login: Kodi's web server with Basic
auth, an older camera, a printer. Without credentials every request through the grant gets `401`, and the
agent must not have the password. `plain_http: true` on an `inject` entry lets the gateway set the header on
such a target:

```yaml
inject:
  - {host: kodi.lan, basic: {username: kodi, password: "${kodi_password}"}, plain_http: true}
```

Save the password under *Grants → Secrets* as `kodi_password`, as it is. The gateway builds the header
([How credentials are added](#how-credentials-are-added)).

**What it means.** The secret crosses the network unencrypted on every request, exactly as it does when your
browser logs in to that device. Anyone who can read the traffic between the gateway and the device can read
it. The gateway therefore accepts it only where that path stays in your own network:

- `plain_http` is for grants from the config file, like every `inject`. A grant defined in the UI has the
  same thing as a checkbox in its editor, under the same conditions ([Logins in the UI](#logins-in-the-ui));
- the `http` target must be an exact host that **names its address**: a fixed `address`, or an IP as host.
  The secret then never follows a DNS answer;
- that address must not be a public one. For anything reachable over the internet, use `https`;
- every `http` target of that host in the grant has to meet this, and the entry never applies through a
  wildcard target.

An entry without `plain_http` is never sent over plain HTTP, also when the same host has an `http` and an
`https` target in one grant. Everything else is as on `https`: the header is set per request after the
grant's checks (Host, path, level), the agent's own `Authorization` and `Cookie` are removed, and the agent
never sees the value. The gateway logs a warning for each such entry when it starts, and the grant card in
the UI says *plain HTTP, unencrypted*. Use a login that is good for this device only.

The `destinations:` form of the config file ([configuration](configuration.md)) cannot express `plain_http`;
define such a grant under `grants:`.

## Using grants

| Who | How |
|---|---|
| Agent | `tallygate grants` lists what exists. `tallygate request <name> [--write] [--ttl 30m] --reason "…"` asks and waits for the decision, up to `--timeout` seconds (default 300); `--no-wait` returns at once, and `tallygate status <id>` shows the state later. Exit codes: 0 granted, 1 denied or expired, 2 usage or connection error. `tallygate note "…"` tells you what the agent is about to do. The agent image tells Claude about this in its managed `CLAUDE.md`, and a refused connection mentions the grant (`available via grant homeassistant`). |
| You | Approve, approve read-only, or deny on the Approvals page, in Telegram (buttons) or in Matrix (👍 approve, 📖 read-only, 👎 deny, or reply `approve 3` / `read 3` / `deny 3`; `allow` and `block` work too). A Web Push notification offers read access and *Deny* only: write access needs the UI or a chat. Revoke at any time: **Grants → Revoke**, Telegram's *Revoke* button, or `revoke 3` in Matrix. You can also activate a grant yourself (**Activate read/write**). |

Only one instance of a grant is active at a time; a new approval replaces the old one (level and end time
change in place, so open connections continue under the new level). Pending requests
time out after `grant_request_timeout` (300 s). At most `grant_max_pending` (3) can be open at once.

## How it is enforced

1. A connection to a target of an **active** grant is handled by the grant, as if its targets were rules at
   the top of the list. The fixed `address` is used, or the name is resolved. The
   [locked ranges](rules.md#locked-ranges) are refused for every grant. A target that names an address is
   then allowed; for a target that is only a name, the address rules of the list still apply to what it
   resolves to, as for a name rule ([above](#local-targets-and-name-only-targets)). The connection is pinned to the
   checked IP.
2. `https`/`http` targets are **always intercepted**, so every request is checked:
   - plain HTTP to an `https` target is refused;
   - the `Host` header must equal the granted host;
   - the path must be canonical and match;
   - on `read`, only safe methods are allowed and upgrades are refused;
   - credentials are added: the `inject` entries of a config-file grant (`https` targets, and `http` targets
     with `plain_http: true`), or the login of a UI grant on the one target it was entered for;
   - on GitHub hosts, `github_repos` still applies: a grant does not widen it;
   - anything that is not HTTP on such a target is cut.
3. Upstream TLS is verified normally, or against the pinned fingerprint, or not at all with
   `tls_verify: false`.
4. When the grant expires or is revoked, new connections and new requests on open HTTP connections are
   refused. Established `tcp` sessions (e.g. an open SSH session) are not cut; keep `max_ttl` short for those.

Grants **add** access. A name that your rules already allow is unaffected by a grant that also covers it: the
rules decide, without the grant's limits. A target with a fixed `address` and a destination given as an IP
address always go through the active grant and its checks. A destination that a grant is defined for, but
that is not allowed while the grant is inactive, is refused with a hint (`available via grant <name>`)
instead of a connection prompt.

## Choosing levels well

- `read` relies on HTTP semantics. Most APIs (Home Assistant, Proxmox, Synology) do not change anything on
  `GET`. Check yours before setting `read: auto`.
- Narrow paths are the strongest control: `/api/states*` is better than `/api/*` if that is all you need.
- Prefer `https` with a login in the grant over handing the agent credentials. The agent then never has a
  token it could misuse outside the grant. For a device without `https`, a login over plain HTTP keeps the
  password away from the agent as well, at the price of sending it unencrypted inside your network.
- For `tcp` grants (SSH), use a dedicated key with a restricted account on the target. The gateway can only
  decide *whether* the connection exists, not what happens inside it.
