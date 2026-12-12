# Operations runbook

- [Requirements](#requirements)
- [Installation](#installation)
  - [With Docker Compose (recommended)](#with-docker-compose-recommended)
  - [Reaching the UI](#reaching-the-ui)
  - [Versions and pinning](#versions-and-pinning)
  - [Verifying the images](#verifying-the-images)
  - [Host directories](#host-directories)
  - [From source](#from-source)
  - [Custom agent image](#custom-agent-image)
  - [Docker log rotation](#docker-log-rotation)
- [Reverse proxy](#reverse-proxy)
  - [Authenticating proxy](#authenticating-proxy)
- [First-time setup](#first-time-setup)
- [Changing the UI password](#changing-the-ui-password)
- [Day-to-day](#day-to-day)
- [Upgrades](#upgrades)
  - [Upgrading and rolling back](#upgrading-and-rolling-back)
  - [Upgrade to the ordered rule list](#upgrade-to-the-ordered-rule-list)
  - [Restoring the built-in blocks](#restoring-the-built-in-blocks)
- [Resource limits](#resource-limits)
- [Backup and restore](#backup-and-restore)
- [Resetting the agent after a compromise](#resetting-the-agent-after-a-compromise)
- [Monitoring](#monitoring)
- [Troubleshooting](#troubleshooting)
- [Migrating from another Claude Code container](#migrating-from-another-claude-code-container)
- [Uninstall](#uninstall)

## Requirements

- Linux host or VM with Docker Engine ≥ 25 and the Compose plugin (amd64 or arm64).
- ~6 GB free disk for images plus your workspace. Keep an eye on the disk: see
  [resource limits](#resource-limits).
- A claude.ai subscription (Pro/Max/Team/Enterprise) for Remote Control. API keys don't work with Remote
  Control.
- Recommended: a reverse proxy with TLS and SSO (Caddy, Traefik, nginx + Authelia/Authentik/oauth2-proxy).

## Installation

### With Docker Compose (recommended)

Prebuilt images for amd64 and arm64 are published on GHCR: `tallygate-gateway`, `tallygate-control` and
`tallygate-agent` under `ghcr.io/philippmundhenk/`. You only need the compose file **of a release**: it is
pinned to the images of that release (see [Versions and pinning](#versions-and-pinning)).

```bash
mkdir tallygate && cd tallygate
curl -fsSLO https://github.com/PhilippMundhenk/tallygate/releases/latest/download/compose.yaml
docker compose up -d
docker compose logs control | grep -A1 password    # the generated UI password
```

The generated password stays readable in the control log (`docker compose logs`) until the log is rotated,
so change it after the first login, see [Changing the UI password](#changing-the-ui-password).

Open `http://127.0.0.1:8080` on the Docker host and continue with [First-time setup](#first-time-setup).
From another machine, see [Reaching the UI](#reaching-the-ui): an SSH tunnel, HTTPS through a reverse proxy,
or the port on the whole network.

### Reaching the UI

The UI speaks plain HTTP. By default it is therefore published on the Docker host's loopback address only,
and reaching it from another machine is your choice:

| Setup | `CONTROL_PUBLISH` | How you open it |
|---|---|---|
| On the host itself (default) | `127.0.0.1:8080` | `http://127.0.0.1:8080` in a browser on the Docker host |
| SSH tunnel (default) | `127.0.0.1:8080` | `ssh -L 8080:127.0.0.1:8080 <host>`, then `http://127.0.0.1:8080` on your machine |
| TLS reverse proxy on the same host (recommended) | `127.0.0.1:8080` | `https://tallygate.example.org`, see [Reverse proxy](#reverse-proxy) |
| Proxy container on the `mgmt` network | no published port | `https://tallygate.example.org`, see [Authenticating proxy](#authenticating-proxy) |
| The whole network, plain HTTP | `0.0.0.0:8080` (or one address: `192.168.1.10:8080`) | `http://<host>:8080`. The UI shows a warning. |

Before you set `CONTROL_PUBLISH=0.0.0.0:8080` (the default up to 0.4.0):

- The password and the session cookie cross the network unencrypted. Whoever can read the traffic controls
  the policy, the consoles (code execution in the agent) and the use of the stored GitHub token.
- **A host firewall does not close the port.** Docker publishes ports with its own NAT rules, which are
  applied before the rules of ufw or firewalld: a `ufw deny 8080` has no effect on a published port. Limit
  it with the address in `CONTROL_PUBLISH` (one interface instead of `0.0.0.0`) or with rules in Docker's
  `DOCKER-USER` chain.
- On a host with a public address, `0.0.0.0` publishes the UI to the internet.

`CONTROL_PUBLISH` is a compose variable: set it in `.env` or as a stack variable (Portainer), or change the
default in the `ports:` line. Under the service's `environment:` it has no effect. Apply a change with
`docker compose up -d`.

The session cookie follows the connection (`COOKIE_SECURE=auto`): `Secure` over HTTPS, so it is never sent
unencrypted once you use a proxy, and a normal cookie over plain HTTP, so the tunnel and the plain-HTTP
setup work without changes.

None of these setups lets the agent reach the UI: control listens only on its `mgmt` address, the Docker host
has no address on `agent-net`, and the gateway refuses private addresses (`bypass.sh` checks all three).

On first start the containers create everything they need in Docker volumes:

| Volume | Mounted in | Contains |
|---|---|---|
| `gateway-data` | egress-gw | policy, event log, stored secrets (GitHub token), CA key |
| `gw-token` | egress-gw (rw), control (ro) | management API token |
| `control-data` | control | session secret, UI password hash |
| `ttyd` | control (rw), agent (ro) | console credential |
| `ca` | egress-gw (rw), agent (ro) | the gateway's public CA certificate |
| `agent-home`, `workspace` | agent | Claude login and settings; your repositories |

Settings go into a `.env` file next to `compose.yaml`; all of them are optional. Start from
[`.env.example`](../.env.example) and see the [configuration reference](configuration.md). The ones you will
most likely want: `PUBLIC_URL` and `TRUSTED_PROXIES` for a [reverse proxy](#reverse-proxy), `RC_NAME`, and
Telegram or Matrix for phone approvals. Apply changes with `docker compose up -d`.

To keep state in host directories instead of volumes, see [Host directories](#host-directories).

To change the static gateway configuration (grants, service ports, credential injection), save
[`config/gateway.yaml`](../config/gateway.yaml) as `gateway.yaml` next to `compose.yaml`, edit it and
uncomment the `./gateway.yaml:/etc/egressgw/config.yaml:ro` line in `compose.yaml`.

Check the isolation with the UI's **Setup → Isolation self-test**. The authoritative test runs on the host, with a
separate probe container:

```bash
curl -fsSLO https://github.com/PhilippMundhenk/tallygate/releases/latest/download/bypass.sh
bash bypass.sh                 # must end with ALL CHECKS PASSED
```

### Versions and pinning

`compose.yaml` holds the isolation itself: the networks, `GW_INTERNAL_NETS`, the hardening options and the
self-test probes. It belongs to one version of the images, so take both from the same release:

- **The `compose.yaml` attached to a release starts the images of that release.** The release job writes the
  version into it (`…/tallygate-gateway:${TALLYGATE_VERSION:-X.Y.Z}`), so `docker compose pull` never moves
  an installation to another version by itself. The link `releases/latest/download/compose.yaml` is the
  newest release; `releases/download/vX.Y.Z/compose.yaml` is a specific one.
- **By digest:** each release also attaches `compose.digests.yaml`, an override that names the three images
  by their `sha256` digest. With it a tag that was moved or replaced in the registry cannot change what
  runs: `docker compose -f compose.yaml -f compose.digests.yaml up -d`, or once in `.env`:
  `COMPOSE_FILE=compose.yaml:compose.digests.yaml`. `TALLYGATE_VERSION` has no effect then.
- The `compose.yaml` on the `main` branch of the repository defaults to `:latest` (the newest release). It
  is meant for building from source and for trying `main`; do not install from it.
- `TALLYGATE_VERSION` in `.env` still overrides the tag, e.g. `0.4` to follow the patch releases of a minor
  version. Then the images move on `docker compose pull` while `compose.yaml` stays: read the changelog of
  each release and fetch its `compose.yaml` too. A gateway that finds no `GW_INTERNAL_NETS` (a compose file
  from before the setting) does not start.

Each release also attaches `.env.example`, `gateway.yaml` and `bypass.sh` for that version.

Releases up to 0.4.0 attached the unpinned `compose.yaml` and no digests: with those, set
`TALLYGATE_VERSION=0.4.0` in `.env`.

### Verifying the images

The images on GHCR are signed with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
(keyless: the signature is bound to the GitHub Actions workflow that built the image, there is no key to
distribute). Releases after 0.4.0 are signed. To check an image before you start it:

```bash
cosign verify ghcr.io/philippmundhenk/tallygate-gateway:0.4.2 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/PhilippMundhenk/tallygate/.github/workflows/ci.yml@refs/tags/v0.4.2
```

Repeat it for `tallygate-control` and `tallygate-agent`. The identity is the workflow file in this
repository at the release tag; for the `:main` and `:sha-…` images it ends in `@refs/heads/main`. A
successful check prints the verified claims and the digest it checked. To be sure that the verified image
is the one that runs, verify the digest lines of `compose.digests.yaml` (`…:0.4.2@sha256:…` instead of the
tag) and start with that file. Docker itself does not check signatures: the check is this command.
Build provenance and an SBOM are attached to every image as well
(`docker buildx imagetools inspect <image> --format '{{ json .Provenance }}'`).

### Host directories

Docker volumes get the right owners automatically. **Host directories do not**: Docker creates a missing
directory as `root`, and the containers run as fixed unprivileged users without any capabilities, so they
cannot write there. The container then stops with a message like `egress-gw cannot write to /data (it runs as
uid 10001)`. Create the directories with these owners before the first start:

| Volume | Container path | Owner (uid:gid) | Mode | `.env` variable | Contains |
|---|---|---|---|---|---|
| `gateway-data` | egress-gw `/data` | `10001:10001` | 700 | `GATEWAY_DATA` | policy, log, secrets, CA key |
| `gw-token` | egress-gw `/run/tallygate/gw`, control (ro) | `10001:10001` | 755 | – | API token (recreated) |
| `ca` | egress-gw `/ca`, agent (ro) | `10001:10001` | 755 | – | public CA certificate (recreated) |
| `control-data` | control `/data` | `10002:10002` | 700 | `CONTROL_DATA` | UI password hash, session secret |
| `ttyd` | control `/run/tallygate/ttyd`, agent (ro) | `10002:10002` | 755 | – | console credential (recreated) |
| `agent-home` | agent `/home/agent` | `1000:1000` | 755 | `AGENT_HOME` | Claude login, settings |
| `workspace` | agent `/workspace` | `1000:1000` | 755 | `WORKSPACE` | your repositories |

The users don't need to exist on the host; `chown` takes the numbers. For all seven under one directory:

```bash
cd /srv/tallygate
sudo mkdir -p gateway gw-token ca control-data ttyd agent-home workspace
sudo chown 10001:10001 gateway gw-token ca
sudo chown 10002:10002 control-data ttyd
sudo chown 1000:1000 agent-home workspace
sudo chmod 700 gateway control-data
```

The four with an `.env` variable hold everything worth keeping; set them to the host paths. `./setup.sh
/srv/tallygate` from the repository prepares those four and writes the variables. `gw-token`, `ca` and `ttyd`
are recreated on every start; keep them as volumes unless you replace them in `compose.yaml` yourself as above.
Don't set `user:` in compose: the images are built for these uids.

### From source

Builds the images from a checkout instead of pulling them, for development or to change the code:

```bash
git clone https://github.com/PhilippMundhenk/tallygate.git && cd tallygate
./setup.sh                # optional: creates .env; `./setup.sh /srv/tallygate` also uses host directories
make up                   # docker compose -f compose.yaml -f compose.build.yaml up -d --build
make bypass-test          # authoritative isolation test (must end with ALL CHECKS PASSED)
```

The UI is at `http://127.0.0.1:8080` on the host, as with the published images
([Reaching the UI](#reaching-the-ui)).

The `make` targets add [`compose.build.yaml`](../compose.build.yaml), which gives every service a `build:`
section; the local images are tagged `:local`. Requirements: Docker, `make`, and Python 3.12+ for the tests.

### Custom agent image

The agent image contains Claude Code, git, gh, Node.js, Python and common CLI tools. Add your toolchains in an
image of your own:

```dockerfile
FROM ghcr.io/philippmundhenk/tallygate-agent:0.4
USER root
RUN apt-get update && apt-get install -y --no-install-recommends build-essential golang-go \
 && rm -rf /var/lib/apt/lists/*
USER 1000:1000
```

Build it (`docker build -t my-agent .`) and set `image: my-agent` for the `agent` service in a
`compose.override.yaml`. When building from source, `AGENT_EXTRA_PACKAGES` in `.env` does the same.

### Rootless package installs (`tallygate install`)

For a tool the agent needs **once**, in the middle of a task, it does not have to interrupt you to rebuild
the image. Inside the agent, `tallygate install PKG…` installs Debian packages without root:

```bash
tallygate install shellcheck sqlite3   # resolve, download and unpack into the home volume
tallygate install --list               # what was installed this way
tallygate install --remove shellcheck  # remove a package from the prefix
tallygate install --reset              # delete the whole prefix and cache
```

`apt` and `dpkg` run as the agent user (uid 1000); the `.deb`s are downloaded through the egress proxy and
unpacked under `~/.local/tallygate/root`, which `entrypoint.sh` and `/etc/profile.d` add to
`PATH`/`LD_LIBRARY_PATH`. The hardening is untouched: the root filesystem stays read-only, no capabilities
or setuid bits apply, and nothing outside the home volume is written (`bypass.sh` checks the root
filesystem stays read-only). The downloads use the **Debian/apt** template, so if it is not active they
are held for approval like any other destination.

Because maintainer scripts are not run, packages that rely on them, on system services, on fixed paths under
`/etc`, or on setuid/file capabilities (daemons, `sudo`, `iputils-ping`) do not work; most CLI tools and
libraries do. Installed packages live on the home volume and survive restarts and image upgrades, like
`pip install --user`. For tools the agent needs regularly, add them to the image with `AGENT_EXTRA_PACKAGES`
or a custom image as above. The other side of "survives": whatever is planted in that prefix runs again on
every start ([Resetting the agent after a compromise](#resetting-the-agent-after-a-compromise)).

### Docker log rotation

All three services set `max-size: 10m` themselves. To rotate other containers too, configure the host:

```json
// /etc/docker/daemon.json
{ "log-driver": "json-file", "log-opts": { "max-size": "10m", "max-file": "3" } }
```

## Reverse proxy

Publish the UI only on localhost (`CONTROL_PUBLISH=127.0.0.1:8080`, the default: make sure `.env` does not
set another address, or the plain-HTTP port stays open next to the proxy) and terminate TLS in front. Set `PUBLIC_URL` (used for the origin check), `TRUST_FORWARDED_FOR=1` and `TRUSTED_PROXIES`, the
address control sees for your proxy. Forwarded headers from any other peer are ignored. WebSockets must be
passed through (web consoles).

With a proxy on the host talking to the published port, control sees the `mgmt` bridge gateway,
`172.31.12.1` (check with `docker compose logs control` after a failed login). Every other process on the
host that connects to the published port arrives from that address too, so trusting it means trusting the
whole host. That is acceptable for `X-Forwarded-For` on a single-user host, but **not** together with
`TRUST_PROXY_AUTH_HEADER`: then use the [safe setup for an authenticating proxy](#authenticating-proxy) below.

If the Docker host has a public IP (VPS), add it to `never` in `config/gateway.yaml` so the agent
cannot reach host services through the egress path. Entries there are seeded once as blocked ranges next
to the built-in ones (RFC 1918, loopback, metadata, ...). Like those they are ordinary rules that you can
change afterwards on *Destinations* ([rules.md](rules.md)); only the stack's own networks are locked:

```yaml
never: [203.0.113.7/32]   # your host's public IP; the built-in ranges still apply
```

`.env` for a proxy on the host:

```sh
CONTROL_PUBLISH=127.0.0.1:8080          # the default: only the host (your proxy) reaches the port
PUBLIC_URL=https://tallygate.example.org
TRUST_FORWARDED_FOR=1
TRUSTED_PROXIES=172.31.12.1/32
```

Caddy on the host, with SSO in front of the built-in password:

```caddy
tallygate.example.org {
    forward_auth authelia:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User
    }
    reverse_proxy 127.0.0.1:8080
}
```

### Authenticating proxy

With an authenticating proxy you may set `TRUST_PROXY_AUTH_HEADER=Remote-User` to skip the built-in
password. It is honoured only from `TRUSTED_PROXIES` (control refuses to start without it). Anyone who can
send requests from a trusted address can log in as anyone, so:

1. Run the proxy as a container on the `mgmt` network with a **fixed address**.
2. Publish **nothing** of control: only the proxy publishes a port.
3. Trust only the proxy's address, and let the proxy send a shared secret.

A `compose.override.yaml` next to `compose.yaml` (Compose ≥ 2.24 for `!reset`):

```yaml
services:
  control:
    ports: !reset []                # no published UI port: reachable only through the proxy
  proxy:
    image: caddy:2
    ports: ["443:443"]
    environment:
      TRUST_PROXY_SECRET: ${TRUST_PROXY_SECRET}
    volumes: ["./Caddyfile:/etc/caddy/Caddyfile:ro"]
    networks:
      mgmt: {ipv4_address: 172.31.12.10}
```

`.env` (`CONTROL_PUBLISH` is not used: nothing of control is published):

```sh
PUBLIC_URL=https://tallygate.example.org
TRUST_PROXY_AUTH_HEADER=Remote-User
TRUSTED_PROXIES=172.31.12.10/32
TRUST_PROXY_SECRET=<openssl rand -hex 24>
TRUST_FORWARDED_FOR=1
```

The proxy forwards to `172.31.12.3:8080`, must never pass on a `Remote-User` sent by the client, and adds the
secret:

```caddy
tallygate.example.org {
    forward_auth authelia:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User
    }
    reverse_proxy 172.31.12.3:8080 {
        header_up X-Tallygate-Proxy-Secret {$TRUST_PROXY_SECRET}
    }
}
```

With `TRUST_PROXY_SECRET` set, control ignores the auth and forwarded headers of any request that lacks the
secret, even from the trusted address; the secret is compared in constant time. Give the proxy container
the same value (the override above does). Your authentication service (here `authelia`) must be reachable
from the proxy, for example on a second network of the proxy.


## First-time setup

Open the UI → **Setup**. Each step says whether it is done; *Next* at the top leads to the first one still
to do ([user guide](user-guide.md#setup-wizard)):

1. **Access to this UI**: fix what is marked (for example `TRUSTED_PROXIES` behind a reverse proxy, or
   `PUBLIC_URL`). It also says how to reach the UI from another machine ([Reaching the UI](#reaching-the-ui)).
2. **UI password**: change the generated one: `docker compose exec control python -m app.passwd`.
3. **Gateway**: must show "CA exported".
4. **GitHub token**: create a fine-grained PAT (Settings → Developer settings → Fine-grained tokens) limited
   to the repositories the agent may work on, with *Contents*, *Pull requests*, *Issues* read/write.
   *Save token* checks it against GitHub and stores it in the gateway only.
5. **Log in to Claude**: *Start login*, open the link, sign in, paste the code.
6. **Git identity**: *Use my GitHub identity* → check the preview → *Save identity* (needs the token from step 4).
7. **Remote Control**: *Enable Remote Control*. The session appears in the Claude app under **Code**.
8. **Notifications** (optional): approvals on your phone.
9. **Isolation self-test**: all rows must be PASS.

The policy starts from the `baseline` preset: Claude, GitHub, npm and PyPI are allowed, everything else asks
you. **Quick settings** has learning mode and the shortcuts for the first task
([How access works](access.md#getting-to-a-working-setup)).

Without the UI, the same steps work in the consoles: `claude auth login` in *bash*, the `git config` lines,
and answering `y` in *rc*.

Then clone repositories in the *bash* console: `gh repo clone owner/repo /workspace/repo`.

## Changing the UI password

```bash
docker compose exec control python -m app.passwd
```

It asks for the new password twice (at least 12 characters) and stores its scrypt hash in `control-data`.
It applies at once, no restart needed: **every session opened with the old password ends** at its next
request (each session remembers a fingerprint of the password it was opened with), so a leaked password
cannot be used through a session that is already open.

This has no effect while `CONTROL_PASSWORD_HASH` or `CONTROL_PASSWORD` are set; change those in `.env` or
`compose.yaml` and recreate control (`docker compose up -d control`), which also ends all sessions. To create
a value for `CONTROL_PASSWORD_HASH` without a checkout of the repository:

```bash
docker compose exec control python -m app.passwd --print-hash   # prints scrypt:16:..., writes nothing
```

`python3 control/hashpw.py` in a checkout does the same.

## Day-to-day

| Task | How |
|---|---|
| Approve/deny connections | UI → Approvals, Telegram buttons, Matrix reactions/replies |
| Review traffic | UI → Log (filter, "only blocked", one-click allow/deny rule) |
| Tighten/loosen policy | UI → Destinations (add, edit, move and delete rules, *Test a destination*); the default under Settings → Mode; shortcuts and learning mode under Quick settings; versions under Log → *Policy history, export and import* |
| Let the agent reach one local device | An allow rule for its address and port on Destinations, or a grant (Quick settings → Local network) when it should ask each time: [rules.md](rules.md#a-allow-one-local-device) |
| Temporarily open the internet | Quick settings → Internet → *Allow web for 15 min* (or Overview → *Allow web for 15 min*) |
| Emergency stop | Quick settings → *Emergency stop*, or Overview (revokes grants, denies what is pending, removes the internet shortcuts, ends learning mode, mode `deny`, suspends auto-approved grants), or `docker compose stop agent` |
| Several sessions in parallel | New session in the Claude app on the same environment; `RC_ARGS=--spawn worktree` for isolated worktrees |
| Files into or out of the workspace | UI → Files (upload into the open folder, download results) |
| Shell in the agent | UI → Console → bash (or `docker compose exec agent bash`) |

## Upgrades

| Component | Procedure |
|---|---|
| tallygate (Compose) | The UI shows **Update: X.Y.Z** in the header when a newer release exists (Overview → *Versions*; switch the check off with `UPDATE_CHECK=0`). Read the [CHANGELOG](../CHANGELOG.md), including its *Upgrading* notes → **download the `compose.yaml` of the new release** → `docker compose pull && docker compose up -d` → self-test or `bash bypass.sh`. Steps and rollback: [Upgrading and rolling back](#upgrading-and-rolling-back). When the networks changed (as in 0.4.0), run `docker compose down` first: a plain `up -d` keeps the running containers on the wrong addresses. |
| tallygate (from source) | `git pull` → read `CHANGELOG.md` → `make up` → `make bypass-test`. |
| Claude Code | Part of the agent image, which has no auto-updater by design. New Claude Code versions arrive as tallygate patch releases: update tallygate. From source, set `CLAUDE_VERSION` in `.env` and run `make up` (that version is installed without the pinned hashes of the locked one, see [configuration](configuration.md)). |
| Base images / dependencies | Published images are rebuilt for every release. From source: `docker compose -f compose.yaml -f compose.build.yaml build --pull && make up`. |

Remote Control comes back as the same environment with the same session after a restart of the agent, an
update, or an outage of the gateway or the network, however long it lasted on the agent's side. Claude Code
itself only believes its record of the environment for about four hours; the agent keeps a copy on the home
volume (`~/.claude/tallygate-rc-pointer.json`) and puts it back before every start. If the Claude service no
longer knows the environment, a new one is registered after five refused starts, and the old session shows
*environment deleted* in the app. Its conversation is still on the home volume: `claude --resume` in the
*claude* console lists it.

### Upgrading and rolling back

An upgrade replaces the compose file **and** the images, because the compose file carries the isolation
settings of its version ([Versions and pinning](#versions-and-pinning)). `docker compose pull` alone keeps
the old file: with a release's `compose.yaml` it pulls nothing new, and with `TALLYGATE_VERSION` or `:latest`
it moves the images under an old file.

```bash
cd tallygate
cp -p compose.yaml compose.yaml.previous             # for the way back
curl -fsSLO https://github.com/PhilippMundhenk/tallygate/releases/latest/download/compose.yaml
curl -fsSLO https://github.com/PhilippMundhenk/tallygate/releases/latest/download/compose.digests.yaml   # if you use it
docker compose pull && docker compose up -d
bash bypass.sh                                       # or the UI's self-test
```

- If you changed `compose.yaml` (for example the `gateway.yaml` mount, or other subnets together with
  `GW_INTERNAL_NETS`), make the same changes in the new file: `diff compose.yaml.previous compose.yaml`
  shows both yours and the release's. Changes kept in a `compose.override.yaml` and in `.env` survive as
  they are.
- If `.env` sets `TALLYGATE_VERSION`, remove the line or raise it: it overrides the version in the file.
- Portainer and similar: replace the stack's compose text with the new release's file, then redeploy with
  *re-pull image*.

**Rolling back** is the same in the other direction: put the previous file back and start it.

```bash
cp -p compose.yaml.previous compose.yaml             # or download it again:
# curl -fsSLO https://github.com/PhilippMundhenk/tallygate/releases/download/v0.4.2/compose.yaml
docker compose up -d                                  # (compose.digests.yaml: take the one of that release)
```

The files of 0.4.0 and older are not pinned: set `TALLYGATE_VERSION=0.4.0` in `.env` to go back to one of
them. State written by a newer version is not always readable by an older one; the changelog's *Upgrading*
notes say when a backup has to be restored (as for the
[ordered rule list](#upgrade-to-the-ordered-rule-list)). Take a [backup](#backup-and-restore) before an
upgrade.

## Resource limits

The agent is limited to `AGENT_MEM_LIMIT` (6 GB) of memory, 1024 processes and a 1 GB `/tmp`. CPU is unlimited
by default; set `AGENT_CPUS` (e.g. `2`) so a busy or looping agent leaves CPU for the gateway, the UI and the
host.

Disk is the limit Docker does not enforce. The workspace and the agent home grow without bound, and by default
they share a filesystem with Docker itself (`/var/lib/docker`) and the gateway's event log. A runaway or
hostile agent can fill it, and then Claude Code fails with `ENOSPC` in confusing places and other containers
on the host suffer too. On a host that runs more than tallygate:

- Put the workspace on its own filesystem or a dataset with a quota (LVM volume, ZFS/btrfs dataset, a loop
  file) and point `WORKSPACE` (and `AGENT_HOME`) there. Keep `GATEWAY_DATA` on a different filesystem, so the
  gateway can still log and decide while the agent's disk is full.
- Alternatively give Docker's data root its own filesystem.
- Monitor free space; `docker system df` shows what Docker uses.

The gateway's event log is capped by `log_max_events` and `log_keep_days`, and identical events are coalesced.

### Upgrade to the ordered rule list

The policy is evaluated as one ordered rule list ([ADR-0019](adr/0019-one-ordered-rule-list.md); how it
decides: [rules.md](rules.md); the release that brought it: [CHANGELOG](../CHANGELOG.md)). The files in the
gateway's data volume are migrated **once, at the first start** of a gateway with that model. Nothing has to
be done before the upgrade, and an unattended image update works.

What the gateway does:

| File | Change | Backup |
|---|---|---|
| `policy.yaml` | Your CIDR `deny` rules move to the top, in their order: they won wherever they stood, and keep winning. `hard_deny` ranges become `deny` rules below your other rules. The [built-in blocks](rules.md#built-in-blocks) and your `never` entries are added as `deny` rules at the bottom, except ranges you had opened (`floor_open`): those stay open. **Exception, so that nothing opens by upgrading:** a block (built-in, `never` or `hard_deny`) that one of your address `allow` or `ask` rules overlaps is placed at the **top**, right after your CIDR `deny` rules, above that rule. Such a rule had no effect inside the blocked range before and has none after. `hard_deny` and `floor_open` are removed from the file. | `policy.yaml.pre-0019` |
| `grants.yaml` (grants defined in the UI) | `lan: true` is removed from targets. Only rewritten when a target had it. | `grants.yaml.pre-0019` |
| `gateway.yaml` (your config, mounted read-only) | Never rewritten. Old keys are read or ignored with a warning: [configuration](configuration.md#removed-and-ignored-keys). | – |

- **Backups are written before anything is changed** and are never overwritten by a later start.
- **Fail closed.** A file that cannot be translated, or a backup that cannot be written, stops the gateway
  with a message that names the entry; the old file is untouched. The agent has no network while the gateway
  is down. Fix the entry (or restore a backup) and start again.
- **Where it is reported:** in the container log (`docker compose logs egress-gw | grep -i migrat`), as an
  admin entry in the UI's **Log** (`policy.yaml migrated to one ordered rule list (ADR-0019): …`) and as a
  version in **Log → Policy history**.

What to check afterwards:

1. **Address `allow` and `ask` rules inside a blocked range.** They did nothing before, and they still do
   nothing: the migration keeps the blocks they overlap above them and says so (`policy migration: NOTE n
   block(s) stay at the top of the list, above rule(s) …: these address rules had no effect inside the
   blocked ranges and still have none. To open an address, move its rule above the block. Blocks: …`). If
   you want such a rule to open its address, use *Move up* on it until it stands above the block; if not,
   delete it.
2. **Grants for local devices.** A target with an IP or a fixed address keeps working. A target that is only
   a name (`ha.lan`) no longer reaches a blocked range; the log names each one (`` `lan` is ignored now, and
   a target that is only a name cannot open a blocked range ``). Set its fixed address, or add an allow
   rule for the address above the block ([grants.md](grants.md#local-targets-and-name-only-targets)).
   **The other direction:** a target that names an address inside a blocked range and did *not* have
   `lan: true`, or one inside the old never list (loopback, metadata, the config's `never`) with or without
   it, was always refused before and is reachable now while its grant is active. The container log
   and the migration entry in the Log name each one (`NOTE grant …: target … names the address … inside blocked range …. It was
   refused before; now it is reachable while the grant is active`, with `approval for … is automatic` where
   that applies). Delete the target, or the grant, if that is not wanted.
3. **Address rules that are open inside a blocked range.** At every start the gateway logs the address
   `allow` and `ask` rules that stand above a built-in or config block and reach into it
   (`docker compose logs egress-gw | grep "open inside blocked ranges"`): `policy: open inside blocked
   ranges: 192.168.44.1/32 (allow rule 3f9a1c2e)`. Rules you added for a device belong there. A rule you
   do not recognise does not: this is also how an installation shows that ran a pre-release build of the
   rule list, whose migration put old address rules above the blocks, and a `never` entry added to
   `gateway.yaml` after such a rule existed. Delete the rule, or move the block above it.
4. **The table.** *Destinations* shows the list in the order it is checked; the line under it counts the
   built-in and config blocks. *Test a destination* shows what decides for one host and port.
5. **`gateway.yaml`**: delete `grants_lan_allow`, rename `hard_deny_floor` / `grants_never` to `never`.

**Going back to the older release:** the older gateway refuses the migrated `policy.yaml` (it stops at the
key `seeded`), so put the backups back before you start it. Changes made after the migration are lost.

```bash
docker compose stop egress-gw
IMG=docker.io/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
docker run --rm --network none -v tallygate_gateway-data:/v "$IMG" sh -c \
  'cp -p /v/policy.yaml.pre-0019 /v/policy.yaml; [ ! -f /v/grants.yaml.pre-0019 ] || cp -p /v/grants.yaml.pre-0019 /v/grants.yaml'
# put the compose.yaml of the older release back (0.4.0 and older: TALLYGATE_VERSION in .env), then:
docker compose up -d
```

With a host directory instead of the volume (`GATEWAY_DATA`), copy the files there and keep owner 10001.
The same copy, followed by a start of the **new** gateway, runs the migration again from the old file.

Exports and policy versions from before the upgrade stay usable: an import or a *Restore version* of one is
migrated the same way, and the preview shows the policy as it will be in force. The same `NOTE` lines are
recorded: an import shows them as warnings before you apply it, and the Log entry of the import or restore
carries them. Whenever a whole policy is put in force (import, restore, `PUT /policy`, the raw editor), the
Log entry also says which built-in or config blocks are **not** in force in it (`built-in block(s) not in
force: …`).

### Restoring the built-in blocks

The built-in blocks are ordinary rules and can be deleted; a deleted block stays deleted across restarts
and upgrades ([rules.md](rules.md#built-in-blocks), and what that means:
[threat model](threat-model.md#residual-risks)). To get them back:

- **Destinations → Restore built-in blocks** adds back, at the bottom of the list, every built-in block and
  every `never` entry of the gateway config that is not in the list as a permanent `deny` for exactly that
  range on every port. It changes no other rule and says how many it added (*No built-in block is missing*
  when there is nothing to do). The API route is `POST /destinations/restore-blocks` ([api.md](api.md)).
- **Restoring does not close what an address rule above the blocks opens.** A restored block is added at the
  bottom; an `allow` (or `ask`) rule for an address in its range that stands above it keeps deciding for that
  address. The message after the click and the Log entry list these (`Still open by rules above the blocks:
  192.168.44.1/32`; in the API answer: `opened`). Delete such rules if you want the whole range closed again.
- To see who removed a block and when, or to go back to the policy as it was: **Log → Policy history**,
  *Show changes* and *Restore version*.
- The line under the *Destinations* table counts the built-in and config blocks in the list.

The locked ranges need no restoring: they are not rules and cannot be removed
([rules.md](rules.md#locked-ranges)).

## Backup and restore

Back up the volumes (or the directories in `GATEWAY_DATA`, `CONTROL_DATA`, `AGENT_HOME`,
`WORKSPACE`), plus `.env` and your `gateway.yaml` if you have them:

| Volume | Contains | Sensitivity |
|---|---|---|
| `gateway-data` | policy (and its history, the `*.pre-0019` migration backups), UI grants, event log, **secrets (GitHub token; `secrets.json`)**, **the logins of your UI grants (`grant-credentials.json`: passwords and tokens of your devices and services)**, gateway CA private key | **high**: encrypt backups |
| `agent-home` | **Claude login**, settings, skills, git config | **high** |
| `workspace` | your repositories | as your code |
| `control-data` | session secret, UI password hash | medium |
| `gw-token`, `ttyd`, `ca` | recreated on start when missing | – |

Copy the volumes with a throwaway container, stopping the stack first for a consistent copy. The archives
contain the GitHub token, the CA private key and the Claude login: `umask 077` makes them readable by you
only (mode 0600; without it they would be world-readable), and the archive is written by your shell, not by
root inside the container. The image is pinned by digest (the base of the agent image when this was written) and gets no network:

```bash
IMG=docker.io/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
docker compose stop
umask 077
mkdir -p tallygate-backup
for v in gateway-data control-data agent-home workspace; do
  docker run --rm --network none -v "tallygate_$v":/v:ro "$IMG" \
    tar czf - --numeric-owner -C /v . > "tallygate-backup/$v.tgz"
done
docker compose start
```

Keep the archives encrypted wherever they leave this machine, for example by putting
`| gpg --symmetric -o "tallygate-backup/$v.tgz.gpg"` in place of the `> …` redirection. With host
directories ([Host directories](#host-directories)) archive those directories instead, also under `umask 077`.

Restore into an empty volume with the stack down (`tar` as root keeps the owners; the volume's old content is
removed first so nothing of it is left next to the restored files):

```bash
docker compose down                      # stops and removes the containers, keeps the volumes
for v in gateway-data control-data agent-home workspace; do
  docker run --rm -i --network none -v "tallygate_$v":/v "$IMG" \
    sh -c 'find /v -mindepth 1 -delete && tar xzf - --numeric-owner -C /v' < "tallygate-backup/$v.tgz"
done
docker compose up -d
```

If you restore only `agent-home` to a new gateway, the CA changes. That's harmless: the agent re-reads the
CA on start. Do not restore `agent-home` or `workspace` from a backup taken after the agent may have been
compromised: see the next section.

## Resetting the agent after a compromise

Use this when the agent may have run hostile instructions (a prompt injection from a web page, an issue or a
dependency) or hostile code, and you want to be sure nothing of it is left. Nothing in the agent container
is a security boundary for the agent itself: everything below belongs to the agent user, so one injection
can rewrite it, and it survives restarts and image upgrades because it lives on volumes, not in the image.

**What persists, and where**

| Where | What an attacker can leave there |
|---|---|
| `agent-home`: `~/.local/tallygate/root` | Programs and libraries installed with `tallygate install`. They come first on `PATH`, `LD_LIBRARY_PATH` and `PYTHONPATH` for the consoles, Remote Control and the status server (`entrypoint.sh` adds them before it starts anything): a planted `git`, `python3` or shared library runs on the next start. |
| `agent-home`: `~/.local` (`pip install --user`), `~/.npm`, `~/.cache` | Python and Node packages that load before or instead of the ones from the image. |
| `agent-home`: `~/.claude`, `~/.claude.json` | Claude Code settings and **hooks** (commands run on every tool call or session start), user memory (`CLAUDE.md`) that instructs every later session, skills, plugins, MCP servers, the session history, and the **Claude login**. |
| `agent-home`: `~/.claude/tallygate-rc-pointer.json` | Which Remote Control environment the agent comes back as (it is put back before every start). |
| `agent-home`: `~/.gitconfig` | Aliases, `core.hooksPath`, `core.sshCommand`, URL rewrites (`insteadOf`), credential helpers, the commit identity. |
| `agent-home`: `~/.bashrc`, `~/.profile`, `~/.bash_aliases`, `~/.tmux.conf`, `~/.ssh` | Code that runs in **your** *bash* console and in every shell the agent starts. |
| `workspace` | The repositories: changed sources, build scripts, `.git/hooks` and `.git/config`, a project `CLAUDE.md` or `.claude/` with hooks and settings, unpushed commits. |
| Outside the stack | What the agent could do with its access: pushes and settings changed on GitHub through the injected token, and on your Claude account sessions, scheduled tasks and other environments reachable with its login (the account, not only this session, is in the agent's reach). |

The image, the gateway and the control plane are not writable by the agent: the policy, the event log, the
GitHub token and the UI password stay as they are. Use the event log (**Log**) to see what the agent
reached.

**Reset**

1. Stop the agent and keep it stopped while you look: `docker compose stop agent`. Revoke its grants in the
   UI (**Grants**) and remove rules you approved while it was misbehaving.
2. Rotate what it could use:
   - **Claude login**: sign the session out in claude.ai (Settings → sessions), and remove scheduled tasks
     or environments you did not create. The login on the home volume is deleted in step 3.
   - **GitHub token**: revoke the fine-grained PAT on GitHub and create a new one (**Setup → GitHub token**
     stores it in the gateway). The agent never saw the token, but it could use it: review recent pushes,
     branches, workflow files, deploy keys and webhooks of the repositories the token covers.
   - Any other credential that was in the workspace or typed into a console.
3. Delete the home volume and, unless you can vouch for every file, the workspace:

   ```bash
   docker compose rm -sf agent                       # the container holds the volumes
   docker volume rm tallygate_agent-home
   docker volume rm tallygate_workspace              # or keep it and clean it by hand, see below
   docker compose up -d
   ```

   With host directories (`AGENT_HOME`, `WORKSPACE`), empty those directories instead and give them back to
   uid 1000 ([Host directories](#host-directories)). The volumes are created again, empty, on start.
4. Run **Setup** again: log in to Claude, save the Git identity, enable Remote Control, run the isolation
   self-test ([First-time setup](#first-time-setup)). Clone the repositories again from GitHub rather than
   copying them back.

**Keeping the workspace.** A repository is only as clean as what you checked: compare it with the remote
(`git fetch && git status && git diff origin/main`), and look at `.git/hooks`, `.git/config`, `CLAUDE.md`,
`.claude/` and untracked files (`git status --ignored`) from *outside* the agent. A fresh clone is quicker
and certain.

**Less than a full reset.** `tallygate install --reset` (in the *bash* console) deletes the package prefix
and its cache, which is enough when an installed package merely broke something. After a suspected
compromise it is not: it runs inside the environment you no longer trust, and it leaves the Claude settings,
hooks, git config and shell profiles alone. Do not try to keep "only the login" from the old volume either:
the login is what the attacker would have copied. This procedure was checked by reading `entrypoint.sh`,
`rc-loop.sh` and the Setup steps, not by an automated test.

## Monitoring

- `docker compose ps` shows health checks for `egress-gw`, `control` and `agent`.
- The UI header dot shows the live event stream status.
- Long-running: alert on `docker inspect -f '{{.State.Health.Status}}' tallygate-egress-gw-1`.
- The event log is SQLite (`events.db` in `gateway-data`). Query ad hoc, for example the last denials:

  ```bash
  docker compose exec egress-gw python -c "import sqlite3; db = sqlite3.connect('/data/events.db')
  for r in db.execute(\"select datetime(ts,'unixepoch'),host,port,reason from events where action='deny' order by id desc limit 20\"): print(*r)"
  ```

## The Claude login ends after about four weeks

Claude Code keeps a short-lived access token that it renews by itself every few hours (through the gateway)
and a refresh token with a **fixed end date**, about four weeks after the login. Renewing does not move that
date and using Claude Code does not extend it. When it passes, every session fails with *Failed to
authenticate: this login reached its time limit and cannot be renewed*, and Remote Control disconnects. The
file `~/.claude/.credentials.json` still exists then, which is why earlier releases kept saying *logged in*
(#289).

What tallygate does now:

- The agent reads only the end date (`claudeAiOauth.refreshTokenExpiresAt`) from that file and reports it as
  `claude_login_ends` with a `claude_login_state` (`ok`, `ending`, `expired`, `missing`, `unknown`; [API](api.md)).
  No token is read out, logged or sent. A file that is half written or without the date is `unknown`: nothing
  is claimed, and `claude_logged_in` stays true.
- *Overview* shows *Claude login ends on <date>* under *Needs attention* from 7 days before the end, and
  *Claude login has ended: log in again* after it, with a button that opens *Setup → Log in to Claude*.
- Control asks the agent every 15 minutes, whether or not the UI is open, and sends one message through every
  configured [notification channel](user-guide.md#notification-channels-in-the-web-ui) 3 days before the end
  and one when it has ended: *Claude login ends on 2027-01-10 13:09 UTC. Log in again: <PUBLIC_URL>/#setup*
  (without the link when `PUBLIC_URL` is not set). Each goes out once per end date; the date is remembered in
  `login-notice.json` in the control data volume, so a restart does not repeat it, and a new login has a new
  date and arms both again.

To renew: open **Setup → Log in to Claude**, press *Log in again*, sign in on Anthropic's page and paste the
code. If Remote Control does not reconnect by itself afterwards, press *Enable Remote Control* in the same tab. Do this before the end date; the official `claude auth status --text`
shows the same date as a range.

### Can `claude setup-token` avoid the renewal?

No, not for Remote Control. `claude setup-token` creates a one-year token for `CLAUDE_CODE_OAUTH_TOKEN`
(meant for CI and scripts). Anthropic's documentation states that such a token *can't establish Remote Control
sessions* ([Remote Control](https://code.claude.com/docs/en/remote-control), error *Remote Control requires a
full-scope login token*; [Authentication](https://code.claude.com/docs/en/authentication#generate-a-long-lived-token)),
while the login stored by `claude auth login` is the full-scope one (its scope names include `user:inference`,
`user:sessions:claude_code` and `user:profile`). So the login has to be repeated; nothing was tried against an
account. A setup-token option is therefore not offered in Setup; a token would suit only a
second, non-Remote-Control use of Claude Code in the agent.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| A session in the app shows *environment deleted*, or the *rc* console repeats `This folder is already served by a terminal claude remote-control on this device` | Remote Control lost its record of the environment (in earlier releases: after more than about four hours without the gateway). The agent now restores it by itself. To continue the old conversation, run `claude --resume` in the *claude* console. To start over with a new environment, delete `~/.claude/tallygate-rc-pointer.json` in `agent-home` and restart the agent. |
| Approval requests keep coming, although Claude is in `bypassPermissions` | They are two different things. `bypassPermissions` is Claude Code's own prompt for tools and file access; tallygate's approvals are about *destinations* the agent connects to and are decided by the mode under **Settings** (ask / deny / allow). Look at the host in the request: telemetry and update checks (`cafe.github.com`, `cli.github.com` from the GitHub CLI, `http-intake.logs.*.datadoghq.com` from Claude Code) are the usual repeat visitors. The agent image switches the `gh` ones off. For the rest choose **Deny permanently** once: it becomes a rule and stops the prompts. |
| Sessions fail with *this login reached its time limit and cannot be renewed*, or Remote Control is gone from the app after weeks of working | The Claude login ended (it lasts about four weeks): [renew it in Setup](#the-claude-login-ends-after-about-four-weeks). |
| Remote Control session not visible in the app | Open the *rc* console: is it waiting for `Enable Remote Control? (y/n)`? Not logged in (`claude auth login`)? Same claude.ai account in the app? Look under **Code**, tab *Active*. |
| `Remote Control requires feature-flag evaluation …` | A settings file or env sets `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_GROWTHBOOK` or (older versions) `DISABLE_TELEMETRY`. tallygate's agent image sets none of them; check `~/.claude/settings.json` in `agent-home`. |
| Remote Control keeps restarting, the agent sees *proxy refused the connection*, and the Log shows `dns failure: [Errno -3] Temporary failure in name resolution` (and no allowed connection) | The **host's network** is down, not a policy: the gateway cannot resolve or reach anything. *Overview* and *Log* then show *No connection from the gateway since …* (after about 2 minutes), the Log has an event when it started, and the refusals say `no connection: dns failure`. Fix the host's network or its resolver (`docker exec egress-gw getent hosts api.anthropic.com`); the warning clears by itself at the first success and the agent recovers without a restart. If no warning appears: fewer than 5 failures or one name only, or the control probe (`connectivity_probe_hosts`) works, then the cause is that name, not the network ([configuration](configuration.md#connectivity)). |
| Tool fails with "could not resolve host" | It resolves locally instead of via the proxy. Use `socks5h://`, proxy-side resolution, or a service port. |
| The UI sends you to the login page although the tab was open the whole time | The idle timeout (`SESSION_IDLE`, 2 h by default) counts what you do, not what the page does: status polling and the event stream no longer keep a session alive. Log in again; for a display that should stay logged in untouched, raise `SESSION_IDLE` (the absolute limit of 12 h still applies). |
| `control` does not start: `SESSION_SECRET must be at least 32 characters` | A `SESSION_SECRET` in `.env` is too short. Remove the line (a random secret is created in the `control-data` volume) or set one of at least 32 characters, e.g. `openssl rand -hex 32`. Open sessions end either way. |
| Telegram is *Off: the chat id must be numeric* | `TELEGRAM_CHAT_ID` (or the chat id saved in the UI) is a `@name`. Use the numeric id (send the bot a message and read `chat.id` from `https://api.telegram.org/bot<token>/getUpdates`; channels and supergroups start with `-100`). With a `@name`, messages arrived but every button answered *Not authorised*. |
| The browser shows `this host name is not in ALLOWED_HOSTS` (HTTP 421) | `ALLOWED_HOSTS` is set and you opened the UI under another name. Add the name, or use the address, `localhost` or the name in `PUBLIC_URL`. Behind a reverse proxy that rewrites `Host`, set `TRUST_FORWARDED_FOR=1` and `TRUSTED_PROXIES` so `X-Forwarded-Host` counts, or add the internal name. |
| A download link to a workspace file from another page (a wiki, a chat) answers `downloads start from the tallygate UI only` | By design: a file the agent wrote is only handed out when the request comes from the UI itself or from the address bar. Open the Files tab and download there. |
| A notification button answers *Not applied: tallygate was restarted since this notification* or *… this device was removed from tallygate* | By design (threat T41): a button belongs to one device and to the run of the control plane that sent it. After an update or restart of `control`, or after *Remove* in the device list, open tallygate and decide under **Approvals**; new notifications work as before. A script that calls `/api/push/act` itself must send the UI's `Origin` header (`403 csrf check failed` otherwise). |
| Tool hangs ~60 s then fails | The destination is in `ask` and nobody answered. Approve it in the UI/phone, then retry. |
| `502 egress policy: blocked (rule block-… (built-in block))` | The address is inside a blocked range (the local network, loopback, metadata …). To reach one device, add an allow rule for its address and port, or define a [grant](grants.md): [rules.md](rules.md#the-local-network-worked-examples). |
| `… blocked (name allowed by rule …, but it resolves to …, inside blocked range …)` | A rule allows the name, but a rule for a name never opens a blocked range. If the address should be reachable, add an allow rule for the address; if not, the block did its job: [rules.md](rules.md#why-a-name-rule-cannot-open-a-blocked-range). |
| `… blocked (locked: … belongs to the tallygate stack itself)` | The destination is the stack's own network or the gateway itself. Nothing opens these: [rules.md](rules.md#locked-ranges). |
| After an upgrade the gateway does not start, the log names a policy or grant entry | The migration to the ordered rule list failed closed: [Upgrade to the ordered rule list](#upgrade-to-the-ordered-rule-list). |
| `gh`/`git` 401 against GitHub | No token stored (Setup step 4, GitHub token), PAT expired, or PAT lacks access to that repository. |
| TLS errors only for github.com | The agent doesn't trust the gateway CA: check `/ca/egress-gw-ca.pem` exists in the agent (`ls /ca`) and restart the agent after the gateway. |
| `ENOSPC: no space left on device` | Host disk full. Free space (`docker system df`, logs) or grow the VM disk. |
| UI login loops | `COOKIE_SECURE=1` forces a Secure cookie, which browsers drop over plain HTTP from another machine. Use the default `auto`, or HTTPS. |
| UI does not answer on `http://<host>:8080` from another machine | Intended (up to 0.4.0 it was every interface): the UI is published on the host's loopback address only (`docker port tallygate-control-1` shows `127.0.0.1:8080`). Use an SSH tunnel or a reverse proxy, or set `CONTROL_PUBLISH=0.0.0.0:8080` in `.env` (not under `environment:`, where it has no effect) after reading [Reaching the UI](#reaching-the-ui). If the port shows `0.0.0.0:8080` and does not answer, check the host firewall's forwarding rules. |
| Gateway does not start: `GW_INTERNAL_NETS is empty` | The images are newer than `compose.yaml`: download the `compose.yaml` of the release you run ([Upgrading and rolling back](#upgrading-and-rolling-back)). |
| A notification channel is *Off: the URL must not point at this machine or a link-local address* (or *… the tallygate stack itself*, *… must not contain a ?query or #fragment*), or **Test** says `destination refused: the URL must not point at …` | The URLs of ntfy, Gotify and Matrix may not point at `localhost`/`127.0.0.1`, at `169.254.x.x`/`fe80::`, or at the gateway, the agent or the control plane, and may not carry a query string ([user guide](user-guide.md#where-a-channel-url-may-point)). Inside the control container `localhost` is the control plane itself, never the Docker host: use the server's name or its LAN address. Put credentials in the token field, not in `?auth=`. *destination refused* on **Test** means the name resolves to such an address right now (check its DNS record). |
| **Test** says `… answered with an error (HTTP 4xx): see the control log` or `… could not be reached: see the control log` | The UI no longer repeats what the service answered. `docker compose logs control` has the line `notification test through <channel> failed: …` with the status and the service's text (tokens removed). 401/403: wrong token; 404: wrong URL or topic. |
| A notification channel fails with `answered with a redirect, which control never follows` (channel status under **Setup → Notifications**, or the *Send test* button) | Control does not follow HTTP redirects, for any outbound call. The configured URL (`NTFY_URL`, `GOTIFY_URL`, `MATRIX_HOMESERVER`, …) must be the final one: typical causes are `http://` where the reverse proxy redirects to `https://`, a missing or extra path prefix, or a host name that redirects to another (`example.org` → `www.example.org`). Open the URL with `curl -sI` and enter the address from its `Location` header. For Matrix use the homeserver's client API base URL, not the server name that is only delegated through `.well-known`. |
| *the agent answered with a redirect, which is never followed* in the UI (Overview, Setup, Files) or `the agent answered with a redirect: not followed` in the control log | The agent's status server answered a call of the control plane with a 3xx. The real one (`agent/status.py`) never does; treat it as a sign that something in the agent container replaced it (threat T49). Control did not follow it. Look at the consoles and the gateway log, and restart the agent container. |
| Reactions and replies in the Matrix room do nothing; **Setup → Notifications** says *Matrix approvals paused: cannot verify the bot's own account*, the control log `matrix whoami failed: …` | The control plane could not ask the homeserver which account its token belongs to, and reads nothing from the room until it can (so the bot's own reactions can never count as yours). Check `MATRIX_HOMESERVER` and the access token (expired, logged out?) and that the homeserver is up. It retries by itself (5 s up to 5 min); taps made meanwhile are not applied later, decide in the UI or react again. *Matrix approvals off: the bot's own account … is in the allowed users* means the token belongs to an allowed user: use a separate bot account ([user guide](user-guide.md#matrix-approvals)). |
| Lost the UI password | `docker compose exec control python -m app.passwd` sets a new one and ends all open sessions. |
| Self-test "Management endpoint … UNEXPECTEDLY SUCCEEDED" | Network wiring changed. Re-check `compose.yaml` and run `make bypass-test`. |

## Migrating from another Claude Code container

1. Stop the old container.
2. Copy skills into the agent home with a throwaway container (the agent itself has no capability to change
   owners; `$IMG` is the image pinned by digest in [Backup and restore](#backup-and-restore)):
   `docker run --rm --network none -v tallygate_agent-home:/h -v "<old>/claude-home/skills":/s:ro "$IMG" sh -c
   'mkdir -p /h/.claude && cp -r /s /h/.claude/skills && chown -R 1000:1000 /h/.claude'`.
3. Copy repositories into the `tallygate_workspace` volume the same way (or re-clone).
4. **Log in again** instead of copying credentials, and create a new fine-grained PAT for the gateway.
5. Revoke tokens that were stored in the old container.

## Uninstall

```bash
docker compose down -v --rmi all   # -v deletes the volumes: logins, secrets, workspace!
```

If you used host directories, delete them too. Then revoke the GitHub PAT and sign the session out in claude.ai (Settings → sessions).
