# ADR-0020: Logins of UI grants are entered in the UI and bound to their target

- Status: Accepted
- Date: 2026-12-02
- Issue: #281
- Amends: ADR-0014 §4 (the trust split). Builds on ADR-0012 (grants), ADR-0005 (credential injection)

## Context

A grant can add credentials to the agent's requests, so that the agent can use a device or an API without
ever holding its password or token. Until now that was possible only for grants in the gateway config file
(`inject` with `${secret}` templates, the values saved under *Secrets*). ADR-0014 §4 keeps it there for one
reason, threat T34: whoever holds a UI session or the API token must not be able to make the gateway send a
**stored** secret, for example the GitHub token, to a host of their choosing. A grant defined in the UI that
could name a stored secret would be exactly that.

In practice grants are defined in the UI, not in the file. The feedback on #275 and #280 was: "I don't
configure grants in the config file, only through UI. … let the user select which auth type, then give input
fields for the required data." Without a login a UI grant for a NAS, Home Assistant or Kodi answers `401`,
and the only way out was to hand the agent the password, which is what grants exist to avoid.

## Decision

A grant defined in the UI can have a **login** per target: Basic auth (user name and password), a bearer
token, or one other header. It is entered in the grant editor. The rule of ADR-0014 §4 is kept by what a
login is, not by where it is typed:

1. **A login is not a reference to a stored secret.** There is no field that takes a secret name or a
   template. The text that was entered is sent as it is and never goes through the `${name}` renderer.
   `inject`, and with it every use of the named secrets, stays config-file only, and so does
   `tls_verify: false`.
2. **A login is bound to the target it was entered for:** grant name, host, port, scheme, fixed address and
   pinned certificate fingerprint. It is kept with these in a store of its own (`grant-credentials.json`,
   mode 0600, atomic writes), apart from the named secrets and apart from the grant definitions.
3. **It is added only on that target:** on a request of a connection that this exact target of this grant
   carries, after the grant's per-request checks, with the agent's own `Authorization`/`Cookie` and the
   login's header stripped first. Never through a wildcard target, never on `tcp`, never for a config-file
   grant. Over plain `http` only under the conditions that #275 set for `plain_http` (threat T59:
   the target names an address that is not public) and only if the person who entered it confirmed it; both
   are checked when the login is set and again on every request.
4. **A change of the target discards the login.** A grant definition cannot carry a login. Every write of
   the UI grants, whatever the route (PUT, the destination form, import, deletion, the migration of an old
   `grants.yaml`), and every start of the gateway ends in one reconciliation that deletes every login whose
   target is not there unchanged in a UI grant. A changed host, port, scheme, address or pin, a removed
   target, a deleted grant (also when it is created again under the same name) and a config-file grant that
   takes the name over all leave the target without a login. Changing a target back does not restore it.
5. **Write-only.** One route sets, replaces or removes a login
   (`PUT /destinations/grant/{name}/login`). No route returns a value; the management API shows the kind,
   the user name or header name and that a value is set. The agent's API shows nothing about a login.
6. **Visible.** Setting, replacing, removing and discarding a login are admin events with the session user;
   the grant card names the kind per target.
7. **A store that cannot be read adds nothing.** The gateway starts, no login is added to any request, and
   the UI and the log say so until the logins are entered again.

So a UI session can send a login only to the destination it was typed in for, and the person who typed it
knew both. Nothing that is stored can be pointed somewhere else.

## Consequences

- ✅ Grants with a login can be defined completely in the UI, with fields that follow the kind of login. No
  secret names, no templates, no encoding by hand.
- ✅ T34 holds for the named secrets exactly as before, and for the new logins by the binding.
- ✅ The agent learns nothing new: not the login, and not that there is one.
- ⚠️ A stolen UI session can enter a login of its own for a destination, so that the agent's requests there
  run under an account the attacker chose, and it can widen what the agent may do with a saved login **at
  the same destination** (more paths, the write level, automatic approval). It can already define grants and
  rules for any destination; this adds no way to obtain or redirect a credential (threat model T60).
- ⚠️ The gateway's data volume holds one more file with secrets in plain text. Back it up and protect it
  like `secrets.json`.
- ⚠️ Editing a target's host, port, type, fixed IP or pin costs re-entering the login. The editor says so
  before saving. The pin is part of the binding because it replaces the CA check: whoever may change it,
  from a place on the network path, could otherwise receive the login.
- ⚠️ Two places for credentials: *Login* in the editor for UI grants, *Secrets* plus `inject` for config-file
  grants. The UI says at both which one it is.

## Alternatives considered

- **Let UI grants name stored secrets, restricted to secrets "created for this grant".** The restriction
  would be one more thing every write path has to get right, and one mistake hands out the GitHub token.
  Rejected: a login that is not a reference cannot be pointed at another secret at all.
- **Keep the login inside the grant definition (`grants.yaml`), as a field of the target.** Then every reader
  of a definition (the list, the export, the model, the agent catalog) has to strip it, and a PUT of a whole
  definition would have to decide whether a missing value means "keep" or "remove". Rejected: a store of
  its own, written by one route, keeps values out of every definition by construction.
- **Keep the login when a target changes, and ask for confirmation instead.** A confirmation by the same
  session that is assumed to be compromised protects nothing. Rejected.
- **Stop the gateway when the store cannot be read** (as for a broken `grants.yaml`). The store only ever
  adds something; without it requests go out without a login and the device refuses them. Stopping would
  take away the agent's whole network and the UI's way to say what is wrong. Rejected.
- **Amend ADR-0014 in place only.** The binding, the discard rule and the store are a decision of their own
  with their own alternatives; ADR-0014 §4 gets a dated note that points here, its text is not rewritten.
