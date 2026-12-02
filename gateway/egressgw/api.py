"""Internal management API. Listens on the control network only; bearer-token protected."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import re
import shutil
import time
from pathlib import Path
from typing import TYPE_CHECKING

from aiohttp import web

from egressgw import history, learning, usage
from egressgw.policy import ACTIONS, SCOPES, Decision, Rule, clamp_ttl, ip_addr, is_ip, load_preset, valid_hostname
from egressgw.store import summarize

if TYPE_CHECKING:
    from egressgw.core import Gateway


def _json(data, status: int = 200) -> web.Response:
    return web.json_response(data, status=status)


def build_app(gw: Gateway) -> web.Application:
    @web.middleware
    async def auth(request: web.Request, handler):
        if request.path == "/health":
            return await handler(request)
        hdr = request.headers.get("Authorization", "")
        if not hmac.compare_digest(hdr.encode(), f"Bearer {gw.api_token}".encode()):
            return _json({"error": "unauthorized"}, 401)
        try:
            return await handler(request)
        except (ValueError, KeyError, TypeError) as e:
            return _json({"error": str(e)}, 400)

    routes = web.RouteTableDef()

    @routes.get("/health")
    async def health(_):
        return _json({"ok": True})

    @routes.get("/policy")
    async def get_policy(_):
        return _json(gw.policy.to_dict())

    @routes.put("/policy")
    async def put_policy(request):
        """Replace the policy: mode, timeout and the whole rule list in its order (the seeded blocks are rules
        in it; `seeded` says which blocks must not be added again). A document without `seeded`, or with
        `hard_deny`/`floor_open`, is a pre-0019 one and is migrated. The locked ranges and the service
        exceptions are not part of a policy and stay as they are."""
        old = gw.policy.default
        new, notes = gw.read_policy(await request.json())
        gw.adopt(new)
        gw.save_policy(_by(request), "policy replaced")
        note = _mode_changed(gw, old) + gw.adopted_note(notes)
        gw.record(kind="admin", action="policy", reason="policy replaced via API" + note)
        return _json(gw.policy.to_dict())

    @routes.patch("/policy")
    async def patch_policy(request):
        """Change only the mode and/or the approval timeout; the rules stay as they are on the server."""
        body = await request.json()
        if not isinstance(body, dict) or not body:
            raise ValueError("expected an object with default and/or ask_timeout")
        unknown = set(body) - {"default", "ask_timeout"}
        if unknown:
            raise ValueError(f"PATCH /policy changes only default and ask_timeout, not {sorted(unknown)}")
        default = body.get("default", gw.policy.default)
        if default not in ACTIONS:
            raise ValueError(f"default must be one of {list(ACTIONS)}")
        timeout = body.get("ask_timeout", gw.policy.ask_timeout)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 5 <= timeout <= 3600:
            raise ValueError("ask_timeout must be a whole number of seconds, 5..3600")
        old = gw.policy.default
        gw.policy.default, gw.policy.ask_timeout = default, timeout
        gw.save_policy(_by(request), f"mode {default}, approval timeout {timeout} s")
        reason = f"mode {default}, approval timeout {timeout} s via API" + _mode_changed(gw, old)
        gw.record(kind="admin", action="policy", reason=reason)
        return _json(gw.policy.to_dict())

    @routes.post("/emergency-stop")
    async def emergency_stop_route(request):
        body = (await request.json()) if request.can_read_body else {}
        by = str(body.get("by", "api") if isinstance(body, dict) else "api")[:64]
        return _json(emergency_stop(gw, by))

    @routes.get("/settings")
    async def get_settings(_):
        """Behaviour settings the UI owns (ADR-0015): current values, defaults, and which need a restart."""
        return _json(gw.settings.describe())

    @routes.patch("/settings")
    async def patch_settings(request):
        restart = gw.apply_settings(await request.json(), _by(request))  # bad key/range -> 400 via the middleware
        return _json({**gw.settings.describe(), "restart_needed": restart})

    # ---- destinations: the one CRUD surface over rules and on-request grants (ADR-0014) ----
    # An access destination (allow/ask/deny) is a policy rule; a `request` destination is a grant, addressed
    # by the id `grant:<name>` and its full definition via PUT /destinations/grant/{name}. The old per-mechanism
    # routes (/rules*, PUT/DELETE /grants) are gone; properties come from the read-only config and are not
    # editable here. The approval flow and presets still add rules in-process (not through this surface).
    def _rule_from_destination(d) -> Rule:
        host, cidr = d.match.host, d.match.cidr
        if host and is_ip(host):  # an address typed as a host is an address rule: it names the address
            host, cidr = None, str(ip_addr(host))
        return Rule(
            action=d.access, host=host, cidr=cidr, port=d.match.port,
            note=d.note, expires=d.expires, group=d.group, **({"id": d.id} if d.id else {}),
        )  # fmt: skip

    async def _save_grant(name: str, defn: dict, what: str):
        """Validate (incl. that a target that is only a name does not resolve into a blocked range, ADR-0019)
        and store a UI grant definition."""
        await gw.check_grant(name, defn)
        g = gw.grants.upsert_ui(name, defn)
        gw.record(kind="admin", action="grant", host=name, reason=f"grant {name} {what} via API")
        gw.publish({"type": "grants"})
        return g

    def _grant_from_destination(D, d):
        if d.access != "request" or not d.request:
            raise ValueError("a request destination needs access: request and a request block")
        name, defn = next(iter(D.destinations_to_config([d])["grants"].items()))
        return name, defn

    @routes.post("/destinations")
    async def add_destination(request):
        from egressgw import destinations as D

        body = await request.json()
        top = bool(body.pop("top", True)) if isinstance(body, dict) else True
        d = D.Destination.from_dict(body)
        if d.access in ("allow", "ask", "deny"):
            rule = gw.policy.add_rule(_rule_from_destination(d), top=top)
            gw.save_policy(_by(request), f"rule {rule.id} added ({rule.action} {rule.host or rule.cidr})")
            gw.record(kind="admin", action="rule+", host=rule.host or rule.cidr, reason=json.dumps(rule.to_dict()))
            return _json(D.from_rules([rule])[0].to_dict(), 201)
        if d.access == "request":
            name, defn = _grant_from_destination(D, d)
            await _save_grant(name, defn, "defined")
            return _json({**d.to_dict(), "id": f"grant:{name}"}, 201)
        raise ValueError(
            "a destination added here needs access allow/ask/deny/request; file properties come from the config"
        )

    @routes.post("/destinations/group")
    async def group_destinations(request):
        body = await request.json()
        ids = body.get("ids")
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            raise ValueError("expected {ids: [destination id, ...], group: name}")
        name = str(body.get("group", ""))
        changed = gw.policy.set_group([i for i in ids if not i.startswith("grant:")], name)  # only rules carry a group
        gw.save_policy(
            _by(request), f"{len(changed)} rules grouped as {name!r}" if name else f"{len(changed)} rules ungrouped"
        )
        gw.record(kind="admin", action="rule~", reason=f"group {name!r}: {[r.id for r in changed]}")
        return _json({"group": name, "changed": [r.to_dict() for r in changed]})

    @routes.post("/destinations/restore-blocks")
    async def restore_blocks(request):
        """Add the built-in and config blocks that are missing back at the bottom of the list (ADR-0019)."""
        added = gw.restore_blocks()
        if added:
            gw.save_policy(_by(request), f"{len(added)} built-in block(s) restored")
        # a restored block stands at the bottom: an address rule above it keeps part of the range open
        opened = gw.opened_above()
        still = "".join(f"; still open: {o['cidr']} ({o['action']} rule {o['rule']})" for o in opened)
        gw.record(
            kind="admin",
            action="rule+",
            reason=f"built-in blocks restored: {', '.join(r['cidr'] for r in added) or 'none missing'}" + still,
        )
        return _json({"added": added, "opened": opened})

    @routes.post("/destinations/{did}/move")
    async def move_destination(request):
        """Move a rule in the evaluation order: in front of the rule `before`, or to the end with null."""
        did, body = request.match_info["did"], await request.json()
        if not isinstance(body, dict) or set(body) != {"before"}:
            raise ValueError("expected {before: <rule id> | null}")
        if did.startswith("grant:"):
            raise ValueError("only rules have a position; a grant applies while it is active")
        if not gw.policy.move_rule(did, body["before"]):
            return _json({"error": "not found"}, 404)
        where = f"before {body['before']}" if body["before"] is not None else "to the end"
        gw.save_policy(_by(request), f"rule {did} moved {where}")
        gw.record(kind="admin", action="rule~", reason=f"rule {did} moved {where}")
        return _json({"order": [r.id for r in gw.policy.rules]})

    @routes.patch("/destinations/{did}")
    async def edit_destination(request):
        from egressgw import destinations as D

        did, body = request.match_info["did"], await request.json()
        if did.startswith("grant:"):
            name = did[len("grant:") :]
            g = gw.grants.defs.get(name)
            if g is None:
                return _json({"error": "not found"}, 404)
            if g.source != "ui":
                raise ValueError("config-file destinations are edited in the gateway config, not here")
            newname, defn = _grant_from_destination(D, D.Destination.from_dict(body))
            if newname != name:
                raise ValueError("the on-request name cannot change here")
            await _save_grant(name, defn, "changed")
            return _json({**D.Destination.from_dict(body).to_dict(), "id": did})
        changes = {k: body[k] for k in ("note", "group", "expires") if k in body}
        if "access" in body:
            changes["action"] = body["access"]
        if isinstance(body.get("match"), dict) and "port" in body["match"]:
            changes["port"] = body["match"]["port"]
        rule = gw.policy.update_rule(did, changes)
        if rule is None:
            return _json({"error": "not found"}, 404)
        gw.save_policy(_by(request), f"rule {rule.id} edited ({rule.action} {rule.host or rule.cidr})")
        gw.record(kind="admin", action="rule~", host=rule.host or rule.cidr, reason=json.dumps(rule.to_dict()))
        return _json(D.from_rules([rule])[0].to_dict())

    @routes.delete("/destinations/{did}")
    async def del_destination(request):
        did = request.match_info["did"]
        if did.startswith("grant:"):
            name = did[len("grant:") :]
            try:
                gw.grants.delete_ui(name)
            except KeyError:
                return _json({"error": "not found"}, 404)
            gw.record(kind="admin", action="grant", host=name, reason=f"grant {name} deleted via API")
            gw.publish({"type": "grants"})
            return _json({"ok": True})
        if not gw.policy.remove_rule(did):
            return _json({"error": "not found"}, 404)
        gw.save_policy(_by(request), f"rule {did} removed")
        gw.record(kind="admin", action="rule-", reason=f"rule {did} removed")
        return _json({"ok": True})

    @routes.put("/destinations/grant/{name}")
    async def put_grant_destination(request):
        """Create or replace an on-request destination (a grant) from its full definition (targets, levels,
        approval, durations). This is the grant-definition half of the one destinations surface."""
        g = await _save_grant(request.match_info["name"], await request.json(), "defined")
        return _json(g.to_dict())

    @routes.put("/destinations/grant/{name}/login")
    async def put_grant_login(request):
        """Set, replace or remove the login of one target of a grant defined in the UI (#281):
        {target: {host, port, scheme, address}, login: {kind: basic|bearer|header|none, ...}}. The login is
        bound to that target and is discarded when the target changes. Write-only: the answer, like every
        other route, says how the target logs in (kind, user name, header name), never with what."""
        name = request.match_info["name"]
        if name not in gw.grants.defs:
            return _json({"error": "not found"}, 404)
        t, new, old = gw.grants.set_login(name, await request.json(), _by(request))
        what = f"{'replaced' if old else 'set'}: {new.describe()}" if new else ("removed" if old else "")
        if what:
            gw.record(
                kind="admin",
                action="login",
                host=name,
                reason=f"grant {name}: login for {t.scheme}://{t.host}:{t.port} {what} by {_by(request)}",
            )
            gw.publish({"type": "grants"})
        return _json({"grant": name, "target": t.to_dict(), "login": new.public() if new else None})

    @routes.delete("/destinations/grant/{name}")
    async def del_grant_destination(request):
        name = request.match_info["name"]
        try:
            gw.grants.delete_ui(name)
        except KeyError:
            return _json({"error": "not found"}, 404)
        gw.record(kind="admin", action="grant", host=name, reason=f"grant {name} deleted via API")
        gw.publish({"type": "grants"})
        return _json({"ok": True})

    @routes.post("/presets/{name}")
    async def apply_preset(request):
        """Insert a template's rules on top, as `<preset>:<id>` tagged `preset:<name>`, optionally with a TTL.
        Applying again replaces the template's own earlier rules (with the new TTL); rules from any other
        source are never taken over."""
        name = request.match_info["name"]
        if not name.isidentifier():
            return _json({"error": "bad preset"}, 400)
        from egressgw.core import PRESET_DIR

        path = PRESET_DIR / f"{name}.yaml"
        if not path.exists():
            return _json({"error": "unknown preset"}, 404)
        meta, preset = load_preset(path)
        if meta["category"] == "policy":
            return _json(
                {
                    "error": f"preset {name} is a whole policy (with its own default): replace the policy with it instead"
                },
                400,
            )
        ttl = (await request.json()).get("ttl") if request.can_read_body else None
        expires = int(time.time() + int(ttl)) if ttl else None  # stored as whole seconds
        source = f"preset:{name}"
        for r in preset.rules:
            r.id, r.source, r.expires = f"{name}:{r.id}", source, expires
        ids = {r.id for r in preset.rules}
        taken = sorted(r.id for r in gw.policy.rules if r.id in ids and r.source != source)
        if taken:
            return _json({"error": f"rule ids already used by other rules: {', '.join(taken)}"}, 409)
        gw.policy.rules = [r for r in gw.policy.rules if r.source != source]  # its own earlier rules
        for r in reversed(preset.rules):
            gw.policy.add_rule(r, top=True)
        gw.save_policy(_by(request), f"template {name} applied")
        gw.record(kind="admin", action="preset", reason=f"preset {name} applied ({len(ids)} rules, ttl={ttl})")
        return _json({"added": [r.id for r in preset.rules], "expires": expires})

    @routes.delete("/presets/{name}")
    async def undo_preset(request):
        """Remove the rules a preset added (rules tagged preset:<name>)."""
        name = request.match_info["name"]
        if not name.isidentifier():
            return _json({"error": "bad preset"}, 400)
        removed = [r.id for r in gw.policy.rules if r.source == f"preset:{name}"]
        for rid in removed:
            gw.policy.remove_rule(rid)
        if removed:
            gw.save_policy(_by(request), f"template {name} undone")
        gw.record(kind="admin", action="preset", reason=f"preset {name} undone ({len(removed)} rules)")
        return _json({"removed": removed})

    @routes.get("/presets")
    async def list_presets(request):
        """Preset names; with ?details=1 also title, description, category and rules (for the UI)."""
        from egressgw.core import PRESET_DIR

        paths = sorted(PRESET_DIR.glob("*.yaml"))
        if request.query.get("details") != "1":
            return _json([p.stem for p in paths])
        out = []
        for p in paths:
            meta, pol = load_preset(p)
            out.append({"name": p.stem, **meta, "default": pol.default, "rules": [r.to_dict() for r in pol.rules]})
        return _json(out)

    @routes.get("/pending")
    async def pending(_):
        return _json([p.to_dict() for p in gw.pending.values()])

    @routes.post("/pending/{pid}/decide")
    async def decide(request):
        body = await request.json()
        scope = body.get("scope")
        if scope not in SCOPES:
            return _json({"error": f"scope must be one of {list(SCOPES)}"}, 400)
        ttl = body.get("ttl")
        if ttl is not None:
            try:  # a ttl, if present, must be a valid integer whatever the scope (#173)
                ttl = clamp_ttl(ttl)
            except ValueError as e:
                return _json({"error": str(e)}, 400)
        try:
            res = gw.answer(request.match_info["pid"], scope, str(body.get("by", "api"))[:64], ttl)
        except KeyError:
            return _json({"error": "no such pending request (already decided or timed out)"}, 404)
        except ValueError as e:  # e.g. scope "allow" without a ttl, or a host with no registrable domain
            return _json({"error": str(e)}, 400)
        return _json(res)

    @routes.post("/test")
    async def test(request):
        """What would happen to a connection now, decided as a connection is (name first where no address can
        change the result, then with the resolved addresses), with the rule that decides: `rule` and its
        position `pos` in the list, and `shadow` when a name rule was blocked by an address rule below it."""
        body = await request.json()
        host, port = str(body["host"]).strip(), int(body.get("port", 443))

        def answer(d: Decision, ips: list, suffix: str = "") -> web.Response:
            pos = next((i for i, r in enumerate(gw.policy.rules, 1) if r.id == d.rule_id), None)
            return _json(
                {
                    "action": d.action,
                    "reason": d.reason + suffix,
                    "rule_id": d.rule_id,
                    "rule": gw.policy.rules[pos - 1].to_dict() if pos else None,
                    "pos": pos,
                    "shadow": d.shadow,
                    "ips": ips,
                }
            )

        if not is_ip(host):
            if not valid_hostname(host):
                return _json({"action": "deny", "reason": "invalid hostname", "ips": []})
            pre = gw.policy.evaluate_name(host, port)
            if pre.early:
                return answer(pre, [], " (not resolved)")
        try:
            ips = await gw.resolve(host, port)
        except OSError as e:
            return _json({"action": "deny", "reason": f"dns failure: {e}", "ips": []})
        return answer(gw.policy.evaluate(host, port, ips), ips)

    @routes.get("/events")
    async def events(request):
        q = request.query
        before = int(q["before"]) if q.get("before") else None
        return _json(gw.events.recent(int(q.get("limit", 200)), before, q.get("q"), **_search(q)))

    @routes.get("/destinations")
    async def destinations(request):
        """Destinations (host:port) seen in a time range, with counts; `new=1` only those first seen in it."""
        q = request.query
        f = _search(q)
        for k in ("host", "port", "kind", "action"):  # a destination list is filtered by time and text only
            f.pop(k, None)
        rows = gw.events.destinations(int(q.get("limit", 200)), q.get("new") == "1", q.get("q"), **f)
        return _json(rows)

    @routes.get("/destinations/detail")
    async def destination(request):
        """One destination: counts, what the policy decides for it now (on the name, without resolving it),
        and its latest events."""
        q = request.query
        host, port = str(q.get("host", "")).lower().rstrip("."), int(q.get("port", 443))
        if not (is_ip(host) or valid_hostname(host)):
            raise ValueError("host must be a host name or an IP address")
        stats = gw.events.destinations(1, host=host, port=port)
        d = gw.policy.evaluate(host, port, [host]) if is_ip(host) else gw.policy.evaluate_name(host, port)
        rule = next((r.to_dict() for r in gw.policy.rules if r.id == d.rule_id), None)
        return _json(
            {
                "host": host,
                "port": port,
                "stats": stats[0] if stats else None,
                "decision": {"action": d.action, "reason": d.reason, "rule_id": d.rule_id, "rule": rule},
                "events": gw.events.recent(int(q.get("limit", 100)), host=host, port=port),
            }
        )

    @routes.get("/events/summary")
    async def events_summary(request):
        """What happened since `since` (default: the last hour, at most 7 days back) for the Overview tab."""
        now = time.time()
        since = min(now, max(now - 7 * 86400, float(request.query.get("since", now - 3600))))
        return _json(await asyncio.to_thread(summarize, gw.events.path, since))

    @routes.get("/stream")
    async def stream(request):
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"})
        await resp.prepare(request)
        queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        gw.subscribers.add(queue)
        try:
            await resp.write(b": connected\n\n")
            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=20)
                    await resp.write(f"data: {json.dumps(ev)}\n\n".encode())
                except TimeoutError:
                    await resp.write(b": ping\n\n")
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        finally:
            gw.subscribers.discard(queue)
        return resp

    @routes.get("/secrets")
    async def secrets(_):
        return _json({"names": gw.secrets.names()})

    @routes.put("/secrets/{name}")
    async def set_secret(request):
        body = await request.json()
        name = request.match_info["name"]
        gw.secrets.set(name, body.get("value") or None)
        gw.record(kind="admin", action="secret", reason=f"secret {name} {'set' if body.get('value') else 'removed'}")
        return _json({"names": gw.secrets.names()})

    # ---------------------------------------------------------------- learning mode (#69)
    def _learning_state() -> dict:
        lm = gw.learning
        return {
            "active": lm.current(),
            "ports_allowed": lm.ports,
            "max_minutes": lm.max_minutes,
            "sessions": lm.sessions(),
        }

    @routes.get("/learning")
    async def learning_get(_):
        return _json(_learning_state())

    @routes.post("/learning")
    async def learning_start(request):
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("expected {minutes, ports}")
        gw.start_learning(body.get("minutes"), body.get("ports"), _by(request))
        return _json(_learning_state(), 201)

    @routes.delete("/learning")
    async def learning_stop(request):
        gw.end_learning(_by(request), "stopped")
        return _json(_learning_state())

    @routes.get("/learning/{sid:[a-f0-9]+}")
    async def learning_summary(request):
        s = gw.learning.session(request.match_info["sid"])
        if s is None:
            return _json({"error": "no such learning session"}, 404)
        return _json({"session": s, "groups": learning.summary(gw.events.db, s, gw.policy)})

    @routes.post("/learning/apply")
    async def learning_apply(request):
        """Save proposed rules from a learning session: exact hosts or *.<registrable domain> only."""
        body = await request.json()
        rules = body.get("rules") if isinstance(body, dict) else None
        if not isinstance(rules, list) or not rules:
            raise ValueError("expected {rules: [{host, port}]}")
        checked = list(dict.fromkeys(learning.check_rule(r) for r in rules))
        note = "learned " + time.strftime("%Y-%m-%d")
        added = [Rule(action="allow", host=h, port=p, note=note, source="learning") for h, p in checked]
        for r in added:  # at the bottom: an existing deny or ask rule keeps winning over a learned wildcard
            gw.policy.add_rule(r, top=False)
        gw.save_policy(_by(request), f"{len(added)} rules from learning mode")
        gw.record(
            kind="admin", action="rule+", reason=f"from learning mode: {', '.join(f'{h}:{p}' for h, p in checked)}"
        )
        return _json({"added": [r.to_dict() for r in added]}, 201)

    # ---------------------------------------------------------------- rule usage and suggestions (#70)
    @routes.get("/rules/stats")
    async def rule_stats(_):
        rules = usage.rule_usage(gw.policy, gw.events.hit_stats(), gw.hits, time.time(), gw.stale_days)
        shadows = gw.shadow_stats()
        for r in rules:
            if r["id"] in shadows:
                r["shadowed"] = shadows[r["id"]]
        return _json({"rules": rules, "stale_days": gw.stale_days})

    @routes.post("/rules/cleanup")
    async def rule_cleanup(request):
        """Remove the given rules, but only those that are still unused (checked again here)."""
        body = await request.json()
        ids = body.get("ids") if isinstance(body, dict) else None
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            raise ValueError("expected {ids: [rule ids]}")
        rules = usage.rule_usage(gw.policy, gw.events.hit_stats(), gw.hits, time.time(), gw.stale_days)
        stale = {r["id"] for r in rules if r["stale"]}
        removed = [i for i in dict.fromkeys(ids) if i in stale]
        for rid in removed:
            gw.policy.remove_rule(rid)
        if removed:
            gw.save_policy(_by(request), f"unused rules removed: {', '.join(removed)}")
            gw.record(kind="admin", action="rule-", reason=f"unused rules removed: {', '.join(removed)}")
        return _json({"removed": removed, "kept": [i for i in ids if i not in removed]})

    def _suggestions() -> list[dict]:
        since = time.time() - gw.suggest_days * 86400
        return usage.suggestions(gw.events.approvals_since(since), gw.policy, gw.events.dismissed(), gw.suggest_min)

    @routes.get("/suggestions")
    async def suggestions(_):
        return _json({"suggestions": _suggestions(), "min_approvals": gw.suggest_min, "window_days": gw.suggest_days})

    @routes.post("/suggestions/accept")
    async def accept_suggestion(request):
        """Add the permanent rule of a current suggestion (built here, not taken from the request)."""
        key = str((await request.json()).get("key", ""))
        s = next((s for s in _suggestions() if s["key"] == key), None)
        if s is None:
            return _json({"error": "no such suggestion (already accepted or dismissed?)"}, 404)
        note = f"suggested: approved {s['count']}x in {gw.suggest_days} days"
        rule = gw.policy.add_rule(Rule(**s["rule"], note=note, source="suggestion"))
        gw.save_policy(_by(request), f"suggestion accepted: rule {rule.id} (allow {rule.host})")
        gw.record(kind="admin", action="rule+", host=rule.host, reason=json.dumps(rule.to_dict()))
        return _json(rule.to_dict(), 201)

    @routes.post("/suggestions/dismiss")
    async def dismiss_suggestion(request):
        key = str((await request.json()).get("key", ""))
        if not key:
            raise ValueError("expected {key}")
        gw.events.dismiss(key)
        return _json({"dismissed": key})

    # ---------------------------------------------------------------- policy history, export, import
    @routes.get("/policy/history")
    async def policy_history(request):
        q = request.query
        before = int(q["before"]) if q.get("before") else None
        return _json({"versions": gw.history.versions(int(q.get("limit", 100)), before), "keep": gw.history.keep})

    def _version(vid: str) -> dict:
        v = gw.history.get(int(vid))
        if v is None:
            raise KeyError(f"no policy version {vid}")
        return v

    @routes.get("/policy/history/{vid:[0-9]+}")
    async def policy_version(request):
        try:
            return _json(_version(request.match_info["vid"]))
        except KeyError as e:
            return _json({"error": e.args[0]}, 404)

    @routes.get("/policy/diff")
    async def policy_diff(request):
        """Changes from version `from` to version `to` (default: the policy in force now)."""
        q = request.query
        if not q.get("from"):
            raise ValueError("from (a version id) is required")
        try:
            old = _version(q["from"])["policy"]
            new = gw.policy.to_dict() if q.get("to", "current") == "current" else _version(q["to"])["policy"]
        except KeyError as e:
            return _json({"error": e.args[0]}, 404)
        # each side as it would be in force if restored (a pre-0019 version is migrated, missing blocks seeded)
        return _json(history.diff(gw.preview_policy(old).to_dict(), gw.preview_policy(new).to_dict()))

    @routes.post("/policy/history/{vid:[0-9]+}/restore")
    async def policy_restore(request):
        vid = request.match_info["vid"]
        try:
            v = _version(vid)
        except KeyError as e:
            return _json({"error": e.args[0]}, 404)
        old = gw.policy.default
        new, notes = gw.read_policy(v["policy"])  # validated (and, if it is a pre-0019 version, migrated) like PUT
        gw.adopt(new)
        gw.save_policy(_by(request), f"version {vid} restored")
        note = _mode_changed(gw, old) + gw.adopted_note(notes)
        gw.record(kind="admin", action="policy", reason=f"policy version {vid} restored" + note)
        return _json(gw.policy.to_dict())

    @routes.get("/policy/export")
    async def policy_export(_):
        name = time.strftime("tallygate-policy-%Y%m%d-%H%M.yaml", time.gmtime())
        return _json({"filename": name, "yaml": history.export_doc(gw.policy.to_dict(), gw.grants.ui_defs())})

    @routes.post("/policy/import")
    async def policy_import(request):
        """Validate an export (like PUT /policy and PUT /grants) and show what it would change; with
        `apply: true` replace the policy and add or replace the UI grants it contains. All or nothing."""
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("expected {yaml, apply}")
        pol_d, grants_d, warnings = history.parse_import(body.get("yaml"))
        new = gw.preview_policy(pol_d)  # as it will be in force: migrated if pre-0019, missing blocks seeded
        _unused, notes = gw.read_policy(pol_d)
        warnings = [*warnings, *notes]
        if missing := new.blocks_missing(gw.blocks_builtin, gw.blocks_config):
            warnings.append(f"built-in block(s) not in force in this policy: {', '.join(missing)}")
        if note := gw.opened_note(new):
            warnings.append(note)
        checked = {n: await gw.check_grant(n, d, new) for n, d in grants_d.items()}
        result = {
            "diff": history.diff(gw.policy.to_dict(), new.to_dict()),
            "grants": {
                "added": sorted(n for n in checked if n not in gw.grants.defs),
                "changed": sorted(
                    n for n, g in checked.items() if n in gw.grants.defs and gw.grants.defs[n].to_dict() != g.to_dict()
                ),
            },
            "warnings": warnings,
            "applied": False,
        }
        if body.get("apply") is True:
            old = gw.policy.default
            gw.adopt(gw.read_policy(pol_d)[0])
            gw.save_policy(_by(request), "policy imported")
            for n, d in grants_d.items():
                gw.grants.upsert_ui(n, d)
            note = _mode_changed(gw, old) + gw.adopted_note(notes)
            gw.record(kind="admin", action="policy", reason=f"policy imported ({len(checked)} UI grants)" + note)
            if checked:
                gw.publish({"type": "grants"})
            result["applied"] = True
        return _json(result)

    # ---------------------------------------------------------------- grants (admin)
    @routes.get("/grants")
    async def grants(_):
        g = gw.grants
        needed = {}
        for d in g.defs.values():
            missing = sorted({n for i in d.inject for n in _secret_names(i["value"])} - set(gw.secrets.names()))
            if missing:
                needed[d.name] = missing
        from egressgw.destinations import is_local
        from egressgw.grants import auth_kind

        defs = []
        for d in g.defs.values():
            dd = d.to_dict()
            for t, td in zip(d.targets, dd["targets"], strict=True):
                td["local"] = is_local(t.fixed())  # display only: the target names an address that is not public
                if d.source == "ui":  # how the target logs in (#281): kind, user name or header name, never a value
                    login = g.logins.get(d.name, t)
                    td["login"] = login.public() if login else None
            # display only: how each inject entry authenticates (basic | bearer | header). The templates
            # themselves hold secret NAMES, never values.
            dd["inject_kinds"] = [auth_kind(i) for i in d.inject]
            defs.append(dd)
        return _json(
            {
                "defs": defs,
                "active": [a.to_dict() for a in g.active.values() if a.expires > time.time()],
                "requests": [r.to_dict() for r in g.pending()],
                "missing_secrets": needed,
                "auto_suspended": g.auto_suspended,
                "logins_error": g.logins.error,  # the file of the UI grants' logins could not be read
            }
        )

    @routes.post("/grants/{name}/activate")
    async def activate_grant(request):
        body = await request.json()
        return _json(
            gw.activate_grant(
                request.match_info["name"],
                str(body.get("level", "read")),
                body.get("ttl"),
                str(body.get("by", "api"))[:64],
            )
        )

    @routes.delete("/active-grants/{aid}")
    async def revoke_grant(request):
        by = request.query.get("by", "api")[:64]
        return _json(gw.revoke_grant(request.match_info["aid"], by))

    @routes.post("/grant-requests/{rid}/decide")
    async def decide_grant(request):
        body = await request.json()
        decision = str(body.get("decision", ""))
        if decision not in ("approve", "read", "deny"):
            raise ValueError("decision must be approve | read | deny")
        return _json(
            gw.decide_grant(request.match_info["rid"], decision, str(body.get("by", "api"))[:64], body.get("ttl"))
        )

    # ---------------------------------------------------------------- availability (#73)
    @routes.get("/availability")
    async def availability(_):
        return _json(gw.availability.describe())

    @routes.patch("/availability")
    async def patch_availability(request):
        """Away mode on/off (optionally until a time) and/or the quiet hours. Nothing here can allow anything:
        while away or quiet, requests that need a human are refused."""
        body = await request.json()
        if not isinstance(body, dict) or not set(body) - {"by"}:
            raise ValueError("expected an object with away, away_until and/or quiet_hours")
        unknown = set(body) - {"away", "away_until", "quiet_hours", "by"}
        if unknown:
            raise ValueError(
                f"PATCH /availability changes only away, away_until and quiet_hours, not {sorted(unknown)}"
            )
        by = str(body.get("by", "api"))[:64]
        av = gw.availability
        notes = []
        if "quiet_hours" in body:
            av.set_quiet(body["quiet_hours"])
            q = av.quiet.to_dict() if av.quiet else None
            notes.append(f"quiet hours {q['start']}-{q['end']} {','.join(q['days'])}" if q else "quiet hours off")
        if "away" in body or "away_until" in body:
            on = body.get("away", True)
            if not isinstance(on, bool):
                raise ValueError("away must be true or false")
            av.set_away(on, body.get("away_until") if on else None, by)
            until = av.away.get("until") if av.away else None
            notes.append(
                ("away" + (f" until {time.strftime('%H:%M', time.localtime(until))}" if until else ""))
                if on
                else "back"
            )
        gw.record(kind="admin", action="availability", reason=f"{'; '.join(notes)} by {by}")
        gw.availability_tick()
        gw.publish({"type": "availability"})
        return _json(av.describe())

    @routes.delete("/availability/missed")
    async def clear_missed(_):
        gw.availability.take()
        gw.publish({"type": "availability"})
        return _json(gw.availability.describe())

    @routes.get("/access")
    async def access_overview(_):
        """Each destination once, with the rule, the per-request limits and the grants that apply (#121)."""
        from egressgw import access

        return _json(access.overview(gw))

    @routes.get("/model")
    async def destination_model(_):
        """The whole configuration as one destination model (ADR-0014, ADR-0019): the rules in evaluation order
        (with `shadowed` / `covered_by` where a rule cannot do what it says), grants and file properties, the
        locked ranges and the mode. The single source for the Destinations view."""
        from egressgw import destinations

        return _json(destinations.translate(gw).to_dict())

    @routes.get("/never-reachable")
    async def never_reachable(_):
        return _json(gw.never_reachable())

    @routes.get("/info")
    async def info(_):
        from egressgw.core import CA_EXPORT

        ca = CA_EXPORT / "egress-gw-ca.pem"
        return _json(
            {
                "inject_hosts": sorted(gw.inject_hosts),
                "inject_secrets_needed": sorted({s for i in gw.inject for s in _secret_names(i["value"])}),
                "services": gw.config.get("services") or [],
                "github_repos": [f"{o}/{r}" for o, r in gw.github.patterns],
                "ca_pem": ca.read_text() if ca.exists() else None,
                "pending": len(gw.pending),
                "connectivity": gw.connectivity.status(),  # #218: the gateway has no connection (read-only)
                "version": version(),
                "data_disk": _disk(gw.events.path.parent),
                "events_db_bytes": _size(gw.events.path),
            }
        )

    app = web.Application(middlewares=[auth], client_max_size=1024 * 1024)
    app.add_routes(routes)
    return app


def version() -> str | None:
    """The tallygate release (VERSION, copied into the image next to the package; the repository root in a checkout)."""
    here = Path(__file__).resolve().parent
    for p in (here.parent / "VERSION", here.parents[1] / "VERSION"):
        with contextlib.suppress(OSError):
            return p.read_text(encoding="utf-8").strip()[:20] or None
    return None


def _disk(path) -> dict | None:
    try:
        d = shutil.disk_usage(path)
    except OSError:
        return None
    return {"total": d.total, "used": d.used, "free": d.free}


def _size(path) -> int:
    """Size of the SQLite file with its WAL."""
    total = 0
    for p in (path, path.with_name(path.name + "-wal")):
        with contextlib.suppress(OSError):
            total += p.stat().st_size
    return total


def _search(q) -> dict:
    """Validated log search filters from a query string (#80)."""
    from egressgw.store import EVENT_KINDS

    f: dict = {}
    if q.get("host"):
        host = q["host"].strip().lower()
        if len(host) > 255 or not re.fullmatch(r"(\*\.)?[a-z0-9_.:\[\]-]+", host):
            raise ValueError("host: an exact name or IP, or *.domain")
        f["host"] = host
    if q.get("port"):
        f["port"] = int(q["port"])
    if q.get("kind"):
        kinds = q["kind"].split(",")
        if not set(kinds) <= set(EVENT_KINDS):
            raise ValueError(f"kind must be one of {list(EVENT_KINDS)}")
        f["kind"] = kinds
    if q.get("action"):
        actions = q["action"].split(",")
        if not all(re.fullmatch(r"[a-z+-]{1,32}", a) for a in actions):
            raise ValueError("action: e.g. allow, deny, ask")
        f["action"] = actions
    for k in ("since", "until"):
        if q.get(k):
            f[k] = float(q[k])
    return f


def _by(request: web.Request) -> str:
    """Who made a change, for the policy history: the control plane sets it to the session user."""
    return request.headers.get("X-Tallygate-By", "")[:64] or "api"


def _mode_changed(gw: Gateway, old: str) -> str:
    """A mode change ends an auto-approval suspension left by the emergency stop. Returns a note for the log."""
    if gw.policy.default != old and gw.grants.resume_auto():
        return "; grant auto-approval resumed"
    return ""


def _step(steps: list, name: str, fn) -> None:
    """Run one emergency-stop step; a failure is reported and does not stop the steps after it."""
    try:
        res = fn() or {}
        steps.append({"step": name, "ok": not res.get("errors"), **res})
    except Exception as e:  # noqa: BLE001 - best effort: every later step must still run
        steps.append({"step": name, "ok": False, "errors": [f"{type(e).__name__}: {e}"]})


def emergency_stop(gw: Gateway, by: str) -> dict:
    """Best effort, most important first: suspend auto-approval, revoke grants, deny what is pending,
    remove internet shortcuts, mode deny. Every step runs even if an earlier one failed."""
    steps: list[dict] = []
    reason = f"emergency stop by {by}"

    def revoke() -> dict:
        done, errors = [], []
        for a in list(gw.grants.active.values()):
            try:
                gw.revoke_grant(a.id, by)
                done.append(a.name)
            except Exception as e:  # noqa: BLE001
                errors.append(f"{a.name}: {e}")
        return {"revoked": done, "errors": errors}

    def deny_asks() -> dict:
        denied = []
        for key, p in list(gw.pending.items()):
            if gw.pending.pop(key, None) is not p:
                continue
            if p.future is not None and not p.future.done():
                p.future.set_result(Decision("deny", reason))
            gw.publish({"type": "resolved", "id": p.id, "action": "deny", "scope": "deny", "by": by})
            denied.append(f"{p.host}:{p.port}")
        return {"denied": denied}

    def deny_grant_requests() -> dict:
        denied, errors = [], []
        for r in gw.grants.pending():
            try:
                gw.decide_grant(r.id, "deny", by)
                denied.append(r.name)
            except Exception as e:  # noqa: BLE001
                errors.append(f"{r.name}: {e}")
        return {"denied": denied, "errors": errors}

    def remove_internet() -> dict:
        from egressgw.core import PRESET_DIR

        sources, ids, errors = set(), set(), []
        for path in sorted(PRESET_DIR.glob("*.yaml")):
            try:
                meta, pol = load_preset(path)
            except Exception as e:  # noqa: BLE001
                errors.append(f"preset {path.stem}: {e}")
                continue
            if meta["category"] == "internet":
                sources.add(f"preset:{path.stem}")
                ids |= {r.id for r in pol.rules}
        if not sources:
            errors.append(f"no internet presets found in {PRESET_DIR}")
        removed = [r.id for r in gw.policy.rules if r.source in sources or (r.id in ids and r.action == "allow")]
        for rid in removed:
            gw.policy.remove_rule(rid)
        if removed:
            gw.save_policy(by, "emergency stop: internet shortcuts removed")
        return {"removed": removed, "errors": errors}

    def mode_deny() -> dict:
        old = gw.policy.default
        gw.policy.default = "deny"
        gw.save_policy(by, "emergency stop: mode deny")
        return {"previous": old}

    _step(steps, "suspend_auto_approval", lambda: gw.grants.suspend_auto(by))
    _step(steps, "revoke_grants", revoke)
    _step(steps, "deny_pending", deny_asks)
    _step(steps, "deny_grant_requests", deny_grant_requests)
    _step(steps, "remove_internet_presets", remove_internet)
    _step(steps, "end_learning", lambda: {"ended": [s["id"]] if (s := gw.end_learning(by, "emergency stop")) else []})
    _step(steps, "mode_deny", mode_deny)
    ok = all(s["ok"] for s in steps)
    counts = ", ".join(
        f"{s['step']}: {len(v)}" for s in steps for k, v in s.items() if k in ("revoked", "denied", "removed")
    )
    failed = [s["step"] for s in steps if not s["ok"]]
    with contextlib.suppress(Exception):  # the stop itself has happened; a log failure must not hide that
        gw.record(
            kind="admin",
            action="emergency-stop",
            reason=f"{reason} ({counts}; " + ("complete)" if ok else f"failed: {', '.join(failed)})"),
        )
    return {"ok": ok, "steps": steps}


def _secret_names(template: str) -> set[str]:
    import re

    return set(re.findall(r"\$\{([a-z0-9_]+)\}", template))


async def start(gw: Gateway, host: str, port: int) -> web.AppRunner:
    runner = web.AppRunner(build_app(gw), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner
