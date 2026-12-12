"use strict";
/* Setup wizard (#75): one flow. Every step says whether it is done, the first missing one is "next".
   Uses the helpers of app.js ($, esc, api, gw, guard, toast, showTab, openTerm, tabHooks).
   Everything the agent reports is untrusted: it is escaped, and links are only set from URLs control checked. */
const wz = { secrets: null, selftest: null, preview: null };
// Step and check states use the status vocabulary (docs/ux-concept.md): a word with a dot, never an icon.
const STEP_TEXT = { done: "done", missing: "to do", warn: "check", info: "optional" };
const STEP_CLASS = { done: "ok", missing: "warn", warn: "warn", info: "off" };
const CHECK_TEXT = { ok: ["ok", "done"], warn: ["warn", "check"], bad: ["bad", "failed"], info: ["off", "info"] };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function stepStatus(id, html, cls = "") {
  const s = $(`#${id} > .step-msg`); s.className = "step-msg " + cls; s.innerHTML = html;
}
function step(id, state, html, cls) {
  const li = $("#" + id); li.dataset.state = state;
  const b = $(".step-state", li); b.textContent = STEP_TEXT[state]; b.className = `step-state status ${STEP_CLASS[state]} ${state}`;
  if (html !== undefined) stepStatus(id, html, cls ?? { done: "ok", missing: "warn", warn: "warn", info: "muted" }[state]);
}
const title = (li) => $("h3", li).firstChild.textContent.trim();
const gotoBtn = (id, label) => ` <button class="small ghost" data-goto="${id}">${esc(label)}</button>`;
function gotoStep(id) {
  const li = $("#" + id); li.scrollIntoView({ behavior: "smooth", block: "start" }); $("h3", li).focus({ preventScroll: true });
}

async function loadWizard() {
  const q = (p) => p.then((v) => ({ ok: true, v }), (e) => ({ ok: false, e }));
  const [checks, info, sec, st, meta, ncfg] = await Promise.all([
    q(api("GET", "/api/setup/checks?origin=" + encodeURIComponent(location.origin))),
    q(gw("GET", "/info")), q(gw("GET", "/secrets")), q(api("GET", "/api/agent/status")),
    q(api("GET", "/api/meta")), q(api("GET", "/api/notify/config")),
  ]);
  wz.secrets = sec.ok ? sec.v.names : null;
  renderAccess(checks); renderGateway(info, sec); renderToken(sec);
  renderClaude(st); renderGit(st); renderRc(st); renderNotify(meta, ncfg); renderSelftest();
  renderSummary();
  if (st.ok && !st.v.claude_logged_in && $("#clFlow").classList.contains("hidden")) {
    const l = await api("GET", "/api/agent/setup/claude-login").catch(() => null);  // resume a waiting login
    if (l && l.state === "waiting_code") showLogin(l);
  }
}
tabHooks.setup = loadWizard;

function renderAccess(r) {
  if (!r.ok) { step("st-access", "missing", esc(r.e.message), "bad"); step("st-password", "missing", ""); return; }
  const c = r.v.checks;
  $("#accessChecks").innerHTML = c.map((x) => {
    const [cls, word] = CHECK_TEXT[x.state] || ["off", "info"];
    return `<li class="chk"><span class="status ${cls}">${word}</span> <b>${esc(x.title)}</b>
    <span class="muted">${esc(x.detail)}</span></li>`;
  }).join("");
  step("st-access", c.some((x) => x.state === "bad") ? "missing" : c.some((x) => x.state === "warn") ? "warn" : "done", "");
  const change = "Change it on the Docker host: <code>docker compose exec control python -m app.passwd</code>";
  const pw = {
    generated: ["missing", `Still the password generated on first start (it is in the control log). ${change}`],
    "env-plain": ["warn", "Set as plain text in <code>CONTROL_PASSWORD</code>. Prefer <code>CONTROL_PASSWORD_HASH</code>."],
    "env-hash": ["done", "Set by <code>CONTROL_PASSWORD_HASH</code>."],
    proxy: ["done", "Your reverse proxy logs you in (<code>TRUST_PROXY_AUTH_HEADER</code>)."],
    changed: ["done", `Your own password. ${change}`],
  }[r.v.password] || ["warn", "Unknown."];
  step("st-password", pw[0], pw[1]);
}

function renderGateway(info, sec) {
  if (!info.ok) return step("st-gw", "missing", esc(info.e.message), "bad");
  const i = info.v, needed = sec.ok ? i.inject_secrets_needed.filter((n) => n !== "github_token" && !sec.v.names.includes(n)) : [];
  step("st-gw", i.ca_pem ? "done" : "missing", `${i.ca_pem ? "✓ CA exported" : "✕ CA missing"} · injection for
    <code>${esc(i.inject_hosts.join(", ") || "none")}</code> · ${esc(i.pending)} waiting${needed.length ? ` · missing secrets: ${esc(needed.join(", "))}` : ""}`);
}

function renderToken(sec) {
  if (!sec.ok) return step("st-gh", "missing", esc(sec.e.message), "bad");
  const has = sec.v.names.includes("github_token");
  if (!$("#st-gh > .step-msg").dataset.keep) step("st-gh", has ? "done" : "missing", has ? "✓ github_token saved in the gateway" : "No token saved yet.");
  else step("st-gh", has ? "done" : "missing");
}

// #289: the login's refresh token has a fixed end date (about four weeks). The agent reports it; only the known
// states count, and the date is shown as a day in the browser's locale.
function claudeLogin(s) {
  const ends = typeof s.claude_login_ends === "number" ? s.claude_login_ends : null;
  const state = ["ending", "expired"].includes(s.claude_login_state) && ends ? s.claude_login_state : "ok";
  return { state, day: ends ? new Date(ends * 1000).toLocaleDateString() : "" };
}
function renderClaude(st) {
  if (!st.ok) return step("st-claude", "missing", esc(st.e.message), "bad");
  const lg = claudeLogin(st.v), expired = lg.state === "expired", ending = lg.state === "ending";
  const ok = st.v.claude_logged_in && !expired;
  $("#clStart").textContent = ok || expired ? "Log in again" : "Start login";
  if (ok) $("#clFlow").classList.add("hidden");
  // one primary per step: Start login, until the code form (with its own primary) is open or the login is done
  $("#clStart").classList.toggle("secondary", (ok && !ending) || !$("#clFlow").classList.contains("hidden"));
  const ver = st.v.claude_version ? ` · Claude Code ${esc(String(st.v.claude_version).replace(/\s*\(Claude Code\)$/, ""))}` : "";
  if (expired) return step("st-claude", "missing", `✕ Claude login has ended${lg.day ? ` (${esc(lg.day)})` : ""}: log in again.`, "bad");
  if (ending) return step("st-claude", "warn", `! Claude login ends on ${esc(lg.day)}. Log in again before then.${ver}`);
  step("st-claude", ok ? "done" : "missing", ok ? `✓ Logged in${ver}` : "Not logged in yet.");
}

function renderGit(st) {
  if (!st.ok) return step("st-git", "missing", esc(st.e.message), "bad");
  const s = st.v, state = s.git_identity || (s.git_name && s.git_email ? "ok" : "missing");
  if (state === "ok") return step("st-git", "done", `✓ ${esc(s.git_name)} &lt;${esc(s.git_email)}&gt;`);
  step("st-git", "missing", state === "empty"
    ? "Set, but empty: an earlier <code>git config</code> stored nothing (for example because the <code>$(gh api user …)</code> inside it failed). Use <i>Use my GitHub identity</i> above."
    : "Not set yet.");
}

function renderRc(st) {
  const btn = $("#rcEnable");
  if (!st.ok) { btn.disabled = true; return step("st-rc", "missing", esc(st.e.message), "bad"); }
  const s = st.v, name = esc(s.remote_control_name || "");
  btn.disabled = !s.remote_control_enabled || !s.claude_logged_in;
  if (s.remote_control_enabled === false) return step("st-rc", "info", "Switched off (<code>RC_ENABLE=0</code>).");
  if (s.remote_control_prompt) return step("st-rc", "missing", `Waiting for an answer in the rc console: <code>${esc(s.remote_control_prompt)}</code>. <i>Enable Remote Control</i> answers it.`);
  if (s.remote_control_running) {
    btn.disabled = true;
    return step("st-rc", "done", `✓ Running${name ? ` as <b>${name}</b>` : ""}. Open the Claude app → <i>Code</i>, or claude.ai/code.`);
  }
  step("st-rc", "missing", s.claude_logged_in ? "Not running yet." : `Log in to Claude first.${gotoBtn("st-claude", "Go to Log in to Claude")}`);
}

// #180: one Notifications section. Each channel shows whether it is active and why, with a Test
// button that sends a sample through just that channel (disabled, with the reason, when it is off).
// notify_status is the rich per-channel detail; fall back to the plain bool map for older backends.
// #201: each bot channel also has a "Configure" disclosure. Secrets are write-only: the backend only
// says whether one is set and where it comes from, so a password field is always empty ("leave empty
// to keep"). A text field holds the value saved in the UI; a value from the environment is shown as
// the placeholder, and saving the field empty returns it to the environment.
const CHANNEL_LABELS = { telegram: "Telegram", matrix: "Matrix", ntfy: "ntfy", gotify: "Gotify", pushover: "Pushover", webpush: "Web Push" };
function notifyDetail(meta) {
  if (Array.isArray(meta.notify_status)) return meta.notify_status;
  const n = meta.notify || {};
  return Object.entries(CHANNEL_LABELS)
    .filter(([k]) => k in n)
    .map(([k, label]) => ({ channel: k, label, configured: !!n[k], source: null, reason: n[k] ? "Configured." : "Off." }));
}
const NOTIFY_SOURCE = { ui: "web UI", environment: "environment", mixed: "web UI + environment" };
const FIELD_SOURCE = { ui: "saved in the web UI", environment: "from the environment", unset: "not set" };
const notifyOpen = new Set();  // channels whose Configure disclosure is open: kept across re-renders

function notifyConfigForm(c, label) {
  const det = document.createElement("details"); det.className = "more notify-config"; det.open = notifyOpen.has(c.channel);
  det.addEventListener("toggle", () => (det.open ? notifyOpen.add(c.channel) : notifyOpen.delete(c.channel)));
  const sum = document.createElement("summary"); sum.textContent = "Configure";
  sum.setAttribute("aria-label", `Configure ${label}`);
  const form = document.createElement("form"); form.autocomplete = "off";
  for (const f of c.fields) {
    const lab = document.createElement("label"); lab.append(f.label + (f.required ? "" : " (optional)"));
    const input = document.createElement("input");
    input.name = f.name; input.type = f.secret ? "password" : "text"; input.maxLength = 2048;
    input.autocomplete = f.secret ? "new-password" : "off"; input.spellcheck = false;
    if (f.secret) input.placeholder = f.set ? "stored – leave empty to keep" : "";
    else if (f.source === "ui") input.value = f.value || "";
    else if (f.source === "environment") input.placeholder = `${f.value} (environment)`;
    const small = document.createElement("small");
    small.textContent = [f.hint, `${FIELD_SOURCE[f.source] || f.source}${f.source === "environment" ? ` (${f.env})` : ""}`].filter(Boolean).join(" · ");
    lab.append(input, small); form.appendChild(lab);
  }
  const btns = document.createElement("div"); btns.className = "btns";
  const save = document.createElement("button"); save.type = "submit"; save.className = "small"; save.textContent = "Save settings";
  save.setAttribute("aria-label", `Save the ${label} settings`);
  const remove = document.createElement("button"); remove.type = "button"; remove.className = "small secondary"; remove.textContent = "Remove override";
  remove.setAttribute("aria-label", `Remove the ${label} settings saved in the web UI`);
  remove.disabled = !c.override;  // nothing is saved in the web UI for this channel
  btns.append(save, remove); form.appendChild(btns);
  form.addEventListener("submit", guard(async (e) => {
    e.preventDefault();
    const body = {}; for (const f of c.fields) body[f.name] = form.elements[f.name].value;
    await api("PUT", `/api/notify/config/${encodeURIComponent(c.channel)}`, body);
    toast(`${label} settings saved`); await loadWizard();
  }));
  remove.onclick = confirmClick(remove, `Delete what the web UI saved for ${label}? The channel falls back to the environment, or switches off.`, async () => {
    await api("DELETE", `/api/notify/config/${encodeURIComponent(c.channel)}`);
    toast(`${label} override removed`); await loadWizard();
  });
  det.append(sum, form);
  return det;
}

// #212: which buttons a connection-approval notification offers. One select per position, because the
// order is what a device with room for two buttons goes by. The server validates and owns the list.
function renderNotifyActions(cfg) {
  const form = $("#notifyActions"), a = cfg && cfg.actions;
  if (!form) return;
  form.innerHTML = "";
  $$("#notifyActionsTitle, #notifyActionsTitle + .hint, #notifyActionsTitle + .hint + details").forEach((e) => e.classList.toggle("hidden", !a));
  if (!a) return;  // an older backend
  const label = Object.fromEntries(a.choices.map((c) => [c.action, c.label]));
  $$(".notify-actions-text").forEach((e) => (e.textContent = a.value.map((x) => label[x] || x).join(", ")));
  const selects = [];
  for (let i = 0; i < a.max; i++) {
    const lab = document.createElement("label"); lab.append(`Button ${i + 1}`);
    const sel = document.createElement("select"); sel.name = `action${i}`; sel.disabled = !cfg.writable;
    sel.add(new Option(i ? "No button" : "Choose a button", ""));
    for (const c of a.choices) sel.add(new Option(`${c.label} (${c.effect})`, c.action));
    sel.value = a.value[i] || "";
    const small = document.createElement("small");
    small.textContent = i < 2 ? "Shown on every device with buttons." : "Left out where a device shows two buttons.";
    lab.append(sel, small); form.appendChild(lab); selects.push(sel);
  }
  const state = document.createElement("p"); state.className = "muted notify-actions-state"; state.setAttribute("role", "status");
  state.textContent = !cfg.writable ? "The control data volume is not writable, so the default buttons stay."
    : a.custom ? "Saved in the web UI."
    : "Default. Until you save a choice, Telegram and Matrix also show Allow host permanently first.";
  const btns = document.createElement("div"); btns.className = "btns";
  const save = document.createElement("button"); save.type = "submit"; save.className = "small"; save.textContent = "Save buttons";
  const reset = document.createElement("button"); reset.type = "button"; reset.className = "small secondary"; reset.textContent = "Remove override";
  reset.setAttribute("aria-label", "Remove the notification buttons saved in the web UI");
  save.disabled = !cfg.writable; reset.disabled = !cfg.writable || !a.custom;
  btns.append(save, reset); form.append(state, btns);
  const picked = () => {
    const actions = selects.map((s) => s.value).filter(Boolean);
    if (!actions.length) throw new Error("Choose at least one button");
    if (new Set(actions).size !== actions.length) throw new Error("Each button can be chosen once");
    return actions;
  };
  const doSave = async () => {
    await api("PUT", "/api/notify/actions", { actions: picked() });
    toast("Buttons saved"); await loadWizard();
  };
  // A new permanent allow button lowers the protection (one tap, also on a lock screen): confirmed inline.
  const confirmed = confirmClick(save, "Offer a permanent allow in notifications? One tap then adds a permanent rule, also from a lock screen.", doSave);
  const lowers = new Set(a.choices.filter((c) => c.confirm).map((c) => c.action));
  form.onsubmit = guard(async (e) => {
    e.preventDefault();
    return picked().some((x) => lowers.has(x) && !a.value.includes(x)) ? confirmed() : doSave();
  });
  reset.onclick = guard(async () => {
    await api("DELETE", "/api/notify/actions");
    toast("Buttons override removed"); await loadWizard();
  });
}

async function notifyTest(c) {
  if (c.channel === "webpush") {
    const r = await api("POST", "/api/push/test", {});
    return toast(`Web Push test sent to ${r.delivered} device(s)`);
  }
  await api("POST", "/api/notify/test", { channel: c.channel });
  toast(`${c.label} test notification sent`);
}

function renderNotify(meta, ncfg) {
  if (!meta.ok) return step("st-notify", "info", esc(meta.e.message), "bad");
  const detail = notifyDetail(meta.v);
  const cfg = ncfg && ncfg.ok && Array.isArray(ncfg.v.channels) ? ncfg.v : null;  // null: an older backend
  const ro = $("#notifyReadonly");
  if (ro) {
    ro.textContent = cfg && !cfg.writable
      ? "The control data volume is not writable, so channels cannot be saved here: configure them in the environment." : "";
    ro.classList.toggle("hidden", !ro.textContent);
  }
  const box = $("#notifyChannels");
  if (box) {
    box.innerHTML = "";
    for (const c of detail) {
      const item = document.createElement("div"); item.className = "notify-channel";
      const row = document.createElement("div"); row.className = "row-between";
      const info = document.createElement("div");
      info.innerHTML = `<b>${esc(c.label)}</b> <span class="status ${c.configured ? "ok" : "off"}">${c.configured ? "active" : "off"}</span>`
        + (NOTIFY_SOURCE[c.source] ? ` <span class="muted notify-source">· ${NOTIFY_SOURCE[c.source]}</span>` : "")
        + `<div class="muted notify-why">${esc(c.reason)}</div>`;
      const btn = document.createElement("button"); btn.className = "small ghost notify-test"; btn.textContent = "Test";
      btn.setAttribute("aria-label", `Send a test notification through ${c.label}`);
      if (!c.configured) btn.disabled = true;  // the reason is the line under the channel name
      else btn.onclick = guard(() => notifyTest(c));
      row.append(info, btn); item.appendChild(row);
      const conf = cfg && cfg.writable && cfg.channels.find((x) => x.channel === c.channel);
      if (conf) item.appendChild(notifyConfigForm(conf, c.label));
      box.appendChild(item);
    }
  }
  renderNotifyActions(cfg);
  const active = detail.filter((c) => c.configured).length;
  $$(".notify-status").forEach((e) => (e.textContent = active ? `${active} of ${detail.length} channels active` : "No notification channel is active yet. Configure one below."));
  step("st-notify", active ? "done" : "info", "");
  showNotifyPerm();
}

// A spot check you run when you want one: its result is not stored, so after a page load "not run" is the normal
// state and not something left to do. It is no required step (it does not hold up "All steps done"); a failed
// run shows "check".
function renderSelftest() {
  if (!wz.selftest) return step("st-test", "info", $("#st-test > .step-msg").innerHTML ? undefined : "Not run in this page view. The result is not stored: run it whenever you want a spot check.");
  step("st-test", wz.selftest.every((t) => t.pass) ? "done" : "warn");
}

function renderSummary() {
  const req = $$(".wizard > li[data-required]");
  const done = req.filter((li) => ["done", "warn", "info"].includes(li.dataset.state));
  const next = req.find((li) => li.dataset.state === "missing");
  req.forEach((li) => li.classList.toggle("current", li === next));
  $("#wzSummary").innerHTML = next
    ? `<b>${done.length} of ${req.length} steps done.</b> Next: ${gotoBtn(next.id, `Go to ${title(next)}`)}`
    : `<span class="status ok">done</span> <b>All ${req.length} steps done.</b> The agent is ready: open the Claude app → <i>Code</i>.`;
}

/* ---- actions ---- */
$(".wizard").addEventListener("click", (e) => { const b = e.target.closest("[data-goto]"); if (b) gotoStep(b.dataset.goto); });
$("#wzSummary").addEventListener("click", (e) => { const b = e.target.closest("[data-goto]"); if (b) gotoStep(b.dataset.goto); });
async function refreshAndNext() { await loadWizard(); const next = $(".wizard > li.current"); if (next) gotoStep(next.id); }

$("#ghSave").onclick = guard(async () => {
  const token = $("#ghToken").value.trim(); if (!token) throw new Error("Paste the token first");
  const r = await api("POST", "/api/github/check", { token, store: true });
  $("#ghToken").value = "";
  const s = $("#st-gh > .step-msg"); s.dataset.keep = "1";
  if (!r.ok) { stepStatus("st-gh", `✕ GitHub says ${esc(r.status)}: ${esc(r.message)}`, "bad"); return renderSummary(); }
  stepStatus("st-gh", `${r.stored ? "✓" : "✕"} Valid for <b>${esc(r.login)}</b>${r.expires ? ` · expires ${esc(r.expires)}` : ""}${r.scopes ? ` · scopes ${esc(r.scopes)}` : " · fine-grained"} · ${r.stored ? "saved in the gateway" : "not saved"}`, r.stored ? "ok" : "bad");
  await refreshAndNext();
});
$("#ghRemove").onclick = confirmClick($("#ghRemove"), "Delete the GitHub token from the gateway? The agent can no longer use GitHub.", async () => {
  await gw("PUT", "/secrets/github_token", { value: "" }); toast("Token deleted"); delete $("#st-gh > .step-msg").dataset.keep; await loadWizard();
});

// Claude login: control only passes on a URL of Anthropic's login page (safe_login_url), never another one.
function showLogin(r) {
  const flow = $("#clFlow");
  if (r.state === "done" || (r.logged_in && r.state !== "waiting_code")) { flow.classList.add("hidden"); return true; }
  if (r.state === "waiting_code" && r.url) {
    $("#clUrl").href = r.url; flow.classList.remove("hidden"); $("#clStart").classList.add("secondary");
    stepStatus("st-claude", "Waiting for the code from the login page.", "warn"); $("#clUrl").focus();
    return false;
  }
  flow.classList.add("hidden");
  if (r.state === "waiting_code") stepStatus("st-claude", "✕ The agent reported a login address that is not Anthropic's. It is not shown.", "bad");
  else if (r.state === "failed") stepStatus("st-claude", `✕ Login failed${r.message ? `: ${esc(r.message)}` : ""}. Start it again.`, "bad");
  else stepStatus("st-claude", "✕ Claude Code showed no login address in time. Start it again.", "bad");
  return false;
}
$("#clStart").onclick = guard(async () => {
  const b = $("#clStart"); b.disabled = true;
  stepStatus("st-claude", "Starting <code>claude auth login</code> in the agent…");
  try { showLogin(await api("POST", "/api/agent/setup/claude-login", {})); } finally { b.disabled = false; }
});
$("#clFlow").addEventListener("submit", guard(async (e) => {
  e.preventDefault();
  const code = $("#clCode").value.trim(); if (!code) throw new Error("Paste the code from the login page first");
  const b = $("#clSend"); b.disabled = true; stepStatus("st-claude", "Checking the code…");
  try {
    const r = await api("POST", "/api/agent/setup/claude-code", { code });
    $("#clCode").value = "";
    if (showLogin(r)) { toast("Logged in to Claude"); await refreshAndNext(); }
    else if (r.state === "waiting_code") stepStatus("st-claude", "No answer yet. Check the code and send it again, or start the login again.", "warn");
  } finally { b.disabled = false; }
}));

// Git identity: never written empty. The preview comes from GitHub (through the gateway) via `gh api user`.
async function applyGit(name, email) {
  name = String(name || "").trim(); email = String(email || "").trim();
  if (!name || !email) throw new Error("Name and email must not be empty");
  if (!/^[^\s@<>"]+@[^\s@<>"]+$/.test(email)) throw new Error(`"${email}" is not an email address`);
  const r = await api("POST", "/api/agent/setup/git-identity", { name, email });
  $("#gitBox").classList.add("hidden"); $("#gitPreview").classList.remove("secondary"); toast(`Git identity saved: ${r.name} <${r.email}>`);
  await refreshAndNext();
}
$("#gitPreview").onclick = guard(async () => {
  $("#gitBox").classList.add("hidden"); $("#gitPreview").classList.remove("secondary");
  if (wz.secrets && !wz.secrets.includes("github_token"))
    return stepStatus("st-git", `✕ No GitHub token is saved yet, so GitHub cannot say who you are. Save it first.${gotoBtn("st-gh", "Go to GitHub token")}`, "bad");
  stepStatus("st-git", "Asking GitHub through the gateway…");
  const r = await api("GET", "/api/agent/setup/git-identity");
  if (!r.ok) {
    const hint = r.reason === "token" ? gotoBtn("st-gh", "Go to GitHub token")
      : r.reason === "network" ? " Is <code>api.github.com</code> allowed? Check it under <i>Destinations → Test a destination</i>." : "";
    return stepStatus("st-git", `✕ ${esc(r.message)}.${hint} Or enter it yourself below.`, "bad");
  }
  wz.preview = { name: r.name, email: r.email };
  $("#gitName").textContent = r.name; $("#gitEmail").textContent = r.email;
  $("#gitBox").classList.remove("hidden"); $("#gitPreview").classList.add("secondary");  // Save identity is now the one primary
  stepStatus("st-git", `GitHub account <b>${esc(r.login)}</b>. Check the values and save them.`);
  $("#gitApply").focus();
});
$("#gitApply").onclick = guard(() => applyGit(wz.preview?.name, wz.preview?.email));
$("#gitManual").addEventListener("submit", guard((e) => { e.preventDefault(); return applyGit($("#gitManName").value, $("#gitManEmail").value); }));

$("#rcEnable").onclick = guard(async () => {
  const b = $("#rcEnable"); b.disabled = true;
  try {
    await api("POST", "/api/agent/setup/remote-control", {});
    stepStatus("st-rc", "Consent given. Remote Control restarts…");
    for (let i = 0; i < 10; i++) {
      await sleep(2000);
      const st = await api("GET", "/api/agent/status");
      if (st.remote_control_running && !st.remote_control_prompt) break;
    }
  } finally { b.disabled = false; }
  await refreshAndNext();
});
$$(".wizard [data-term]").forEach((b) => (b.onclick = () => openTerm(b.dataset.term)));

$("#selftestBtn").onclick = guard(async () => {
  const b = $("#selftestBtn"); b.disabled = true; stepStatus("st-test", "Running… (up to a minute)");
  try {
    const r = await api("GET", "/api/agent/selftest");
    if (!Array.isArray(r.results)) throw new Error("the agent's answer is not a self-test result");
    wz.selftest = r.results;
    const rows = r.results.map((t) => `<tr><td><span class="status ${t.pass ? "ok" : "bad"}">${t.pass ? "passed" : "failed"}</span></td><td>${esc(t.name)}</td><td class="muted">${esc(t.detail)}</td></tr>`).join("");
    stepStatus("st-test", `<div class="table-wrap"><table class="results">${rows}</table></div>`, "");
  } finally { b.disabled = false; }
  renderSelftest(); renderSummary();
});

// Browser notifications (#201). Browsers only show the permission prompt after a user gesture, so it is
// asked from a button, and they refuse notifications outside a secure context (HTTPS or localhost), so that
// is said first. When the site is blocked the button stays: some browsers ask again, the others answer
// "denied" at once, and the text says where to allow it without naming one browser's icons.
const NOTIFY_BLOCKED = "Blocked in this browser for this site. Allow notifications in the site permissions "
  + "(address bar → site information / permissions), then reload.";
function showNotifyPerm() {
  const supported = "Notification" in window, secure = !!window.isSecureContext;
  const perm = supported ? Notification.permission : "";
  const ask = secure && supported && perm !== "granted", on = secure && perm === "granted";
  $$(".notify-btn").forEach((b) => b.classList.toggle("hidden", !ask));
  $$(".notify-local-test").forEach((b) => b.classList.toggle("hidden", !on));
  const text = !secure ? "Browser notifications need HTTPS (or localhost): open the UI through your TLS reverse proxy."
    : !supported ? "This browser does not support notifications."
    : on ? "Browser notifications are on."
    : perm === "denied" ? NOTIFY_BLOCKED : "";
  $$(".notify-perm").forEach((e) => (e.textContent = text));  // one Notifications section since #180
}
$$(".notify-btn").forEach((b) => (b.onclick = guard(async () => {
  const before = Notification.permission, result = await Notification.requestPermission();
  showNotifyPerm();
  if (result === "granted") toast("Browser notifications are on");
  else if (before === "denied") toast("Still blocked: the browser did not ask again. Allow notifications in the site permissions, then reload.", true);
})));
// A local notification, no server involved. Android browsers only allow them through the service worker.
async function localNotification(title, options) {
  try { new Notification(title, options); } catch (e) {
    const reg = "serviceWorker" in navigator ? await navigator.serviceWorker.getRegistration() : null;
    if (!reg) throw e;
    await reg.showNotification(title, options);
  }
}
$$(".notify-local-test").forEach((b) => (b.onclick = guard(async () => {
  if (!("Notification" in window) || Notification.permission !== "granted") { showNotifyPerm(); throw new Error("Notifications are not allowed for this site"); }
  await localNotification("tallygate", { body: "Test notification: browser notifications work.", tag: "tallygate-test" });
  toast("Test notification sent");
})));
showNotifyPerm();
