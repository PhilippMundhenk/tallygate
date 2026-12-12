"use strict";
// Minimal ttyd client. Protocol (ttyd 1.7): client -> server '0'+input, '1'+JSON resize;
// server -> client '0'+output ('1' title / '2' preferences are ignored: agent-controlled).
// The control plane adds the ttyd credential to the handshake; the browser never sees it.
(() => {
  const name = location.pathname.split("/")[2];
  const statusEl = document.getElementById("status");
  const setStatus = (text, bad = false) => {
    statusEl.textContent = text; statusEl.className = "status" + (bad ? " bad" : "") + (text ? "" : " hidden");
  };
  const term = new Terminal({
    fontSize: 14, cursorBlink: true, scrollback: 5000, allowProposedApi: false,
    // Agent output is untrusted: OSC 8 hyperlinks are not activated.
    linkHandler: { activate: () => {}, allowNonHttpProtocols: false },
    theme: { background: "#0b1020" },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  // A tapped link only asks (see openLink below); the add-on's default would open the page at once.
  term.loadAddon(new WebLinksAddon.WebLinksAddon((_ev, uri) => askLink(uri)));
  term.open(document.getElementById("term"));
  fit.fit();
  document.title = `tallygate · ${name}`;

  const enc = new TextEncoder();
  const CHUNK = 32 * 1024;  // the control plane accepts frames up to 64 KiB: split large pastes
  let ws, retry = 0;
  // Sends one message type ('0' input, '1' resize) with the payload bytes, in frames of at most CHUNK bytes.
  const sendBytes = (type, bytes) => {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    for (let i = 0; i < bytes.length || i === 0; i += CHUNK) {
      const part = bytes.subarray(i, i + CHUNK), frame = new Uint8Array(part.length + 1);
      frame[0] = type.charCodeAt(0); frame.set(part, 1); ws.send(frame);
    }
  };
  const resize = () => sendBytes("1", enc.encode(JSON.stringify({ columns: term.cols, rows: term.rows })));

  function connect() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(`${proto}//${location.host}/term/${encodeURIComponent(name)}/ws`, ["tty"]);
    ws.binaryType = "arraybuffer";
    ws.onopen = () => {
      retry = 0; setStatus("");
      ws.send(JSON.stringify({ columns: term.cols, rows: term.rows }));
      term.focus();
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data === "string") { if (ev.data[0] === "0") term.write(ev.data.slice(1)); return; }
      // Bytes go to xterm as they are: its decoder keeps state, so a UTF-8 character split across two
      // frames is not garbled.
      const bytes = new Uint8Array(ev.data);
      if (bytes[0] === 0x30) term.write(bytes.subarray(1));
    };
    ws.onclose = (ev) => {
      if (ev.code === 4401 || ev.code === 1008) return expired();
      // A refused handshake (e.g. 401 after the session ended) looks like any other drop: ask the server.
      fetch("/api/meta", { credentials: "same-origin", headers: { "X-Tallygate-Poll": "1" } }).then((r) => {
        if (r.status === 401) return expired();
        reconnect();
      }, reconnect);
    };
  }
  const expired = () => setStatus("Session expired: log in again and reload the page.", true);
  const reconnect = () => {
    retry = Math.min(retry + 1, 6); setStatus(`Disconnected: reconnecting in ${retry * 2} s`, true);
    setTimeout(connect, retry * 2000);
  };
  term.onData((d) => sendBytes("0", enc.encode(d)));
  term.onBinary((d) => {  // raw bytes (e.g. mouse reports): must not be UTF-8 encoded
    sendBytes("0", Uint8Array.from(d, (c) => c.charCodeAt(0) & 0xff));
  });
  // Idle timeout (#242): what you type keeps the session alive, what the terminal sends by itself does not
  // (the agent can make xterm answer queries, and it can drop the connection to force a reconnect). So the
  // frames do not count on the server; a key, click or paste here sends one small request per minute.
  let counted = 0;
  for (const type of ["keydown", "pointerdown", "paste", "wheel", "touchstart"]) {
    window.addEventListener(type, (e) => {
      if (!e.isTrusted || Date.now() - counted < 60000) return;
      counted = Date.now();
      fetch("/api/meta", { credentials: "same-origin" }).catch(() => {});
    }, { capture: true, passive: true });
  }
  term.onResize(resize);

  // ---- Links, paste and copy for touch screens (#290) ----
  const $ = (id) => document.getElementById(id);
  const MAX_PASTE = 64 * 1024;  // bytes; one paste is far below the idle and frame limits of the control plane
  const refit = () => { try { fit.fit(); } catch (e) { /* not laid out yet */ } };
  const toast = (text) => { $("toolmsg").textContent = text; };
  // Agent output is untrusted: only a well-formed http(s) URL is ever offered, and only to a tap.
  const parseHttp = (s) => {
    try { const u = new URL(s); return (u.protocol === "http:" || u.protocol === "https:") && u.host ? u : null; }
    catch (e) { return null; }
  };
  const show = (id, on) => { $(id).classList.toggle("hidden", !on); refit(); };
  let pendingUrl = "";
  function askLink(uri) {
    const u = parseHttp(uri);
    if (!u) return;
    pendingUrl = u.href;
    $("linktext").textContent = `Open ${u.host}?`;  // textContent: the host is agent text
    show("linkbar", true);
    $("link-open").focus();
  }
  const closeLink = () => { pendingUrl = ""; show("linkbar", false); term.focus(); };
  $("link-open").addEventListener("click", () => {
    const u = parseHttp(pendingUrl);
    if (u) window.open(u.href, "_blank", "noopener,noreferrer");
    closeLink();
  });
  $("link-cancel").addEventListener("click", closeLink);
  // Copy: the clipboard API needs a secure context; without it the text goes into the field to copy by hand.
  async function copyText(text, what) {
    try { await navigator.clipboard.writeText(text); toast(`Copied ${what}.`); return; } catch (e) { /* fall through */ }
    openField(text, `Copy ${what} by hand: select the text, long-press, Copy.`, false);
    const f = $("pastefield"); f.focus(); f.select();
  }
  $("link-copy").addEventListener("click", () => { const u = pendingUrl; closeLink(); if (u) copyText(u, "link"); });

  // The last http(s) URL on screen or in the scrollback. tmux redraws lines instead of wrapping them, so a
  // line that fills the whole width also counts as continued on the next one.
  const URL_RE = /https?:\/\/[^\s"'<>`{}|\\^]+/gi;
  function lastUrl() {
    const buf = term.buffer.active, rows = [];
    for (let i = 0; i < buf.length; i++) {
      const line = buf.getLine(i);
      if (!line) continue;
      const t = line.translateToString(true);
      const cont = rows.length && (line.isWrapped || rows[rows.length - 1].full);
      if (cont && !/^\s/.test(t)) rows[rows.length - 1].text += t; else rows.push({ text: t });
      rows[rows.length - 1].full = t.length >= term.cols && !/\s/.test(t);
    }
    for (let i = rows.length - 1; i >= 0; i--) {
      const found = rows[i].text.match(URL_RE);
      for (let k = (found || []).length - 1; k >= 0; k--) {
        const u = parseHttp(found[k].replace(/[.,;:!?)\]]+$/, ""));
        if (u) return u;
      }
    }
    return null;
  }
  $("tool-copylink").addEventListener("click", () => {
    const u = lastUrl();
    if (!u) return toast("No link in the output.");
    copyText(u.href, `link to ${u.host}`);
  });
  $("tool-copysel").addEventListener("click", () => {
    const s = term.getSelection();
    if (!s) return toast("Nothing selected. Long-press the text or use Copy link.");
    copyText(s, "selection");
  });

  // Paste goes through term.paste(): the same path as keyboard input, with bracketed paste when the program
  // asked for it, so several lines do not run one by one.
  function sendPaste(text) {
    if (!text) return toast("Nothing to paste.");
    if (enc.encode(text).length > MAX_PASTE) return toast(`Not pasted: more than ${MAX_PASTE / 1024} KiB.`);
    term.paste(text);
    toast(`Pasted ${text.length} characters.`);
    term.focus();
  }
  function openField(text, label, sendable) {
    $("pastefield").value = text;
    $("pastelabel").textContent = label;
    $("paste-send").classList.toggle("hidden", !sendable);
    show("pastebox", true);
  }
  $("tool-paste").addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) return sendPaste(text);
      toast("The clipboard is empty.");
    } catch (e) { /* refused or not available: ask for the text instead */ }
    openField("", "Paste here (long-press, then Paste), then send.", true);
    $("pastefield").focus();
  });
  $("paste-send").addEventListener("click", () => {
    const text = $("pastefield").value;
    if (!text) return toast("Nothing to paste.");
    if (enc.encode(text).length > MAX_PASTE) return toast(`Not sent: more than ${MAX_PASTE / 1024} KiB.`);
    show("pastebox", false);
    sendPaste(text);
    $("pastefield").value = "";
  });
  $("paste-cancel").addEventListener("click", () => { $("pastefield").value = ""; show("pastebox", false); term.focus(); });

  window.addEventListener("resize", () => fit.fit());
  connect();
})();
