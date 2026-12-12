"""The console on a phone (#290): tappable links, paste and copy. Text-level checks of the static files: no browser
test exists, so the behaviour that matters for security is pinned in the source."""

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "control" / "app" / "static"
TERM_JS = (STATIC / "term.js").read_text(encoding="utf-8")
TERM_HTML = (STATIC / "term.html").read_text(encoding="utf-8")
TERM_CSS = (STATIC / "term.css").read_text(encoding="utf-8")


def test_the_web_links_addon_is_vendored_and_pinned():
    sums = {}
    for line in (STATIC / "vendor" / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(None, 1)
        sums[name.strip()] = digest
    data = (STATIC / "vendor" / "addon-web-links.js").read_bytes()
    assert sums["addon-web-links.js"] == hashlib.sha256(data).hexdigest()
    assert "@xterm/addon-web-links 0.12.0" in (ROOT / "NOTICE").read_text()


def test_the_page_loads_only_own_scripts_in_order():
    scripts = re.findall(r'<script src="([^"]+)"', TERM_HTML)
    assert scripts == [
        "/static/vendor/xterm.js",
        "/static/vendor/addon-fit.js",
        "/static/vendor/addon-web-links.js",
        "/static/term.js",
    ]
    assert "<script>" not in TERM_HTML and "onclick=" not in TERM_HTML  # CSP: script-src 'self'
    main = (ROOT / "control" / "app" / "main.py").read_text()
    assert "default-src 'none'; script-src 'self';" in main


def test_a_link_is_never_opened_without_a_tap_on_the_confirm_bar():
    # the add-on's handler only asks; its default handler (which opens the page at once) is not used
    assert "new WebLinksAddon.WebLinksAddon((_ev, uri) => askLink(uri))" in TERM_JS
    assert TERM_JS.count("window.open(") == 1
    assert 'window.open(u.href, "_blank", "noopener,noreferrer")' in TERM_JS
    assert re.search(
        r'\$\("link-open"\)\.addEventListener\("click", \(\) => \{\s*const u = parseHttp\(pendingUrl\);', TERM_JS
    )
    # only http(s), and the host is shown before the tap
    assert 'u.protocol === "http:" || u.protocol === "https:"' in TERM_JS
    assert "`Open ${u.host}?`" in TERM_JS and "textContent" in TERM_JS
    assert "innerHTML" not in TERM_JS
    # OSC 8 links stay inert
    assert "linkHandler: { activate: () => {}, allowNonHttpProtocols: false }" in TERM_JS


def test_paste_goes_through_term_paste_and_is_capped():
    assert "term.paste(text)" in TERM_JS
    assert "const MAX_PASTE = 64 * 1024" in TERM_JS
    assert TERM_JS.count("> MAX_PASTE") == 2  # the clipboard path and the text field
    assert "navigator.clipboard.readText()" in TERM_JS
    # a refused clipboard opens the text field
    assert "openField(" in TERM_JS and 'id="pastefield"' in TERM_HTML


def test_the_input_path_and_idle_logic_are_untouched():
    assert 'term.onData((d) => sendBytes("0", enc.encode(d)))' in TERM_JS
    assert "e.isTrusted" in TERM_JS and '"paste"' in TERM_JS and "Date.now() - counted < 60000" in TERM_JS


def test_the_toolbar_has_labelled_buttons_and_is_for_touch_screens():
    for ident, label in (
        ("tool-paste", "Paste text"),
        ("tool-copylink", "Copy link"),
        ("tool-copysel", "Copy selection"),
        ("paste-send", "Send text"),
        ("link-open", "Open link"),
        ("link-copy", "Copy link"),
    ):
        assert re.search(rf'<button type="button" id="{ident}"[^>]*>{label}</button>', TERM_HTML), ident
    assert 'role="toolbar" aria-label="Console tools"' in TERM_HTML
    assert 'for="pastefield"' in TERM_HTML
    assert "@media (pointer: coarse), (max-width: 700px) { .tools { display: flex; } }" in TERM_CSS
    assert "min-height: 44px" in TERM_CSS
