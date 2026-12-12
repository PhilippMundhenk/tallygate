"""The mechanical rules of the UX concept (docs/ux-concept.md), checked on the static files of the control UI.

The UI is plain HTML and strings of HTML built in JavaScript, so these are text checks: they catch the patterns
the concept bans (emoji as icons, controls inside help, buttons with a selected state, vague labels and link
texts, more than one page title). What needs judgement (one primary button per card, the right verb) is in the
concept and in review."""

import re
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[2] / "control" / "app" / "static"
PAGES = sorted(STATIC.glob("*.html"))
SCRIPTS = sorted(STATIC.glob("*.js"))  # vendor/ is third-party code and not ours to style
SOURCES = PAGES + SCRIPTS
INDEX = (STATIC / "index.html").read_text(encoding="utf-8")

# Symbols the concept allows: ✓ ✕ inside status text, and the typographic marks of the help and controls disclosures.
ALLOWED_SYMBOLS = set("✓✕…·—→▸▾ⓘ")
EMOJI_RANGES = (
    (0x1F000, 0x1FAFF),  # pictographs, emoticons, transport, supplemental symbols
    (0x2600, 0x27BF),  # miscellaneous symbols and dingbats: warning sign, heavy check and cross marks, ...
    (0x2B00, 0x2BFF),  # stars and decorated arrows
    (0x2300, 0x23FF),  # clocks, hourglass, keyboard symbols
    (0xFE0F, 0xFE0F),  # the emoji presentation selector
    (0x20E3, 0x20E3),  # keycap
)
CONTROL = re.compile(r"<(input|select|textarea|button)\b", re.I)
DETAILS = re.compile(r"<details\b[^>]*>|</details>", re.I)


def source_id(path):
    return path.name


def is_emoji(ch):
    return ch not in ALLOWED_SYMBOLS and any(lo <= ord(ch) <= hi for lo, hi in EMOJI_RANGES)


def details_blocks(text):
    """Every <details ...> element in `text` as (opening tag, inner text), nested ones included."""
    stack, out = [], []
    for m in DETAILS.finditer(text):
        if m.group(0).startswith("</"):
            if stack:
                tag, start = stack.pop()
                out.append((tag, text[start : m.start()]))
        else:
            stack.append((m.group(0), m.end()))
    assert not stack, f"unclosed <details>: {stack[0][0]}"
    return out


def has_class(tag, name):
    m = re.search(r'class="([^"]*)"', tag)
    return bool(m) and name in m.group(1).split()


@pytest.mark.parametrize("path", SOURCES, ids=source_id)
def test_no_emoji_as_icons_or_status_markers(path):
    found = sorted({ch for ch in path.read_text(encoding="utf-8") if is_emoji(ch)})
    assert not found, f"{path.name}: use words, the status dot or ✓ ✕ ! instead of {' '.join(found)}"


def test_the_emoji_check_knows_what_it_bans():
    assert all(is_emoji(ch) for ch in "🔑🔒🎉📁⚠✔✖☰⬑⏰")
    assert not any(is_emoji(ch) for ch in "✓✕!…·—→▸▾ⓘ–×“”")


@pytest.mark.parametrize("path", SOURCES, ids=source_id)
def test_help_disclosures_contain_text_only(path):
    """Help never contains controls: those go into <details class="more"> or a <details class="card"> panel."""
    for tag, inner in details_blocks(path.read_text(encoding="utf-8")):
        if has_class(tag, "help"):
            m = CONTROL.search(inner)
            assert not m, f"{path.name}: {tag} contains <{m.group(1)}"


@pytest.mark.parametrize("path", SOURCES, ids=source_id)
def test_every_disclosure_is_help_controls_or_a_content_panel(path):
    for tag, _ in details_blocks(path.read_text(encoding="utf-8")):
        assert any(has_class(tag, c) for c in ("help", "more", "card")), f"{path.name}: {tag}"


def test_a_help_disclosure_ends_with_its_docs_link():
    """A docs link inside help is the last line: nothing but closing tags follows it."""
    for path in SOURCES:
        for tag, inner in details_blocks(path.read_text(encoding="utf-8")):
            if has_class(tag, "help") and "<a " in inner:
                rest = inner[inner.rindex("</a>") + 4 :]
                assert not re.sub(r"</\w+>|\$\{[^}]*\}|[\s`;]", "", rest), f"{path.name}: {tag} text after its link"


def test_no_button_shows_a_selected_state():
    assert "aria-pressed" not in INDEX
    for path in SCRIPTS + sorted(STATIC.glob("*.css")):
        assert "aria-pressed" not in path.read_text(encoding="utf-8"), path.name


@pytest.mark.parametrize("path", SOURCES, ids=source_id)
def test_no_vague_button_labels(path):
    text = path.read_text(encoding="utf-8")
    banned = r"(OK|Ok|Okay|Store|Submit|Go|Click here)"
    for pattern in (rf"<button\b[^>]*>\s*{banned}\s*</button>", rf'textContent\s*=\s*["\'`]{banned}["\'`]'):
        m = re.search(pattern, text)
        assert not m, f"{path.name}: a button label is verb + noun, not {m.group(0)!r}"


@pytest.mark.parametrize("path", SOURCES, ids=source_id)
def test_button_labels_in_markup_are_sentence_case(path):
    for m in re.finditer(r"<button\b[^>]*>([^<$]+)</button>", path.read_text(encoding="utf-8")):
        label = m.group(1).strip()
        if not label or not label[0].isalpha():
            continue
        assert label[0].isupper(), f"{path.name}: {label!r} starts in lower case"
        assert not re.search(r"[.!]$", label), f"{path.name}: {label!r} ends with punctuation"
        words = label.split()[1:]
        titled = [
            w for w in words if w[0].isupper() and w not in ("Remote", "Control", "CSV", "JSON", "GitHub", "Setup")
        ]
        assert not titled, f"{path.name}: {label!r} is not sentence case"


@pytest.mark.parametrize("path", SOURCES, ids=source_id)
def test_no_bare_link_texts(path):
    m = re.search(r">\s*(here|how|more|click here|this|link)\s*</a>", path.read_text(encoding="utf-8"), re.I)
    assert not m, f"{path.name}: a link text says where it leads, not {m.group(0)!r}"


def test_docs_links_live_in_help_not_on_the_surface():
    """A link to the documentation is the last line of a help disclosure, never inline in a hint."""
    for path in SOURCES:
        text = path.read_text(encoding="utf-8")
        in_help = "".join(inner for tag, inner in details_blocks(text) if has_class(tag, "help"))
        for m in re.finditer(r'href="(https://github\.com/PhilippMundhenk/tallygate/blob/[^"]*)"', text):
            assert m.group(1) in in_help, f"{path.name}: docs link outside help: {m.group(1)}"
    for m in re.finditer(r'<p class="hint"[^>]*>(.*?)</p>', INDEX, re.S):
        assert "<a " not in m.group(1), f"hint with a link: {m.group(1)[:60]}"


def test_each_tab_has_exactly_one_page_title():
    tabs = re.findall(r'<section id="(tab-[a-z]+)"[^>]*>(.*?)</section>', INDEX, re.S)
    menu = re.findall(r'<button data-tab="([a-z]+)"', INDEX)
    assert {name for name, _ in tabs} == {f"tab-{t}" for t in menu} and len(tabs) == 10
    for name, body in tabs:
        assert len(re.findall(r"<h2\b", body)) == 1, f"{name}: one <h2> page title per tab"
        assert re.search(r"<h2\b", body).start() < 20, f"{name}: the title comes first"
        assert not re.search(r"<h1\b", body), name
    # sections built in JavaScript are sections of a tab: h3 and below
    for path in SCRIPTS:
        assert not re.search(r"<h[12]\b", path.read_text(encoding="utf-8")), f"{path.name}: use h3/h4 inside a tab"


def test_no_card_is_written_inside_a_card():
    """Static markup only: a .card element never contains another .card."""
    depth_at_card = []
    depth = 0
    for m in re.finditer(r"<(div|details|section)\b([^>]*)>|</(div|details|section)>", INDEX):
        if m.group(3):
            depth -= 1
            if depth_at_card and depth_at_card[-1] == depth:
                depth_at_card.pop()
            continue
        cls = re.search(r'class="([^"]*)"', m.group(2))
        if cls and "card" in cls.group(1).split():
            assert not depth_at_card, f"card inside a card: {m.group(0)}"
            depth_at_card.append(depth)
        depth += 1
    assert depth == 0


def test_the_stylesheet_has_the_shared_vocabulary():
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    for rule in ("button.ghost{", "button.secondary{", "button.danger{", ".status{", ".status::before{", ".alert{"):
        assert rule in css, rule
    for state in ("ok", "warn", "bad", "off"):
        assert f".status.{state}{{" in css, state
    assert "details.help" in css and "details.more" in css
    # type scale 20/15/13/12 px, in every stylesheet of the UI
    for path in sorted(STATIC.glob("*.css")):
        if path.name == "term.css":
            continue  # the console page: a terminal, not a page of the UI
        sizes = set(re.findall(r"font-size:([\d.]+px)", path.read_text(encoding="utf-8")))
        assert sizes <= {"20px", "15px", "13px", "12px"}, f"{path.name}: {sorted(sizes)}"
    assert "min-height:32px" in css and "outline:2px solid" in css  # control height and the focus ring


def test_the_service_worker_shows_the_buttons_the_server_sends():
    """Notification buttons are configured on the server (#212). The worker knows no action by name: it shows
    the first ones the device has room for and reports the server's text after a tap."""
    sw = (STATIC / "sw.js").read_text(encoding="utf-8")
    assert "Notification.maxActions" in sw and ".slice(0, max)" in sw and ".slice(0, 2)" not in sw
    assert not re.search(r'"(once|hour|always|domain|deny|deny_always|approve|read)"', sw)
    assert "data.message" in sw
    assert "body: JSON.stringify({ token })" in sw  # the token alone says what to decide
    # the Setup tab has the setting, with help in the usual place; the phone help names the buttons in use
    assert '<form id="notifyActions"' in INDEX and "Which buttons does a notification show?" in INDEX
    assert 'class="notify-actions-text"' in (STATIC / "push.js").read_text(encoding="utf-8")
    wizard = (STATIC / "wizard.js").read_text(encoding="utf-8")
    assert '"/api/notify/actions"' in wizard and "confirmClick(save" in wizard


def test_the_no_connection_hint_is_a_status_set_as_text():
    """#218: on Overview and the Log tab, announced as a status, and built from numbers with textContent (the
    state is read-only and has no names, but nothing from the gateway is ever put into the page as HTML)."""
    js = (STATIC / "connectivity.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "textContent" in js
    assert "not a policy decision" in js and "/static/connectivity.js" in INDEX
    for banner in ("netBanner", "netBannerLog"):
        assert re.search(rf'<p id="{banner}" class="alert warn hidden" role="status">', INDEX)
    assert INDEX.index('id="netBanner"') < INDEX.index('id="tab-log"') < INDEX.index('id="netBannerLog"')


def test_the_grant_editor_asks_for_a_login_by_kind_and_never_for_a_secret_name():
    """#281: the editor offers None / Basic auth / Bearer token / Other header per target and the fields of the
    choice. Text-level checks of the script and the markup; the form is not run in a browser here."""
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    start, end = js.index("/* ---------------- login of a grant target"), js.index("function closeGrantEditor")
    block = js[start:end]
    for label in ('none: "None"', "Basic auth (user name and password)", "Bearer token", "Other header"):
        assert label in block, label
    # every value field is a password field that the browser neither fills in nor offers to remember
    for cls in ("l-pass", "l-token", "l-hvalue"):
        assert f'<input class="{cls}" type="password" autocomplete="new-password">' in block, cls
    assert len(re.findall(r'type="password"', block)) == 3
    for cls in ("l-user", "l-hname"):
        assert re.search(rf'<input class="{cls}"[^>]*autocomplete="off"', block), cls
    # a saved login is shown by its kind, with Replace and Remove; its value is nowhere to show
    for text in ('"password saved"', '"token saved"', '"value saved"', "Replace login", "Remove login", "Keep login"):
        assert text in block, text
    assert "basic auth as ${l.username}" in block and "(plain HTTP, unencrypted)" in block
    # plain HTTP: an explicit confirmation with the reason, and only for an address on the own network
    assert "Send the login unencrypted over plain HTTP" in block
    assert "Anyone on the network path can read a login that is sent over HTTP" in block
    assert "is not an address on your own network" in block and "function localAddress(v)" in block
    # a changed target: said before saving that the login goes
    assert "It is removed when you save: enter it again for this destination" in block
    # no secret names, no templates, no encoding in the browser, nothing kept in the browser
    for banned in ("btoa(", "b64", "localStorage", "sessionStorage", "/secrets", "inject", "${name}"):
        assert banned not in block, banned
    assert "btoa(" not in js
    # saving: logins are checked before the grant is saved, then sent to the one login route, by target
    save = js[js.index('$("#geSave").onclick') : js.index("async function loadSecrets")]
    assert save.index("rows.map(loginChange)") < save.index("/destinations/grant/${encodeURIComponent(name)}`, body")
    assert "/destinations/grant/${encodeURIComponent(name)}/login`, { target, login }" in save
    assert "closeGrantEditor()" in save and '$("#geLogins").innerHTML = ""' in js  # what was typed is dropped
    # the grant card and the approval card say how each target logs in
    assert "loginText(t.login)" in js[js.index("function grantTargets") : js.index("function renderGrantRequests")]
    # markup: the Login section sits with the simple form, above Advanced; help in the usual place
    assert INDEX.index('id="geSimple"') < INDEX.index('<div id="geLogins">') < INDEX.index('<details id="geAdvanced"')
    assert '<p id="loginsError" class="alert bad hidden" role="alert">' in INDEX
    assert "How does a login work, and where is it kept?" in INDEX and "docs/grants.md#logins-in-the-ui" in INDEX
    assert "Secrets for grants from the config file" in INDEX
    assert "a UI session must not be able to send stored secrets" not in INDEX  # the old "config file only" hint
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    assert ".login-row{" in css


def test_the_secrets_form_says_why_nothing_was_saved_and_how_to_replace_a_value():
    """#278: a click on *Save secret* that silently does nothing looks like a secret that cannot be set."""
    app = (STATIC / "app.js").read_text()
    save = app[app.index('$("#secSave").onclick') :]
    save = save[: save.index("});") + 3]
    assert "if (!name || !value) return;" not in save  # the silent no-op
    for message in ("Enter the name of the secret", "lower-case letters, digits and _", "Enter the value for"):
        assert message in save
    assert save.index("throw new Error") < save.index('gw("PUT"')  # checked before anything is sent
    assert "value saved" in app and "Replace value" in app and "function secretForm(name)" in app
    assert "Set ${m}" in app  # from a grant's missing secret straight to the form
    html = (STATIC / "index.html").read_text()
    assert "Saving under an existing name replaces the value" in html and 'id="secNameHint"' in html


def test_a_raw_tcp_target_has_no_login_row_and_a_tcp_only_grant_no_login_section():
    """#285: a disabled "Login: None" with "no login can be added" under a tcp target read as a broken setting."""
    app = (STATIC / "app.js").read_text()
    sync = app[app.index("function syncLogin(row)") : app.index("function loginChange(row)")]
    assert 'el.classList.toggle("hidden", tcp && !saved)' in sync  # not listed, unless a saved login is lost
    assert '$(".l-form", el).classList.toggle("hidden", keep || tcp)' in sync  # and never a choice
    assert "no login can be added" not in app
    assert '$$(".ge-login-part").forEach((e) => e.classList.toggle("hidden", !any))' in sync
    html = (STATIC / "index.html").read_text()
    assert html.count("ge-login-part") == 3  # the heading, the hint and the help of the Login section


def test_the_claude_login_end_is_shown_in_overview_and_setup():
    """#289: the end date from the agent status, in the words of the issue; only the known states count."""
    wizard = (STATIC / "wizard.js").read_text(encoding="utf-8")
    overview = (STATIC / "overview.js").read_text(encoding="utf-8")
    assert '["ending", "expired"].includes(s.claude_login_state)' in wizard  # an unknown word is treated as ok
    assert "Claude login ends on ${esc(lg.day)}" in wizard and "Claude login has ended" in wizard
    assert "Claude login ends on ${esc(lg.day)}" in overview and "Claude login has ended: log in again" in overview
    # the button goes to Setup -> Log in to Claude and starts the existing login flow
    assert "data-ov-login" in overview and 'gotoStep("st-claude")' in overview and '$("#clStart")' in overview
    assert INDEX.index("/static/wizard.js") < INDEX.index("/static/overview.js")  # claudeLogin() is defined first
    assert "ovSt(" in overview and "Log in again" in overview
