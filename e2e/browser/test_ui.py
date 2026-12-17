"""Playwright tests of the Ilekun operator UI.

Run through run.sh, which starts Ilekun behind an identity-injecting proxy,
an open HTTP fixture server, and Nebartva-aware fixtures that answer 401
without an attestation: docs lists to Ilekun's discovery identity
ilekun.gateway, locker needs a grant to list (403), and sealed refuses the
identity (401). The tests run in file order against one Ilekun
instance and drive the UI the way an operator does: real clicks, real form
submissions, real JavaScript. Token clients are played by a small MCP client
that talks to /mcp, so health, tool listings and activity come from real
traffic. Every test fails on a console error, an uncaught exception, a CSP
violation or a 4xx/5xx response that the test didn't expect.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

import pytest
from playwright.sync_api import Page, expect, sync_playwright

BASE = os.environ["BASE_URL"]
FIXTURE = os.environ["FIXTURE_STDIO"]
MCP_URL = os.environ["MCP_URL"]
WEB_URL = os.environ["WEB_URL"]
DOCS_URL = os.environ["DOCS_URL"]
DOWN_URL = os.environ["DOWN_URL"]
LOCKER_URL = os.environ["LOCKER_URL"]
SEALED_URL = os.environ["SEALED_URL"]
SHOTS = os.environ.get("SCREENSHOT_DIR", "/tmp")
PAGES = ["/servers", "/principals", "/assignments", "/activity", "/status"]
HEALTH = {"down": 0, "needs grant": 1, "checking": 2, "reachable": 3, "healthy": 4, "not checked": 5}
GATEWAY = "ilekun.gateway"
AMBER, BLUE, GREEN, RED = "rgb(180, 83, 9)", "rgb(29, 78, 216)", "rgb(21, 128, 61)", "rgb(185, 28, 28)"

# State shared between the tests, which run in order.
S = {}


class Watch:
    def __init__(self):
        self.problems = []
        self.allowed_status = set()

    def attach(self, page):
        page.on("console", self._console)
        page.on("pageerror", lambda e: self.problems.append(f"pageerror: {e}"))
        page.on("response", self._response)
        page.on("dialog", lambda d: d.accept())

    def _console(self, m):
        # Failed responses are judged by _response, which knows which
        # statuses a test expects; Chrome also logs each one as an error.
        if m.type == "error" and not m.text.startswith("Failed to load resource"):
            self.problems.append(f"console: {m.text}")

    def _response(self, r):
        if r.status >= 400 and r.status not in self.allowed_status:
            self.problems.append(f"HTTP {r.status} {r.request.method} {r.url}")

    def check(self):
        problems, self.problems = self.problems, []
        assert not problems, "\n".join(problems)


@pytest.fixture(scope="module")
def ctx():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 900})
        context.grant_permissions(["clipboard-read", "clipboard-write"], origin=BASE)
        page = context.new_page()
        watch = Watch()
        watch.attach(page)
        yield page, watch, browser
        browser.close()


@pytest.fixture
def page(ctx):
    page, watch, _ = ctx
    yield page
    watch.check()


def other_context(ctx, **options):
    _, _, browser = ctx
    context = browser.new_context(**options)
    page = context.new_page()
    watch = Watch()
    watch.attach(page)
    return context, page, watch


def shot(page: Page, name: str):
    page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)


def flash_ok(page: Page, text: str):
    expect(page.locator(".flash.ok")).to_contain_text(text)
    expect(page.locator(".flash.err")).to_have_count(0)


def open_tools(page: Page):
    """Expands the server page's Tools panel, which starts collapsed."""
    details = page.locator("#tools details.tools-details")
    if details.get_attribute("open") is None:
        page.locator("#tools summary").click()
    expect(details).to_have_attribute("open", "")


def row(page: Page, alias: str):
    return page.locator(f'tbody tr[data-alias="{alias}"]')


def health_of(page: Page, alias: str) -> str:
    return row(page, alias).locator('td[data-label="Health"] .pill').inner_text().strip()


def aliases(page: Page):
    return page.locator("tbody tr[data-alias]").evaluate_all("rs => rs.map(r => r.dataset.alias)")


def wait_health(page: Page, want: dict, timeout=60):
    """Reloads the server list until every alias shows its wanted state."""
    deadline = time.time() + timeout
    while True:
        page.goto(BASE + "/servers")
        got = {alias: health_of(page, alias) for alias in want}
        if got == want:
            return
        assert time.time() < deadline, f"health {got}, want {want}"
        time.sleep(0.5)


class MCP:
    """A minimal 2025-11-25 Streamable HTTP client for a token principal,
    on /mcp or, with profile, on /mcp/p/<profile>."""

    def __init__(self, token, profile=None):
        self.token, self.sid, self.n = token, None, 0
        self.url = MCP_URL + (f"/p/{profile}" if profile else "")
        self.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "playwright", "version": "1"}})
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _post(self, msg):
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if self.sid:
            headers.update({"Mcp-Session-Id": self.sid, "MCP-Protocol-Version": "2025-11-25"})
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=60) as resp:
            self.sid = resp.headers.get("Mcp-Session-Id") or self.sid
            body = resp.read().decode()
            ctype = resp.headers.get("Content-Type", "")
        if not body.strip():
            return None
        if ctype.startswith("text/event-stream"):
            msgs = [json.loads(line[5:]) for line in body.splitlines() if line.startswith("data:") and line[5:].strip()]
            return next(m for m in msgs if m.get("id") == msg.get("id"))
        return json.loads(body)

    def request(self, method, params=None):
        self.n += 1
        return self._post({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}})

    def call(self, name, arguments=None):
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})


def add_server(page: Page, alias, name, kind="open", transport="http", url="", service="", command="",
               credentials="", enabled=True):
    page.goto(BASE + "/servers/_new")
    page.get_by_label("Alias").fill(alias)
    page.get_by_label("Display name").fill(name)
    page.get_by_label("Public catalog description").fill("Browser test MCP fixture.")
    page.locator(f'label.choice:has(input[value="{kind}"])').click()
    if kind != "nebartva":
        page.locator(f'.seg label:has(input[name="transport"][value="{transport}"])').click()
    if url:
        page.get_by_label("URL", exact=True).fill(url)
    if service:
        page.get_by_label("Nebartva service ID").fill(service)
    if command:
        page.get_by_label("Command", exact=True).fill(command)
    if credentials:
        page.get_by_label("Declared credentials").fill(credentials)
    if not enabled:
        page.get_by_label("Enabled").uncheck()
    page.get_by_role("button", name="Add server").click()
    expect(page).to_have_url(re.compile(rf"/servers/{alias}\?done=created$"))
    flash_ok(page, "Created.")


def test_every_page_renders(page: Page):
    page.goto(BASE + "/")
    expect(page).to_have_url(BASE + "/servers")
    expect(page.locator(".empty")).to_contain_text("No servers installed yet")
    for path in PAGES:
        page.goto(BASE + path)
        expect(page.locator("h1")).to_be_visible()
        expect(page.locator(".who")).to_have_text("Browser Operator")
    nav = page.get_by_role("navigation", name="Main")
    expect(nav.get_by_role("link")).to_have_text(["Servers", "Principals", "Assignments", "Activity", "Status"])
    # The credentials page is gone; its old URL lands on the server list.
    page.goto(BASE + "/credentials")
    expect(page).to_have_url(BASE + "/servers")
    page.goto(BASE + "/activity")
    expect(page.locator(".empty")).to_contain_text("No calls yet")


def test_definition_form_shows_only_relevant_fields(page: Page, ctx):
    page.goto(BASE + "/servers/_new")
    url, service = page.get_by_label("URL", exact=True), page.get_by_label("Nebartva service ID")
    command, env = page.get_by_label("Command", exact=True), page.get_by_label("Environment")
    creds, transport = page.get_by_label("Declared credentials"), page.locator(".seg")
    isolation = page.get_by_label("Connections")
    expect(page.get_by_role("group", name="Protocol generation")).to_be_visible()

    # Default: open over HTTP.
    expect(page.locator('input[name="kind"][value="open"]')).to_be_checked()
    for el in (url, creds, transport, isolation):
        expect(el).to_be_visible()
    for el in (service, command, env):
        expect(el).to_be_hidden()
    expect(page.get_by_text("name=Header-Name")).to_be_visible()

    # Nebartva: URL and service ID, no transport choice, no credentials.
    # Connections stays: per_profile is the Nebartva-only mode.
    page.locator("label.choice", has_text="Nebartva-authorized").click()
    for el in (url, service, isolation):
        expect(el).to_be_visible()
    for el in (creds, transport, command, env):
        expect(el).to_be_hidden()
    expect(page.locator(".note")).to_contain_text("reached over HTTP")

    # Granted over stdio: command, environment, credentials as env vars.
    page.locator("label.choice", has_text="Token, with grants").click()
    page.locator(".seg label", has_text="stdio").click()
    for el in (command, env, creds, transport, isolation):
        expect(el).to_be_visible()
    for el in (url, service):
        expect(el).to_be_hidden()
    expect(page.get_by_text("name=ENV_VAR")).to_be_visible()
    expect(page.get_by_text("name=Header-Name")).to_be_hidden()

    # Choosing Nebartva again switches the transport back to HTTP.
    page.locator("label.choice", has_text="Nebartva-authorized").click()
    expect(page.locator('input[name="transport"][value="http"]')).to_be_checked()
    expect(url).to_be_visible()

    # The fields switch without JavaScript too.
    context, nojs, watch = other_context(ctx, java_script_enabled=False)
    nojs.goto(BASE + "/servers/_new")
    nojs.locator("label.choice", has_text="Nebartva-authorized").click()
    expect(nojs.get_by_label("Nebartva service ID")).to_be_visible()
    expect(nojs.get_by_label("Declared credentials")).to_be_hidden()
    expect(nojs.get_by_label("Connections")).to_be_visible()
    context.close()
    watch.check()


def test_add_stdio_server_lists_its_tools(page: Page):
    add_server(page, "fx", "Fixture over stdio", transport="stdio", command=FIXTURE + "\n-era\nlegacy",
               credentials="secret=FIXTURE_SECRET")
    page.get_by_role("button", name="Check now").click()
    flash_ok(page, "Checked.")
    expect(page.locator("#health .health-line .pill")).to_have_text("healthy")
    expect(page.locator("#health")).to_contain_text("Connected")
    open_tools(page)
    expect(page.locator("#tools .tool-name", has_text=re.compile(r"^echo$"))).to_be_visible()
    expect(page.locator("#tools .panel-head")).to_contain_text("by Ilekun")
    expect(page.locator("#credentials")).to_contain_text("FIXTURE_SECRET")
    expect(page.locator("#credentials .pill")).to_have_text("not set")


def test_add_servers_of_each_kind(page: Page):
    add_server(page, "web", "Web fixture over HTTP", url=WEB_URL)
    add_server(page, "remote", "Remote API", kind="granted", url="https://remote.invalid/mcp",
               credentials="token=Authorization")
    add_server(page, "docs", "Docs knowledge base", kind="nebartva", url=DOCS_URL, service="docs")
    add_server(page, "kanban", "Kanban tasks", kind="nebartva", url=DOWN_URL, service="kanban")
    add_server(page, "locker", "Locker files", kind="nebartva", url=LOCKER_URL, service="locker")
    add_server(page, "sealed", "Sealed archive", kind="nebartva", url=SEALED_URL, service="sealed")
    add_server(page, "ghost", "Retired search", url=DOWN_URL)
    add_server(page, "old", "Old stdio tool", transport="stdio", command=FIXTURE, enabled=False)
    page.goto(BASE + "/servers")
    expect(page.locator("tbody tr")).to_have_count(9)
    for alias, kind in [("fx", "open"), ("web", "open"), ("remote", "granted"), ("docs", "nebartva"), ("kanban", "nebartva"),
                        ("locker", "nebartva"), ("sealed", "nebartva")]:
        expect(row(page, alias).locator(".kind")).to_have_text(kind)
        expect(row(page, alias).locator(".kind")).to_have_class(f"kind kind-{kind}")


def test_health_reflects_reality(page: Page):
    wait_health(page, {"fx": "healthy", "web": "healthy", "docs": "healthy", "kanban": "down", "locker": "needs grant",
                       "sealed": "reachable", "ghost": "down", "remote": "down", "old": "not checked"})
    assert "unknown" not in page.locator("tbody").inner_text().lower()
    for cell in page.locator('td[data-label="Health"]').all():
        expect(cell).to_have_text(cell.locator(".pill").inner_text())
    page.screenshot(path=f"{SHOTS}/servers-health-pills.png", full_page=True)
    for alias in ("web", "docs"):
        expect(row(page, alias).locator('td[data-label="Tools"]')).to_have_text(re.compile(r"^\d+$"))
    for alias in ("locker", "sealed"):
        expect(row(page, alias).locator('td[data-label="Tools"]')).to_have_text("—")
    expect(row(page, "old").locator('td[data-label="Last checked"]')).to_have_text("never checked")
    expect(page.locator(".tally")).to_contain_text("3 healthy")
    expect(page.locator(".tally")).to_contain_text("1 need a grant to list")
    expect(page.locator(".tally")).to_contain_text("1 reachable")
    expect(page.locator(".tally")).to_contain_text("3 down")
    # Health pills are solid, saturated fills; never a pastel tint.
    for alias, rgb in [("fx", GREEN), ("docs", GREEN), ("locker", AMBER), ("sealed", BLUE), ("kanban", RED)]:
        pill = row(page, alias).locator('td[data-label="Health"] .pill')
        assert pill.evaluate("e => getComputedStyle(e).backgroundColor") == rgb
        assert pill.evaluate("e => getComputedStyle(e).color") == "rgb(255, 255, 255)"
    # A down server's page says why, and a check runs on demand.
    page.goto(BASE + "/servers/ghost")
    expect(page.locator("#health .error-text")).to_contain_text("connection refused")
    page.get_by_role("button", name="Check now").click()
    flash_ok(page, "Checked.")
    expect(page.locator("#health .health-line .pill")).to_have_text("down")


def test_servers_table_sorts(page: Page, ctx):
    page.goto(BASE + "/servers")
    names = ["docs", "fx", "ghost", "kanban", "locker", "old", "remote", "sealed", "web"]
    assert aliases(page) == names
    server = page.locator("thead th", has_text="Server")
    expect(server).to_have_attribute("aria-sort", "ascending")
    server.get_by_role("link").click()
    expect(server).to_have_attribute("aria-sort", "descending")
    assert aliases(page) == names[::-1]
    expect(page).to_have_url(re.compile(r"sort=server&dir=desc"))

    health = page.locator("thead th", has_text="Health")
    health.get_by_role("link").click()
    expect(health).to_have_attribute("aria-sort", "ascending")
    expect(server).not_to_have_attribute("aria-sort", re.compile(".+"))
    ranks = [HEALTH[health_of(page, a)] for a in aliases(page)]
    assert ranks == sorted(ranks), ranks
    assert aliases(page)[:4] == ["ghost", "kanban", "remote", "locker"]
    health.get_by_role("link").click()
    expect(health).to_have_attribute("aria-sort", "descending")
    assert aliases(page)[0] == "old"

    # Keyboard: Tab to a header and press Enter.
    kind = page.locator("thead th", has_text="Authorization")
    kind.get_by_role("link").focus()
    page.keyboard.press("Enter")
    expect(kind).to_have_attribute("aria-sort", "ascending")
    kinds = [row(page, a).locator(".kind").inner_text() for a in aliases(page)]
    assert kinds == sorted(kinds), kinds
    tools = page.locator("thead th", has_text="Tools")
    tools.get_by_role("link").click()
    tools.get_by_role("link").click()
    expect(tools).to_have_attribute("aria-sort", "descending")
    assert aliases(page)[0] in ("fx", "web", "docs")

    # The URL keeps the order across a reload, rendered by the server.
    page.reload()
    expect(tools).to_have_attribute("aria-sort", "descending")
    assert aliases(page)[0] in ("fx", "web", "docs")

    # Without JavaScript the header links sort on the server.
    context, nojs, watch = other_context(ctx, java_script_enabled=False)
    nojs.goto(BASE + "/servers")
    nojs.locator("thead th", has_text="Transport").get_by_role("link").click()
    expect(nojs).to_have_url(re.compile(r"sort=transport&dir=asc"))
    expect(nojs.locator("thead th", has_text="Transport")).to_have_attribute("aria-sort", "ascending")
    transports = nojs.locator('tbody td[data-label="Transport"]').all_inner_texts()
    assert transports == sorted(transports), transports
    nojs.locator("thead th", has_text="Server").get_by_role("link").click()
    expect(nojs).to_have_url(re.compile(r"sort=server&dir=asc"))
    assert aliases(nojs) == names
    context.close()
    watch.check()
    page.goto(BASE + "/servers")


def test_no_credentials_section_when_none_declared(page: Page):
    for alias in ("web", "docs", "kanban", "locker", "ghost"):
        page.goto(BASE + "/servers/" + alias)
        expect(page.locator("h1")).to_have_text(alias)
        expect(page.locator("#credentials")).to_have_count(0)
    page.goto(BASE + "/servers/remote")
    expect(page.locator("#credentials")).to_be_visible()


def test_set_and_clear_credential_on_server_page(page: Page):
    page.goto(BASE + "/servers/remote")
    page.get_by_label("New value for token").fill("Bearer super-secret-value")
    page.locator("#credentials").get_by_role("button", name="Set").click()
    expect(page).to_have_url(re.compile(r"/servers/remote\?done=set#credentials$"))
    flash_ok(page, "Credential set.")
    expect(page.locator("#cred-token .pill")).to_have_text("set")
    expect(page.locator("#cred-token")).to_contain_text("changed just now")
    assert "super-secret-value" not in page.content()
    page.get_by_role("button", name="Clear token").click()
    flash_ok(page, "Credential cleared.")
    expect(page.locator("#cred-token .pill")).to_have_text("not set")
    page.get_by_label("New value for token").fill("Bearer super-secret-value")
    page.locator("#credentials").get_by_role("button", name="Set").click()
    for path in PAGES + ["/servers/remote", "/servers/_new"]:
        page.goto(BASE + path)
        assert "super-secret-value" not in page.content()


def test_create_principal_shows_token_once(page: Page):
    page.goto(BASE + "/principals")
    page.locator('form[action="/principals"] input[name="name"]').fill("claude-test")
    page.get_by_role("button", name="Create and show token").click()
    token = page.locator("#token").inner_text().strip()
    assert re.fullmatch(r"ilk_[A-Za-z0-9_-]{43}", token), token
    expect(page.locator("#snippet-claude")).to_contain_text(token)
    page.get_by_role("button", name="Copy", exact=True).click()
    assert page.evaluate("navigator.clipboard.readText()") == token
    shot(page, "token")
    S["token"] = token
    page.get_by_role("link", name="Done").click()
    expect(page.locator("main")).to_contain_text("ilekun.claude-test")
    assert token not in page.content()
    page.locator('form[action="/principals"] input[name="name"]').fill("team-laptop")
    page.get_by_role("button", name="Create and show token").click()
    page.get_by_role("link", name="Done").click()


def test_gateway_name_is_reserved(page: Page, ctx):
    page, watch, _ = ctx
    page.goto(BASE + "/principals")
    expect(page.locator('form[action="/principals"] .hint')).to_contain_text("gateway is reserved")
    watch.allowed_status.add(400)
    page.locator('form[action="/principals"] input[name="name"]').fill("gateway")
    page.get_by_role("button", name="Create and show token").click()
    expect(page.locator(".flash.err")).to_contain_text("reserved")
    expect(page.locator(".flash.err")).to_contain_text("ilekun.gateway is Ilekun's own discovery identity")
    shot(page, "principal-gateway-reserved")
    watch.allowed_status.discard(400)
    watch.check()
    page.goto(BASE + "/principals")
    assert GATEWAY not in page.locator("main").inner_text()

def test_agents_come_from_nebartva(page: Page):
    # Ilekun keeps no agent list: the agents are fake_nebartva.py's,
    # and there is no form to add one.
    page.goto(BASE + "/principals")
    expect(page.locator('form[action="/agents"]')).to_have_count(0)
    expect(page.get_by_role("button", name="Add agent")).to_have_count(0)
    for agent in ("hazel", "kappa", "agent-b"):
        expect(page.locator(f"tr#p-{agent}")).to_contain_text("enabled")
    expect(page.locator(".pk-agent")).to_have_count(3)
    expect(page.locator(".pk-token")).to_have_count(2)
    shot(page, "principals")


def test_assignment_matrix_has_servers_as_rows(page: Page):
    page.goto(BASE + "/assignments")
    heads = page.locator("table.matrix tbody th[scope=row] .dname").all_inner_texts()
    assert heads == ["nebartva", "access", "ilekun", "docs", "fx", "ghost", "kanban", "locker", "old", "remote", "sealed", "web"], heads
    names = page.locator("table.matrix tbody th[scope=row] .alias").all_inner_texts()
    assert names == ["Grant tools", "Temporary MCP access", "Management tools", "Docs knowledge base",
                     "Fixture over stdio", "Retired search", "Kanban tasks", "Locker files", "Old stdio tool",
                     "Remote API", "Sealed archive", "Web fixture over HTTP"], names
    cols = page.locator("table.matrix thead th.col .col-id").all_inner_texts()
    # Ilekun's discovery identity is no principal and can't be assigned.
    assert cols == ["agent-b", "hazel", "kappa", "ilekun.claude-test", "ilekun.team-laptop"], cols
    expect(page.locator('table.matrix thead th[data-kind="agent"]')).to_have_count(3)
    expect(page.locator('table.matrix thead th[data-kind="token"]')).to_have_count(2)
    # A header is the identity's name only, linking to its details.
    expect(page.locator("table.matrix thead th.col .pk-agent, table.matrix thead th.col .col-note")).to_have_count(0)
    link = page.locator('table.matrix thead th[data-principal="agent-b"] a.col-id')
    expect(link).to_have_attribute("href", "/principals#p-agent-b")
    expect(page.locator("table.matrix tbody tr.off")).to_have_count(1)


def test_assignment_table_fills_viewport_and_keeps_headers_visible(page: Page):
    try:
        for width, height in [(1280, 900), (390, 500)]:
            page.set_viewport_size({"width": width, "height": height})
            page.goto(BASE + "/assignments")
            expect(page.locator(".page-head .sub, .foot-note, footer")).to_have_count(0)
            wrap = page.locator(".matrix-wrap")
            bounds = wrap.bounding_box()
            padding = page.locator("main").evaluate("e => parseFloat(getComputedStyle(e).paddingBottom)")
            assert abs(bounds["y"] + bounds["height"] + padding - height) <= 1
            assert page.evaluate("document.documentElement.scrollHeight <= innerHeight")
            wrap.evaluate("e => { e.scrollTop = 200; e.scrollLeft = 200; }")
            expect(page.locator("table.matrix thead th").first).to_be_in_viewport()
            top = page.locator("table.matrix thead th").first.bounding_box()
            left = page.locator('table.matrix tbody th[scope="row"]').first.bounding_box()
            assert abs(top["y"] - bounds["y"]) <= 2
            assert abs(top["x"] - bounds["x"]) <= 2
            assert abs(left["x"] - bounds["x"]) <= 2
    finally:
        page.set_viewport_size({"width": 1280, "height": 900})


def locked_cells(page: Page, visible=False):
    return page.locator("table.matrix tbody tr[data-locked] td.cell" + (":visible" if visible else ""))


def test_nebartva_row_is_locked(page: Page, ctx):
    page.goto(BASE + "/assignments")
    locked = page.locator("table.matrix tbody tr[data-locked]")
    expect(locked).to_have_count(1)
    # The locked row comes first, before the ilekun built-in.
    expect(page.locator("table.matrix tbody tr").first).to_have_attribute("data-locked", "")
    expect(locked.locator("th .alias")).to_have_text("Grant tools")
    expect(locked.locator("th .dname")).to_have_text("nebartva")
    expect(locked.locator(".kind-built-in")).to_have_text("built-in")
    expect(locked.locator(".lock-tag")).to_have_text("always on")
    expect(locked.locator(".row-note")).to_have_text("Every agent, token principal and profile has it. It can't be unassigned.")
    # One ticked, locked cell per identity column, and nothing to click.
    columns = page.locator("table.matrix thead th.col").count()
    expect(locked_cells(page)).to_have_count(columns)
    expect(locked.locator("span.lock.on")).to_have_count(columns)
    expect(locked.locator("button, form, input, a")).to_have_count(0)
    for identity in ("agent-b", "hazel", "ilekun.claude-test", "ilekun.team-laptop"):
        cell = page.get_by_role("img", name=f"{identity} × nebartva: always on")
        expect(cell).to_be_visible()
        expect(cell).to_have_attribute("title", f"nebartva is always on for {identity} and can't be unassigned")
    expect(page.locator('table.matrix tbody tr[data-locked] td[data-principal="ilekun.gateway"]')).to_have_count(0)
    # Locked, not a toggle: neutral gray box, gray check, not-allowed cursor.
    cell = page.get_by_role("img", name="agent-b × nebartva: always on")
    style = cell.evaluate("""e => { const s = getComputedStyle(e), a = getComputedStyle(e, '::after');
        return [s.backgroundColor, s.borderTopStyle, s.cursor, a.borderLeftColor]; }""")
    assert style == ["rgb(244, 245, 246)", "dashed", "not-allowed", "rgb(75, 85, 99)"], style
    toggle = page.get_by_label("agent-b × ilekun")
    expect(toggle).to_have_attribute("aria-pressed", re.compile("true|false"))
    # Clicking a locked cell sends nothing and changes nothing.
    sent = []
    listener = lambda r: sent.append(r.url) if "/assignments" in r.url and r.method == "POST" else None
    page.on("request", listener)
    cell.click()
    page.get_by_role("img", name="ilekun.claude-test × nebartva: always on").click()
    page.wait_for_timeout(300)
    page.remove_listener("request", listener)
    assert sent == [], sent
    expect(cell).to_have_class("lock on")
    expect(page.locator(".foot-note")).to_have_count(0)
    expect(page.locator("footer")).to_have_count(0)
    shot(page, "assignments-locked-row")
    locked.screenshot(path=f"{SHOTS}/assignments-locked-row-closeup.png")

    # Posting a toggle for nebartva anyway is refused, by the live API and
    # by the form endpoint, and nothing changes.
    _, watch, _ = ctx
    watch.allowed_status.add(400)
    for assigned in (False, True):
        answer = page.evaluate(
            """async (assigned) => {
                const csrf = document.querySelector('meta[name="csrf-token"]').content;
                const r = await fetch('/api/assignments', {method: 'POST', credentials: 'same-origin',
                    headers: {'Content-Type': 'application/json', 'X-Ilekun-CSRF': csrf},
                    body: JSON.stringify({principal: 'agent-b', server: 'nebartva', assigned})});
                return [r.status, (await r.json()).error];
            }""", assigned)
        assert answer[0] == 400 and "can't be assigned or unassigned" in answer[1], answer
    page.evaluate("""() => {
        const csrf = document.querySelector('form[data-toggle] input[name="csrf"]').value;
        const f = document.createElement('form');
        f.method = 'post'; f.action = '/assignments';
        for (const [k, v] of [['csrf', csrf], ['principal', 'agent-b'], ['server', 'nebartva'], ['assign', '0']]) {
            const i = document.createElement('input'); i.type = 'hidden'; i.name = k; i.value = v; f.appendChild(i);
        }
        document.body.appendChild(f); f.submit();
    }""")
    expect(page.locator("main")).to_contain_text("always on for every agent, token principal and profile")
    watch.allowed_status.discard(400)
    watch.check()
    page.goto(BASE + "/assignments")
    expect(locked.locator("span.lock.on")).to_have_count(columns)

    # The identity filter hides locked cells with their columns.
    picker = page.locator("[data-picker]")
    picker.locator("summary").click()
    picker.locator('input[value="agent-b"]').check()
    expect(locked_cells(page, visible=True)).to_have_count(1)
    expect(page.locator('table.matrix tbody tr[data-locked] td[data-principal="agent-b"]')).to_be_visible()
    page.keyboard.press("Escape")
    page.get_by_role("link", name="Clear filter").click()
    picker.locator("summary").click()
    picker.locator('input[data-kind="token"]').first.check()
    page.keyboard.press("Escape")
    expect(locked_cells(page, visible=True)).to_have_count(1)
    page.get_by_role("link", name="Clear filter").click()
    expect(locked_cells(page, visible=True)).to_have_count(columns)

    # Without JavaScript the row is the same: locked spans, no forms.
    context, nojs, nojs_watch = other_context(ctx, java_script_enabled=False)
    nojs.goto(BASE + "/assignments?kind=agent")
    nlocked = nojs.locator("table.matrix tbody tr[data-locked]")
    expect(nlocked.locator("form, button")).to_have_count(0)
    expect(nlocked.locator("td.cell:visible span.lock.on")).to_have_count(nojs.locator('table.matrix thead th.col[data-kind="agent"]').count())
    context.close()
    nojs_watch.check()


def test_assignment_toggles_persist(page: Page):
    page.goto(BASE + "/assignments")
    for alias in ("fx", "web", "docs", "access"):
        cell = page.get_by_label(f"ilekun.claude-test × {alias}")
        expect(cell).to_have_attribute("aria-pressed", "false")
        cell.click()
        expect(cell).to_have_attribute("aria-pressed", "true")
    cell = page.get_by_label("ilekun.claude-test × fx")
    # The on state must be visible without relying on the check glyph.
    bg = cell.evaluate("e => getComputedStyle(e).backgroundColor")
    assert bg == "rgb(21, 128, 61)", bg
    page.reload()
    for alias in ("fx", "web", "docs", "access"):
        expect(page.get_by_label(f"ilekun.claude-test × {alias}")).to_have_attribute("aria-pressed", "true")
    for alias in ("docs", "kanban", "fx"):
        page.get_by_label(f"agent-b × {alias}").click()
        expect(page.get_by_label(f"agent-b × {alias}")).to_have_attribute("aria-pressed", "true")
    page.get_by_label("kappa × docs").click()
    page.get_by_label("agent-b × remote").click()
    expect(page.get_by_label("agent-b × remote")).to_have_attribute("aria-pressed", "true")
    page.get_by_label("agent-b × remote").click()
    expect(page.get_by_label("agent-b × remote")).to_have_attribute("aria-pressed", "false")
    page.reload()
    expect(page.get_by_label("agent-b × remote")).to_have_attribute("aria-pressed", "false")
    expect(page.get_by_label("agent-b × kanban")).to_have_attribute("aria-pressed", "true")


def test_assignment_toggles_without_javascript(page: Page, ctx):
    context, nojs, watch = other_context(ctx, java_script_enabled=False)
    nojs.goto(BASE + "/assignments")
    expect(nojs.get_by_text("Assign by ID")).to_have_count(0)
    expect(nojs.get_by_label("hazel × web")).to_have_attribute("aria-pressed", "false")
    nojs.get_by_label("hazel × web").click()
    expect(nojs.get_by_label("hazel × web")).to_have_attribute("aria-pressed", "true")
    nojs.get_by_label("hazel × web").click()
    expect(nojs.get_by_label("hazel × web")).to_have_attribute("aria-pressed", "false")
    nojs.get_by_label("hazel × web").click()
    expect(nojs.get_by_label("hazel × web")).to_have_attribute("aria-pressed", "true")
    # The picker works without JavaScript and survives a toggle.
    nojs.locator("[data-picker] summary").click()
    nojs.locator('[data-picker] input[value="hazel"]').check()
    nojs.locator("[data-picker]").get_by_role("button", name="Apply").click()
    expect(nojs).to_have_url(re.compile(r"/assignments\?id=hazel(&kind=)?$"))
    expect(nojs.locator("table.matrix thead th.col:visible")).to_have_count(1)
    expect(nojs.locator("[data-picker-summary]")).to_have_text("hazel")
    nojs.get_by_label("hazel × fx").click()
    expect(nojs).to_have_url(re.compile(r"/assignments\?id=hazel&done=assigned$"))
    expect(nojs.locator("table.matrix thead th.col:visible")).to_have_count(1)
    nojs.get_by_label("hazel × fx").click()
    expect(nojs.get_by_label("hazel × fx")).to_have_attribute("aria-pressed", "false")
    context.close()
    watch.check()


def profile_row(page: Page, key: str):
    principal, name = key.split("@")
    return page.locator("table.profiles tbody tr", has=page.locator(f'form[action="/profiles/{principal}/{name}/delete"]'))


def add_profile(page: Page, principal, name, note=""):
    section = page.locator("#profiles")
    section.get_by_label("Principal").select_option(principal)
    section.get_by_label("Profile name").fill(name)
    section.get_by_label("Note").fill(note)
    section.get_by_role("button", name="Add profile").click()
    expect(page).to_have_url(re.compile(r"/principals\?done=profile-(added|updated)#profiles$"))


def test_profiles_add_and_remove(page: Page, ctx):
    page.goto(BASE + "/principals")
    section = page.locator("#profiles")
    expect(section.locator("h2")).to_have_text("Profiles")
    expect(section.locator(".lead")).to_contain_text("inherits none of the principal's")
    expect(section.get_by_text("No profiles.")).to_be_visible()
    options = section.get_by_label("Principal").locator("option").all_inner_texts()
    assert options == ["agent-b", "hazel", "kappa", "ilekun.claude-test", "ilekun.team-laptop"], options

    add_profile(page, "agent-b", "nightly-jobs", "Nightly jobs")
    flash_ok(page, "Profile added.")
    url = BASE + "/mcp/p/nightly-jobs"
    r = profile_row(page, "agent-b@nightly-jobs")
    expect(r).to_contain_text("agent-b")
    expect(r).to_contain_text("nightly-jobs")
    expect(r).to_contain_text("Nightly jobs")
    expect(r.locator(".tag-profile")).to_have_text("profile")
    expect(r.locator(".pk-agent")).to_be_visible()
    expect(r.locator("code")).to_have_text(url)
    r.get_by_role("button", name="Copy").click()
    assert page.evaluate("navigator.clipboard.readText()") == url
    add_profile(page, "agent-b", "pr-checks", "PR reviews")
    add_profile(page, "ilekun.claude-test", "ci", "CI runs")
    expect(profile_row(page, "ilekun.claude-test@ci").locator(".pk-token")).to_be_visible()
    # Adding an existing profile again updates its note.
    add_profile(page, "agent-b", "pr-checks", "PR review webhooks")
    flash_ok(page, "Profile note updated.")
    expect(profile_row(page, "agent-b@pr-checks")).to_contain_text("PR review webhooks")

    # The browser checks the name's shape; the server checks it too.
    name = section.get_by_label("Profile name")
    for bad in ("Notes", "-x", "a_b"):
        name.fill(bad)
        assert not name.evaluate("e => e.checkValidity()"), bad
    page2, watch, _ = ctx
    watch.allowed_status.add(400)
    name.evaluate("e => e.removeAttribute('pattern')")
    name.fill("Bad_Name")
    section.get_by_role("button", name="Add profile").click()
    expect(page.locator(".flash.err")).to_contain_text("profile name must match")
    watch.allowed_status.discard(400)
    watch.check()

    # Remove one, with its confirmation.
    page.goto(BASE + "/principals")
    add_profile(page, "kappa", "tmp-hook", "")
    expect(profile_row(page, "kappa@tmp-hook")).to_have_count(1)
    profile_row(page, "kappa@tmp-hook").get_by_role("button", name="Remove").click()
    expect(page).to_have_url(re.compile(r"done=profile-removed"))
    flash_ok(page, "Profile removed")
    expect(profile_row(page, "kappa@tmp-hook")).to_have_count(0)
    expect(page.locator("table.profiles tbody tr")).to_have_count(3)
    page.locator("#profiles").scroll_into_view_if_needed()
    shot(page, "principals-profiles")


def matrix_columns(page: Page):
    return page.locator("table.matrix thead th.col").evaluate_all("hs => hs.map(h => h.dataset.principal)")


def test_matrix_has_a_column_per_profile(page: Page):
    page.goto(BASE + "/assignments")
    assert matrix_columns(page) == ["agent-b", "agent-b@nightly-jobs", "agent-b@pr-checks", "hazel", "kappa",
                                    "ilekun.claude-test", "ilekun.claude-test@ci", "ilekun.team-laptop"], matrix_columns(page)
    head = page.locator('table.matrix thead th[data-principal="agent-b@nightly-jobs"]')
    expect(head.locator(".col-id")).to_have_text("agent-b@nightly-jobs")
    expect(head.locator(".col-id")).to_have_attribute("href", "/principals#p-agent-b~nightly-jobs")
    expect(head.locator(".col-id")).to_have_attribute("title", re.compile(r"profile of agent-b: Nightly jobs"))
    # Each principal's columns are a group: a strong rule before the
    # principal's own column, a dashed one before each profile's.
    main = page.locator('table.matrix thead th[data-principal="agent-b"]')
    expect(main).to_have_class(re.compile(r"group-start"))
    strong = main.evaluate("e => getComputedStyle(e).borderLeftStyle + ' ' + getComputedStyle(e).borderLeftWidth")
    dashed = head.evaluate("e => getComputedStyle(e).borderLeftStyle")
    assert strong == "solid 2px" and dashed == "dashed", (strong, dashed)
    expect(page.locator("table.matrix thead th.profile")).to_have_count(3)


def test_matrix_columns_have_one_width_and_the_table_does_not_stretch(ctx):
    _, _, browser = ctx
    context = browser.new_context(viewport={"width": 1920, "height": 1080})
    wide = context.new_page()
    watch = Watch()
    watch.attach(wide)
    wide.goto(BASE + "/assignments")
    widths = wide.locator("table.matrix thead th.col").evaluate_all("hs => hs.map(h => Math.round(h.getBoundingClientRect().width))")
    assert len(set(widths)) == 1, widths
    cells = wide.locator("table.matrix tbody tr").first.locator("td.cell").evaluate_all("ts => ts.map(t => Math.round(t.getBoundingClientRect().width))")
    assert set(cells) == set(widths), (cells, widths)
    # Long identity names wrap inside their column instead of spilling over.
    spill = wide.locator("table.matrix thead th.col").evaluate_all(
        "hs => hs.filter(h => h.scrollWidth > h.clientWidth + 1 || h.querySelector('.col-id').getBoundingClientRect().right > h.getBoundingClientRect().right + 1).map(h => h.dataset.principal)")
    assert spill == [], f"headers overflow: {spill}"
    table = wide.locator("table.matrix").bounding_box()["width"]
    assert table < 1920 - 48 - 100, f"matrix stretched to {table}px"
    wide.screenshot(path=f"{SHOTS}/wide-assignments.png", full_page=True)
    context.close()
    watch.check()


def test_matrix_identity_picker(page: Page):
    page.goto(BASE + "/assignments")
    shown = lambda: page.locator("table.matrix thead th.col:visible .col-id")
    total = page.locator("table.matrix thead th.col").count()
    picker = page.locator("[data-picker]")
    summary = page.locator("[data-picker-summary]")
    expect(summary).to_have_text("All identities")
    expect(page.locator("[data-filter-count]")).to_have_text(f"{total} identities")
    expect(page.locator('input[type="search"]')).to_have_count(0)
    # A checklist, not a text box; profiles sit under their principal.
    picker.locator("summary").click()
    expect(picker.locator(".picker-panel")).to_be_visible()
    expect(picker.get_by_role("checkbox")).to_have_count(total)
    expect(picker.locator("li.is-profile")).to_have_count(3)
    shot(page, "assignments-picker-open")
    # Ticking filters live.
    picker.locator('input[value="agent-b"]').check()
    expect(shown()).to_have_text(["agent-b"])
    expect(summary).to_have_text("agent-b")
    picker.locator('input[value="agent-b@nightly-jobs"]').check()
    expect(shown()).to_have_text(["agent-b", "agent-b@nightly-jobs"])
    expect(summary).to_have_text("agent-b, agent-b@nightly-jobs")
    picker.locator('input[value="kappa"]').check()
    expect(summary).to_have_text("3 selected")
    expect(page.locator("[data-filter-count]")).to_have_text(f"3 of {total} identities")
    expect(page).to_have_url(re.compile(r"/assignments\?id=agent-b&id=agent-b%40nightly-jobs&id=kappa$"))
    # Cells follow their columns; the group rule moves to the first visible column.
    expect(page.locator('table.matrix tbody td[data-principal="hazel"]:visible')).to_have_count(0)
    expect(page.locator('table.matrix thead th[data-principal="agent-b"]')).to_have_class(re.compile(r"group-start"))
    # Escape and an outside click close the picker.
    page.keyboard.press("Escape")
    expect(picker.locator(".picker-panel")).to_be_hidden()
    picker.locator("summary").click()
    page.locator("h1").click()
    expect(picker.locator(".picker-panel")).to_be_hidden()
    # A toggle under a filter keeps it.
    page.get_by_label("kappa × web").click()
    expect(page.get_by_label("kappa × web")).to_have_attribute("aria-pressed", "true")
    page.get_by_label("kappa × web").click()
    expect(page.get_by_label("kappa × web")).to_have_attribute("aria-pressed", "false")
    # A profile can be selected on its own through the same picker.
    picker.locator("summary").click()
    picker.locator('input[value="agent-b"]').uncheck()
    picker.locator('input[value="kappa"]').uncheck()
    page.keyboard.press("Escape")
    expect(shown()).to_have_text(["agent-b@nightly-jobs"])
    expect(page.locator('.matrix-filter select')).to_have_count(0)
    expect(page.locator("[data-filter-empty]")).to_be_hidden()
    # Clear filter restores everything.
    page.get_by_role("link", name="Clear filter").click()
    expect(page.locator("table.matrix thead th.col:visible")).to_have_count(total)
    expect(summary).to_have_text("All identities")
    expect(page).to_have_url(re.compile(r"/assignments$"))
    # Select all / Clear inside the picker.
    picker.locator("summary").click()
    picker.get_by_role("button", name="Select all").click()
    expect(summary).to_have_text(f"{total} selected")
    expect(page.locator("table.matrix thead th.col:visible")).to_have_count(total)
    picker.get_by_role("button", name="Clear").click()
    expect(summary).to_have_text("All identities")
    page.keyboard.press("Escape")
    # A filtered URL applies server-side.
    page.goto(BASE + "/assignments?id=ilekun.claude-test&id=hazel")
    expect(shown()).to_have_text(["hazel", "ilekun.claude-test"])
    expect(summary).to_have_text("hazel, ilekun.claude-test")
    shot(page, "assignments-filtered")


def test_matrix_header_links_to_the_identity(page: Page):
    page.goto(BASE + "/assignments")
    page.locator('table.matrix thead th[data-principal="agent-b@nightly-jobs"] a.col-id').click()
    expect(page).to_have_url(re.compile(r"/principals#p-agent-b~nightly-jobs$"))
    target = page.locator('tr[id="p-agent-b~nightly-jobs"]')
    expect(target).to_be_visible()
    # The linked row is highlighted (polls until :target styles apply).
    expect(target.locator("td").first).not_to_have_css("background-color", "rgba(0, 0, 0, 0)")
    expect(target.locator("td").first).not_to_have_css("background-color", "rgb(255, 255, 255)")
    page.goto(BASE + "/assignments")
    page.locator('table.matrix thead th[data-principal="ilekun.claude-test"] a.col-id').click()
    expect(page.locator('tr[id="p-ilekun.claude-test"]')).to_be_visible()
    page.goto(BASE + "/assignments")
    page.locator('table.matrix thead th[data-principal="kappa"] a.col-id').click()
    expect(page.locator('tr[id="p-kappa"]')).to_be_visible()


def test_profile_toggles_persist(page: Page):
    page.goto(BASE + "/assignments")
    for alias in ("web", "fx"):
        cell = page.get_by_label(f"agent-b@nightly-jobs × {alias}")
        expect(cell).to_have_attribute("aria-pressed", "false")
        cell.click()
        expect(cell).to_have_attribute("aria-pressed", "true")
    page.get_by_label("ilekun.claude-test@ci × fx").click()
    expect(page.get_by_label("ilekun.claude-test@ci × fx")).to_have_attribute("aria-pressed", "true")
    # The profile's assignments are its own: the principal's column is
    # unchanged, and the profile didn't inherit the principal's.
    expect(page.get_by_label("agent-b × web")).to_have_attribute("aria-pressed", "false")
    expect(page.get_by_label("agent-b × docs")).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_label("agent-b@nightly-jobs × docs")).to_have_attribute("aria-pressed", "false")
    expect(page.get_by_label("ilekun.claude-test × web")).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_label("ilekun.claude-test@ci × web")).to_have_attribute("aria-pressed", "false")
    page.reload()
    for label in ("agent-b@nightly-jobs × web", "agent-b@nightly-jobs × fx", "ilekun.claude-test@ci × fx"):
        expect(page.get_by_label(label)).to_have_attribute("aria-pressed", "true")
    page.get_by_label("agent-b@nightly-jobs × fx").click()
    expect(page.get_by_label("agent-b@nightly-jobs × fx")).to_have_attribute("aria-pressed", "false")
    page.reload()
    expect(page.get_by_label("agent-b@nightly-jobs × fx")).to_have_attribute("aria-pressed", "false")
    expect(page.get_by_label("agent-b × fx")).to_have_attribute("aria-pressed", "true")
    shot(page, "assignments-profiles")


def test_profile_assignment_without_javascript(page: Page, ctx):
    context, nojs, watch = other_context(ctx, java_script_enabled=False)
    nojs.goto(BASE + "/assignments")
    expect(nojs.get_by_label("agent-b@pr-checks × web")).to_have_attribute("aria-pressed", "false")
    nojs.get_by_label("agent-b@pr-checks × web").click()
    expect(nojs).to_have_url(re.compile(r"/assignments\?done=assigned$"))
    expect(nojs.get_by_label("agent-b@pr-checks × web")).to_have_attribute("aria-pressed", "true")
    expect(nojs.get_by_label("agent-b × web")).to_have_attribute("aria-pressed", "false")
    nojs.get_by_label("agent-b@pr-checks × web").click()
    expect(nojs.get_by_label("agent-b@pr-checks × web")).to_have_attribute("aria-pressed", "false")
    nojs.get_by_label("agent-b@pr-checks × web").click()
    expect(nojs.get_by_label("agent-b@pr-checks × web")).to_have_attribute("aria-pressed", "true")
    # Adding and removing a profile works without JavaScript too.
    nojs.goto(BASE + "/principals")
    add_profile(nojs, "hazel", "nojs-hook", "")
    expect(profile_row(nojs, "hazel@nojs-hook")).to_have_count(1)
    profile_row(nojs, "hazel@nojs-hook").get_by_role("button", name="Remove").click()
    expect(nojs).to_have_url(re.compile(r"done=profile-removed"))
    expect(profile_row(nojs, "hazel@nojs-hook")).to_have_count(0)
    context.close()
    watch.check()


def test_nebartva_server_tools_listed_by_the_gateway(page: Page):
    page.goto(BASE + "/servers/docs")
    expect(page.locator("h1")).to_have_text("docs")
    expect(page.locator(".chips .kind")).to_have_text("nebartva")
    expect(page.locator(".page-head")).to_contain_text("Nebartva-authorized")
    # No button that can only fail: the only action is the check.
    expect(page.get_by_role("button", name=re.compile("list tools", re.I))).to_have_count(0)
    page.get_by_role("button", name="Check now").click()
    flash_ok(page, "Checked.")
    expect(page.locator("#health .health-line .pill")).to_have_text("healthy")
    expect(page.locator("#health .health-line")).to_contain_text(re.compile(r"Listed \d+ tools as ilekun\.gateway\."))
    expect(page.locator("#health")).to_contain_text("listing as ilekun.gateway, Ilekun's discovery identity, every 30 minutes")
    expect(page.locator("#health")).to_contain_text("by Ilekun as ilekun.gateway")
    expect(page.locator("#health")).not_to_contain_text("not detected yet")
    expect(page.locator("#tools .panel-head")).to_contain_text("by Ilekun as ilekun.gateway")
    open_tools(page)
    expect(page.locator("#tools .tool-name", has_text=re.compile(r"^echo$"))).to_be_visible()
    shot(page, "server-docs-gateway")

    # A principal's listing doesn't replace Ilekun's own.
    client = MCP(S["token"])
    listed = client.request("tools/list")["result"]["tools"]
    names = {t["name"] for t in listed}
    assert {"docs__echo", "fx__echo", "web__echo"} <= names, names
    S["mcp"] = client
    page.reload()
    expect(page.locator("#tools .panel-head")).to_contain_text("by Ilekun as ilekun.gateway")
    expect(page.locator("#tools .panel-head")).not_to_contain_text("claude-test")
    page.goto(BASE + "/servers")
    expect(row(page, "docs").locator('td[data-label="Tools"]')).to_have_text(re.compile(r"^\d+$"))


def test_nebartva_server_that_needs_a_grant_to_list(page: Page):
    page.goto(BASE + "/servers/locker")
    page.get_by_role("button", name="Check now").click()
    flash_ok(page, "Checked.")
    pill = page.locator("#health .health-line .pill")
    expect(pill).to_have_text("needs grant")
    # Computed colors need the stylesheet, which the load event waits for.
    page.wait_for_load_state("load")
    assert pill.evaluate("e => getComputedStyle(e).backgroundColor") == AMBER
    assert pill.evaluate("e => getComputedStyle(e).color") == "rgb(255, 255, 255)"
    expect(page.locator("#health .health-line")).to_contain_text(
        "Answers ilekun.gateway but needs a grant to list its tools: Nebartva grant required: locker.list.")
    expect(page.locator("#health .error-text")).to_contain_text("listing as ilekun.gateway refused: Nebartva grant required: locker.list")
    expect(page.locator("#tools .empty")).to_contain_text("the server wants a grant to list")
    expect(page.locator("#tools .empty")).to_contain_text("calls still need their grants")
    expect(page.locator("#tools tbody tr")).to_have_count(0)
    shot(page, "server-locker-needs-grant")

    # A server that refuses the identity itself falls back to reachability.
    page.goto(BASE + "/servers/sealed")
    expect(page.locator("#health .health-line .pill")).to_have_text("reachable")
    expect(page.locator("#health .health-line")).to_contain_text(
        "Answers, but refused ilekun.gateway (HTTP 401: missing X-Sealed-Key), so Ilekun can't list its tools.")
    expect(page.locator("#tools .empty")).to_contain_text("the health above says why")
    shot(page, "server-sealed-refused")


def test_activity_records_calls_and_filters(page: Page, ctx):
    client = S["mcp"]
    for name in ("fx__echo", "web__echo", "docs__echo", "fx__echo"):
        res = client.call(name, {"text": "hello"})
        assert "result" in res and not res["result"].get("isError"), res
    res = client.call("web__nosuchtool")
    assert "error" in res or res["result"].get("isError"), res

    page.goto(BASE + "/activity")
    deadline = time.time() + 10
    while page.locator("table.activity tbody tr").count() < 5:
        assert time.time() < deadline, "activity not recorded"
        time.sleep(0.3)
        page.reload()
    expect(page.locator(".sub")).to_contain_text("Arguments and results are never recorded")
    expect(page.locator(".stat").first).to_contain_text("5")
    expect(page.locator(".stat.bad")).to_contain_text("1")
    first = page.locator("table.activity tbody tr").first
    expect(first).to_contain_text("nosuchtool")
    expect(first.locator(".pill")).to_have_text("error")
    expect(first.locator(".pk-token")).to_be_visible()
    expect(page.locator("table.activity .o-ok")).to_have_count(4)

    # Filters apply on change.
    page.wait_for_load_state("load")
    page.locator(".filters .seg label", has_text="error").click()
    expect(page).to_have_url(re.compile(r"outcome=error"))
    expect(page.locator("table.activity tbody tr")).to_have_count(1)
    page.wait_for_load_state("load")
    page.locator(".filters .seg label", has_text="All").click()
    expect(page).to_have_url(re.compile(r"/activity\??$"))
    expect(page.locator("table.activity tbody tr")).to_have_count(5)
    page.wait_for_load_state("load")
    page.get_by_label("Server").select_option("fx")
    expect(page).to_have_url(re.compile(r"server=fx"))
    expect(page.locator("table.activity tbody tr")).to_have_count(2)
    page.wait_for_load_state("load")
    page.get_by_label("Principal").select_option("ilekun.claude-test")
    expect(page).to_have_url(re.compile(r"principal=ilekun.claude-test&server=fx$"))
    expect(page.locator("table.activity tbody tr")).to_have_count(2)
    page.wait_for_load_state("load")
    page.locator(".filters .seg label", has_text="denied").click()
    expect(page.locator(".empty")).to_contain_text("No calls match these filters")
    page.get_by_role("link", name="Clear filters").click()
    expect(page).to_have_url(BASE + "/activity")
    expect(page.locator("table.activity tbody tr")).to_have_count(5)
    # A principal link narrows to that principal.
    page.locator("table.activity tbody tr").first.get_by_role("link", name="ilekun.claude-test").click()
    expect(page.get_by_label("Principal")).to_have_value("ilekun.claude-test")

    # Without JavaScript the Apply button submits the filters.
    context, nojs, watch = other_context(ctx, java_script_enabled=False)
    nojs.goto(BASE + "/activity")
    nojs.get_by_label("Server").select_option("docs")
    nojs.get_by_role("button", name="Apply").click()
    expect(nojs.locator("table.activity tbody tr")).to_have_count(1)
    context.close()
    watch.check()


def test_profile_url_serves_the_profile(page: Page):
    """A token client on /mcp/p/ci sees the profile's servers only, and its
    calls show the profile in Activity."""
    client = MCP(S["token"], profile="ci")
    tools = [t["name"] for t in client.request("tools/list")["result"]["tools"]]
    assert any(t.startswith("fx__") for t in tools), tools
    assert not any(t.startswith(("web__", "docs__")) for t in tools), tools
    res = client.call("fx__echo", {"text": "from-ci"})
    assert "result" in res and not res["result"].get("isError"), res
    res = client.call("web__echo", {"text": "x"})
    assert "error" in res or res["result"].get("isError"), res
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                                         "clientInfo": {"name": "playwright", "version": "1"}}}
    req = urllib.request.Request(MCP_URL + "/p/nope", data=json.dumps(init).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + S["token"], "Content-Type": "application/json",
                                          "Accept": "application/json, text/event-stream"})
    with pytest.raises(urllib.error.HTTPError) as refused:
        urllib.request.urlopen(req, timeout=10)
    assert refused.value.code == 404
    body = json.loads(refused.value.read())
    assert "nope" in body["error"]["message"], body

    page.goto(BASE + "/activity")
    deadline = time.time() + 10
    while page.locator("table.activity tbody tr .profile-of").count() < 1:
        assert time.time() < deadline, "profile activity not recorded"
        time.sleep(0.3)
        page.reload()
    first = page.locator("table.activity tbody tr", has=page.locator(".profile-of")).first
    expect(first.locator(".profile-of")).to_have_text("@ ci")
    expect(first.get_by_role("link", name="ilekun.claude-test")).to_be_visible()
    shot(page, "activity-profile")


def test_check_now_lists_tools_of_an_open_server(page: Page):
    page.goto(BASE + "/servers/web")
    page.get_by_role("button", name="Check now").click()
    flash_ok(page, "Checked.")
    expect(page.locator("#health .health-line .pill")).to_have_text("healthy")
    open_tools(page)
    expect(page.locator("#tools tbody tr")).not_to_have_count(0)
    expect(page.locator("#tools .tool-name", has_text=re.compile(r"^readonly$"))).to_be_visible()
    expect(page.locator("#tools .ro")).to_have_count(1)


def test_tools_panel_is_last_and_starts_collapsed(page: Page):
    page.goto(BASE + "/servers/web")
    panels = page.locator("main section.panel")
    expect(panels.last).to_have_attribute("id", "tools")
    details = page.locator("#tools details.tools-details")
    expect(details).not_to_have_attribute("open", "")
    expect(page.locator("#tools .tool-name").first).to_be_hidden()
    # The summary still says how many tools there are.
    expect(page.locator("#tools summary")).to_contain_text(re.compile(r"\d+ listed"))
    page.locator("#tools summary").click()
    expect(details).to_have_attribute("open", "")
    expect(page.locator("#tools .tool-name").first).to_be_visible()
    shot(page, "server-tools-open")
    page.locator("#tools summary").click()
    expect(page.locator("#tools .tool-name").first).to_be_hidden()
    # Keyboard: Enter on the focused summary toggles it.
    page.locator("#tools summary").focus()
    page.keyboard.press("Enter")
    expect(details).to_have_attribute("open", "")
    page.reload()
    expect(details).not_to_have_attribute("open", "")
    shot(page, "server-tools-collapsed")


def test_layout_uses_the_full_width(ctx):
    _, _, browser = ctx
    context = browser.new_context(viewport={"width": 1920, "height": 1080})
    wide = context.new_page()
    watch = Watch()
    watch.attach(wide)
    for path in ("/servers", "/assignments", "/servers/web"):
        wide.goto(BASE + path)
        for selector in ("main", ".top-in"):
            box = wide.locator(selector).first.bounding_box()
            assert box["width"] >= 1920 - 1, f"{path} {selector} is {box['width']}px wide"
        table = wide.locator("main table:visible").first
        # The assignments matrix sizes to its columns instead (see below).
        if table.count() and path != "/assignments":
            assert table.bounding_box()["width"] > 1700, f"{path} table doesn't stretch"
    wide.goto(BASE + "/servers")
    wide.screenshot(path=f"{SHOTS}/wide-servers.png", full_page=True)
    wide.goto(BASE + "/assignments")
    wide.screenshot(path=f"{SHOTS}/wide-assignments.png", full_page=True)
    context.close()
    watch.check()


def test_edit_server(page: Page):
    page.goto(BASE + "/servers/fx")
    expect(page.locator('form.def input[name="enabled"]')).to_have_count(0)
    page.get_by_label("Display name").fill("Fixture (stdio, renamed)")
    description = ("Local fixture for testing temporary access\n" + "A long readable catalog description. " * 24).strip()
    textbox = page.get_by_role("textbox", name="Public catalog description")
    textbox.fill(description)
    assert textbox.evaluate("e => e.scrollHeight <= e.clientHeight + 1"), "description is clipped"
    temporary = page.get_by_role("group", name="Allow temporary access")
    temporary.get_by_role("radio", name="Allowed", exact=False).focus()
    page.keyboard.press("ArrowRight")
    expect(temporary.get_by_role("radio", name="Assignment only", exact=False)).to_be_checked()
    page.get_by_role("group", name="Protocol generation").get_by_label("Legacy").check()
    page.get_by_role("button", name="Save changes").click()
    flash_ok(page, "Saved.")
    expect(page.locator(".page-head .sub").first).to_have_text("Fixture (stdio, renamed)")
    expect(page.get_by_label("Public catalog description")).to_have_value(description)
    expect(temporary.get_by_role("radio", name="Assignment only", exact=False)).to_be_checked()
    expect(page.get_by_role("group", name="Protocol generation").get_by_label("Legacy")).to_be_checked()
    expect(page.get_by_role("button", name="Disable", exact=True)).to_be_visible()
    page.screenshot(path=f"{SHOTS}/server-definition-desktop.png", full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    assert textbox.evaluate("e => e.scrollHeight <= e.clientHeight + 1"), "mobile description is clipped"
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.screenshot(path=f"{SHOTS}/server-definition-phone.png", full_page=True)
    page.set_viewport_size({"width": 1280, "height": 900})
    page.get_by_label("Public catalog description").fill("")
    page.get_by_role("button", name="Save changes").click()
    expect(page.get_by_label("Public catalog description")).to_have_value("")
    # Values the form keeps are shown again.
    expect(page.get_by_label("Declared credentials")).to_have_value("secret=FIXTURE_SECRET")
    page.goto(BASE + "/servers")
    expect(row(page, "fx")).to_contain_text("Fixture (stdio, renamed)")


def test_disable_and_enable_from_list_and_detail(page: Page):
    page.goto(BASE + "/servers")
    row(page, "web").get_by_role("button", name="Disable").click()
    flash_ok(page, "Disabled.")
    expect(row(page, "web")).to_contain_text("disabled")
    expect(row(page, "web").locator('td[data-label="Health"] .pill')).to_have_text("not checked")
    row(page, "web").get_by_role("button", name="Enable").click()
    expect(row(page, "web").locator('td[data-label="State"]')).to_have_text("enabled")
    page.goto(BASE + "/servers/ghost")
    page.locator(".head-actions").get_by_role("button", name="Disable").click()
    flash_ok(page, "Disabled.")
    expect(page.get_by_role("button", name="Check now")).to_have_count(0)
    page.locator(".head-actions").get_by_role("button", name="Enable").click()
    flash_ok(page, "Enabled.")
    wait_health(page, {"web": "healthy", "ghost": "down"})


def test_granted_server_tool_grants(page: Page, ctx):
    """A granted server's tool grants page is the Assignments matrix with
    tools for rows and grants for columns: a tool has at most one grant,
    set in place, and the first row sets what a tool without one needs."""
    _, watch, _ = ctx
    add_server(page, "graded", "Graded", kind="granted", url=WEB_URL)
    page.get_by_role("button", name="Check now").click()
    expect(page).to_have_url(re.compile(r"done=checked"))
    flash_ok(page, "Checked.")
    open_tools(page)
    expect(page.locator("#grant-rule")).to_contain_text("readOnlyHint")
    expect(page.locator("#tools thead th")).to_have_text(["Tool", "Description", "Grant needed"])
    rows = page.locator("#tools tbody tr")
    for i in range(rows.count()):
        r = rows.nth(i)
        want = "read" if r.locator(".ro").count() else "write"
        expect(r.locator('td[data-label="Grant needed"] code')).to_have_text(want)
    page.get_by_role("link", name="Manage tool grants").click()
    expect(page).to_have_url(re.compile(r"/servers/graded/grants$"))
    expect(page.locator("body")).to_have_class("assignments-page")

    m = page.locator("table.matrix")
    expect(m.locator("thead th .col-id")).to_have_text(["read", "write", "closed"])

    def tool_row(name):
        return m.locator(f'tbody tr[data-tool="{name}"]')

    def cell(tool, grant):
        return page.get_by_role("button", name=f"{tool} × {grant}", exact=True)
    # No tool has a grant of its own yet: each needs read or write by hint.
    expect(tool_row("readonly").locator("button.toggle.on")).to_have_count(0)
    expect(tool_row("readonly").locator("[data-needs-note]")).to_have_text("default: needs read")
    expect(tool_row("echo").locator("[data-needs-note]")).to_have_text("default: needs write")
    shot(page, "server-granted-grants-matrix")

    # A grant of the server's own becomes a column; one tool moves to it in
    # place, and ticking it again goes back to the default.
    page.get_by_label("New grant").fill("danger")
    page.get_by_label("What it allows").fill("Echoes anything back.")
    page.get_by_role("button", name="Add grant").click()
    expect(page).to_have_url(re.compile(r"done=saved"))
    flash_ok(page, "Saved.")
    expect(m.locator('thead th[data-grant="danger"]')).to_have_attribute("title", "Echoes anything back.")
    cell("echo", "danger").click()
    expect(cell("echo", "danger")).to_have_attribute("aria-pressed", "true")
    expect(tool_row("echo").locator("[data-needs-note]")).to_have_text("needs danger")
    expect(m.locator('[data-count="danger"]')).to_have_text("1 tool")
    cell("echo", "write").click()
    expect(cell("echo", "write")).to_have_attribute("aria-pressed", "true")
    expect(cell("echo", "danger")).to_have_attribute("aria-pressed", "false")
    cell("echo", "danger").click()
    page.reload()
    expect(cell("echo", "danger")).to_have_attribute("aria-pressed", "true")

    # Close every tool without a grant of its own, then open one.
    page.get_by_role("button", name="Default × closed", exact=True).click()
    expect(page.get_by_role("button", name="Default × closed", exact=True)).to_have_attribute("aria-pressed", "true")
    flash_ok(page, "Saved.")
    expect(tool_row("log").locator("[data-needs-note]")).to_have_text("default: needs closed")
    page.get_by_label("Tools").fill("readonly")
    expect(m.locator("tbody tr[data-tool]:visible")).to_have_count(1)
    page.get_by_label("Tools").fill("")
    cell("log", "read").click()
    expect(tool_row("log").locator("[data-needs-note]")).to_have_text("needs read")
    shot(page, "server-granted-grants-closed")
    try:
        page.set_viewport_size({"width": 390, "height": 800})
        shot(page, "server-granted-grants-phone")
    finally:
        page.set_viewport_size({"width": 1280, "height": 900})

    # Removing a grant sends its tools back to the default, here closed.
    page.get_by_role("button", name="Remove danger").click()
    expect(m.locator('thead th[data-grant="danger"]')).to_have_count(0)
    flash_ok(page, "Saved.")
    expect(tool_row("echo").locator("[data-needs-note]")).to_have_text("default: needs closed")
    # Unticking the default goes back to read or write by hint.
    page.get_by_role("button", name="Default × closed", exact=True).click()
    expect(page.get_by_role("button", name="Default × closed", exact=True)).to_have_attribute("aria-pressed", "false")
    expect(tool_row("echo").locator("[data-needs-note]")).to_have_text("default: needs write")
    page.goto(BASE + "/servers/graded")
    page.locator(".page-head").get_by_role("button", name="Remove").click()
    expect(page).to_have_url(re.compile(r"/servers\?done=deleted$"))


def test_form_patterns_validate_in_the_browser(page: Page):
    page.goto(BASE + "/principals")
    name = page.locator('form[action="/principals"] input[name="name"]')
    name.fill("Bad Name")
    assert name.evaluate("e => e.validity.patternMismatch") is True
    name.fill("good-name")
    assert name.evaluate("e => e.validity.valid") is True
    page.goto(BASE + "/servers/_new")
    alias = page.locator('input[name="alias"]')
    alias.fill("Bad")
    assert alias.evaluate("e => e.validity.patternMismatch") is True


def test_server_errors_are_shown_on_the_form(page: Page, ctx):
    page, watch, _ = ctx
    watch.allowed_status.add(400)
    page.goto(BASE + "/servers/_new")
    page.get_by_label("Alias").fill("nosvc")
    page.get_by_label("Public catalog description").fill("Browser test MCP fixture.")
    page.locator("label.choice", has_text="Nebartva-authorized").click()
    page.get_by_label("URL", exact=True).fill(DOCS_URL)
    page.get_by_role("button", name="Add server").click()
    expect(page.locator(".flash.err")).to_contain_text("Nebartva service ID")
    # The choice survives the round trip.
    expect(page.locator('input[name="kind"][value="nebartva"]')).to_be_checked()
    expect(page.get_by_label("Nebartva service ID")).to_be_visible()
    watch.allowed_status.discard(400)
    watch.check()


def test_rotate_revoke_disable_enable_principal(page: Page):
    page.goto(BASE + "/principals")
    prow = lambda: page.locator("tr", has_text="ilekun.team-laptop")
    prow().get_by_role("button", name="Rotate").click()
    expect(page.locator("h1")).to_have_text("New token")
    expect(page.locator("#token")).to_have_text(re.compile(r"^ilk_"))
    page.goto(BASE + "/principals")
    prow().get_by_role("button", name="Revoke").click()
    expect(prow().get_by_role("button", name="Issue token")).to_be_visible()
    prow().get_by_role("button", name="Disable").click()
    expect(prow().get_by_role("button", name="Enable")).to_be_visible()
    prow().get_by_role("button", name="Enable").click()
    expect(prow().get_by_role("button", name="Disable")).to_be_visible()
    prow().get_by_role("button", name="Issue token").click()
    expect(page.locator("#token")).to_have_text(re.compile(r"^ilk_"))


def test_status(page: Page):
    page.goto(BASE + "/status")
    expect(page.locator("main")).to_contain_text(re.compile(r"[A-Za-z0-9_-]{43}"))
    expect(page.locator("#mcp-url")).to_have_text(BASE + "/mcp")
    expect(page.locator("main")).to_contain_text(BASE + "/mcp/p/<profile>")
    expect(page.locator("main")).to_contain_text("/mcp/p/*")


def test_remove_server(page: Page):
    add_server(page, "tmp", "Temporary", url=DOWN_URL)
    page.get_by_role("button", name="Remove").click()
    expect(page).to_have_url(re.compile(r"/servers\?done=deleted$"))
    expect(row(page, "tmp")).to_have_count(0)
    expect(page.locator("tbody tr")).to_have_count(9)


def too_wide(page: Page):
    return page.evaluate("""() => [...document.querySelectorAll('body *')]
        .filter(e => !e.closest('.table-wrap') && e.getBoundingClientRect().right > window.innerWidth + 1)
        .map(e => e.tagName + '.' + e.className + ' ' + Math.round(e.getBoundingClientRect().right)).slice(0, 6)""")


SCREENS = PAGES + ["/servers/fx", "/servers/docs", "/servers/locker", "/servers/remote", "/servers/kanban", "/servers/_new"]


def screen_name(path):
    return path.strip("/").replace("/", "-").replace("_", "") or "root"


def test_desktop_screenshots(page: Page):
    page.set_viewport_size({"width": 1280, "height": 900})
    for path in SCREENS:
        page.goto(BASE + path)
        if path == "/servers/_new":
            page.locator("label.choice", has_text="Nebartva-authorized").click()
        shot(page, "desktop-" + screen_name(path))
        overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert overflow <= 0, f"{path} scrolls sideways by {overflow}px: {too_wide(page)}"


def test_phone_width_has_no_horizontal_scroll(ctx):
    context, phone, watch = other_context(ctx, viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    for path in SCREENS:
        phone.goto(BASE + path)
        phone.screenshot(path=f"{SHOTS}/phone-{screen_name(path)}.png", full_page=True)
        overflow = phone.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert overflow <= 0, f"{path} scrolls sideways by {overflow}px: {too_wide(phone)}"
        # Nothing may stick out of the viewport either, even if clipped.
        wide = too_wide(phone)
        assert not wide, f"{path}: {wide}"
    # The profile columns, swiped into view, keep their principal's group
    # and toggle by touch.
    phone.goto(BASE + "/assignments")
    head = phone.locator('table.matrix thead th[data-principal="agent-b@nightly-jobs"]')
    # Swipe so the principal's group starts right after the sticky column.
    phone.evaluate("""() => {
        const wrap = document.querySelector('.table-wrap');
        const main = document.querySelector('table.matrix thead th[data-principal="agent-b"]');
        const sticky = document.querySelector('table.matrix thead th:first-child');
        wrap.scrollLeft = main.offsetLeft - sticky.offsetWidth;
    }""")
    expect(head.locator(".col-id")).to_be_in_viewport()
    covered = head.evaluate("""h => h.getBoundingClientRect().left <
        document.querySelector('table.matrix thead th:first-child').getBoundingClientRect().right""")
    assert not covered, "the profile column is under the sticky server column"
    cell = phone.get_by_label("agent-b@nightly-jobs × ghost")
    expect(cell).to_have_attribute("aria-pressed", "false")
    cell.tap()
    expect(cell).to_have_attribute("aria-pressed", "true")
    cell.tap()
    expect(cell).to_have_attribute("aria-pressed", "false")
    tint = cell.evaluate("e => getComputedStyle(e).webkitTapHighlightColor")
    assert tint == "rgba(0, 0, 0, 0)", tint
    phone.get_by_label("agent-b@nightly-jobs × ghost").blur()
    phone.screenshot(path=f"{SHOTS}/phone-assignments-profiles.png")
    phone.goto(BASE + "/activity")
    phone.locator("table.activity tbody tr", has=phone.locator(".profile-of")).first.scroll_into_view_if_needed()
    phone.screenshot(path=f"{SHOTS}/phone-activity-profile.png")
    # Sorting by the phone form.
    phone.goto(BASE + "/servers")
    phone.locator("#sort-key").select_option("health")
    phone.get_by_role("button", name="Sort").click()
    expect(phone).to_have_url(re.compile(r"sort=health&dir=asc"))
    assert aliases(phone)[0] == "ghost"
    context.close()
    watch.check()


def test_untrusted_or_cross_site_writes_are_refused(page: Page, ctx):
    page, watch, _ = ctx
    watch.allowed_status.add(403)
    status = page.evaluate(
        """async () => (await fetch('/principals', {method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'name=nocsrf'})).status"""
    )
    assert status == 403
    watch.allowed_status.discard(403)
