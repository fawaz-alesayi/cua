"""The whole plugin as an agent meets it: its MCP server, on a real headless
browser with an empty profile, against pages that make signing in hard, with a
stand-in vault. Needs Node.js, PLAYWRIGHT=<folder of playwright-core> and its
headless browser. With CUA_DRIVER=<the driver> it runs on that and on the
browser in use instead."""

import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs

HERE = Path(__file__).resolve().parent
SECRET = 'q"7&<Zp!stand-in'
SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def box(name, kind="text", more=""):
    return '<label>%s<input id="%s" name="%s" type="%s" %s></label>' % (
        name,
        name,
        name,
        kind,
        more,
    )


def boxes(count, kind):
    return "".join(
        '<input class="d" id="d%d" type="%s" maxlength="1">' % (i, kind) for i in range(count)
    )


SHOW = "<p id=out></p><script>const said = (t) => { out.textContent = t; };</script>"
PAGES = {
    # The cursor goes back to the username whenever the password box has it.
    "/thief": box("username")
    + box("password", "password")
    + """<script>
        password.addEventListener('focus', () => { setTimeout(() => username.focus(), 0); Promise.resolve().then(() => username.focus()); });
        setInterval(() => username.focus(), 3);</script>""",
    # The page repeats the password in plain sight, and in another box.
    "/copies": box("username")
    + box("password", "password")
    + """<p id="echo"></p><input id="other"><div id="host"></div><script>
        const root = host.attachShadow({ mode: 'open' }); root.innerHTML = '<b></b>';
        password.addEventListener('input', () => { echo.textContent = 'You typed ' + password.value; other.value = password.value;
          root.querySelector('b').textContent = password.value; });</script>""",
    "/reveal": box("password", "password")
    + "<button id=eye onclick=\"password.type='text'\">Show</button>",
    "/refuse": box("password", "password")
    + "<script>password.addEventListener('input', () => { password.value = ''; });</script>",
    "/short": box("password", "password", 'maxlength="8"'),
    "/search": box("q", "search", 'placeholder="Search"'),
    "/two": box("first", "password") + box("second", "password"),
    "/plain": box("email", "email") + box("comment"),
    "/frame": '<iframe id="f" src="/inner" width="400" height="200"></iframe>',
    "/inner": "<form>" + box("user") + box("pass", "password") + "</form>",
    "/foreign": '<iframe src="http://127.0.0.1:PORT/inner" width="400" height="200"></iframe>',
    "/boxes": "<form>"
    + boxes(6, "tel")
    + "</form>"
    + SHOW
    + """<script>
        const all = [...document.querySelectorAll('.d')];
        all.forEach((x, i) => x.addEventListener('keyup', () => { if (x.value && all[i + 1]) all[i + 1].focus();
          const v = all.map((y) => y.value).join(''); if (v.length === 6) location = '/code?code=' + v; }));
        setInterval(() => d0.focus(), 4);</script>""",
    "/user": '<form action="/pass">' + box("login") + "<button>Next</button></form>",
    "/pass": '<form action="/code-form" method="post">'
    + box("password", "password")
    + "<button>Sign in</button></form>",
    "/code-form": '<form action="/code">'
    + box("code", "text", 'autocomplete="one-time-code"')
    + "<button>Go</button></form>",
    "/signup": box("email", "email")
    + box("password", "password", 'autocomplete="new-password"')
    + box("again", "password")
    + SHOW
    + "<script>again.addEventListener('input', () => said(password.value === again.value ? 'They match, ' + password.value.length : 'no'));</script>",
    "/passkeys": '<button id="make">Create a passkey</button><button id="use">Sign in with a passkey</button>'
    + SHOW
    + """<script>
        const random = (n) => crypto.getRandomValues(new Uint8Array(n));
        make.onclick = async () => { try {
          const made = await navigator.credentials.create({ publicKey: { challenge: random(32), rp: { name: 'Test' },
            user: { id: random(16), name: 'someone', displayName: 'Someone' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }] } });
          localStorage.saved = btoa(String.fromCharCode(...new Uint8Array(made.response.getPublicKey())));
          said('made ' + (made instanceof PublicKeyCredential)); } catch (e) { said('failed ' + e.name); } };
        use.onclick = async () => { try {
          const got = await navigator.credentials.get({ publicKey: { challenge: random(32), rpId: 'localhost' } });
          const der = new Uint8Array(got.response.signature), data = new Uint8Array(got.response.authenticatorData);
          const part = (at) => { const n = der[at + 1]; let v = [...der.slice(at + 2, at + 2 + n)]; while (v.length > 32) v.shift(); while (v.length < 32) v.unshift(0); return [v, at + 2 + n]; };
          const [r, next] = part(2), [s] = part(next);
          const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', got.response.clientDataJSON));
          const key = await crypto.subtle.importKey('spki', Uint8Array.from(atob(localStorage.saved), (c) => c.charCodeAt(0)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
          const good = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array([...r, ...s]), new Uint8Array([...data, ...hash]));
          said('verified ' + good); } catch (e) { said('failed ' + e.name); } };</script>""",
}


class Site(http.server.BaseHTTPRequestHandler):
    posted = []

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/code":
            Site.posted.append(("code", parse_qs(query).get("code", [""])[0]))
            return self.page("<p>Welcome back</p>")
        if path == "/pass" and query:
            Site.posted.append(("login", parse_qs(query).get("login", [""])[0]))
        self.page(PAGES.get(path, "nothing here"))

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"])).decode()
        Site.posted.append(("password", parse_qs(body).get("password", [""])[0]))
        self.page(PAGES["/code-form"])

    def page(self, body):
        data = (
            "<!doctype html><title>t</title><body>"
            + body.replace("PORT", str(self.server.server_port))
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "text/html; charset=utf-8")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


@unittest.skipUnless(
    os.environ.get("PLAYWRIGHT") or os.environ.get("CUA_DRIVER"), "PLAYWRIGHT is not set"
)
class Whole(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("localhost", 0), Site)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.at = "http://localhost:%d" % cls.server.server_port
        cls.folder = tempfile.TemporaryDirectory()
        root = Path(cls.folder.name)
        shutil.copy(HERE / "fake_bw.py", root / "bw")
        (root / "bw").chmod(0o700)
        tool = root / "bw"
        cls.session = root / "bw-session"
        if sys.platform == "win32":
            tool = root / "bw.cmd"
            tool.write_text('@"%s" "%%~dp0bw" %%*\n' % sys.executable)
            cls.session = root / "bw-session.dpapi"
        (root / "config.json").write_text(json.dumps(dict(tools=dict(bw=str(tool)))))
        cls.unlock("stand-in-session-for-tests-only")
        cls.vault = root / "vault.json"
        cls.root = root
        env = dict(os.environ, CUA_PASSWORDS_HOME=str(root))
        env.setdefault("CUA_DRIVER", str(HERE / "fake_driver.cjs"))
        more = os.environ.get("CUA_DRIVER_ARGS", "").split()
        cls.mcp = subprocess.Popen(
            [sys.executable, str(HERE.parent), "mcp", *more],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            env=env,
        )
        cls.number = 0
        cls.start = cls.hello()

    META = None

    @classmethod
    def hello(cls):
        return cls.rpc(
            "initialize",
            protocolVersion="2025-06-18",
            capabilities={},
            clientInfo=dict(name="t", version="0"),
        )

    @classmethod
    def unlock(cls, value):
        if sys.platform == "win32":
            sys.path.insert(0, str(HERE.parent))
            import keep

            value = keep.dpapi(value.encode("utf-16-le"), True).hex()
        cls.session.write_text(value)
        cls.session.chmod(0o600)

    @classmethod
    def tearDownClass(cls):
        cls.mcp.stdin.close()
        cls.mcp.wait(15)
        cls.mcp.stdout.close()
        cls.server.shutdown()
        cls.server.server_close()
        cls.folder.cleanup()

    @classmethod
    def rpc(cls, method, **params):
        cls.number += 1
        if cls.META:
            params["_meta"] = cls.META
        cls.mcp.stdin.write(
            json.dumps(dict(jsonrpc="2.0", id=cls.number, method=method, params=params)) + "\n"
        )
        cls.mcp.stdin.flush()
        reply = json.loads(cls.mcp.stdout.readline())
        assert reply["id"] == cls.number, reply
        return reply["result"]

    def call(self, tool, **args):
        result = self.rpc("tools/call", name=tool, arguments=args)
        whole = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(SECRET, whole)
        self.assertNotIn(json.dumps(SECRET)[1:-1], whole)
        self.text = "\n".join(c["text"] for c in result["content"] if c["type"] == "text")
        self.failed = bool(result.get("isError"))
        self.pictures = [c for c in result["content"] if c["type"] == "image"]
        return self.text

    def open(self, path, base=None):
        self.call("browser", steps=[{"open": (base or self.at) + path}])

    def js(self, code):
        self.call("browser", steps=[{"eval": code}])
        return re.search(r"1\. eval: (.*)", self.text)[1]

    def setUp(self):
        Site.posted.clear()
        login = dict(
            username="someone",
            password=SECRET,
            totp=SEED,
            uris=[dict(match=None, uri=self.at)],
            fido2Credentials=[],
        )
        self.vault.write_text(
            json.dumps(
                [
                    dict(
                        id="3f0c6d0e-0000-4000-8000-000000000001",
                        type=1,
                        name="Test",
                        reprompt=0,
                        login=login,
                    )
                ]
            )
        )

    def test_the_tools_are_added_and_the_driver_keeps_its_own(self):
        names = [t["name"] for t in self.rpc("tools/list")["tools"]]
        self.assertEqual(names[-3:], ["login", "new_login", "passkey"])
        self.assertIn("browser", names[:-3])
        self.assertIn("login tool", self.start["instructions"])

    def test_a_sign_in_over_three_pages_by_calling_login_alone(self):
        self.open("/user")
        self.call("login")
        self.assertFalse(self.failed, self.text)
        self.assertIn("Filled in username", self.text)
        self.call("login")
        self.assertIn("Filled in password", self.text)
        self.call("login")
        self.assertIn("Filled in code", self.text)
        self.assertIn("Welcome back", self.text)
        self.assertEqual([k for k, _ in Site.posted], ["login", "password", "code"])
        self.assertEqual(dict(Site.posted)["password"], SECRET)
        self.assertRegex(dict(Site.posted)["code"], r"^\d{6}$")
        # What was used is on record, without a value.
        trail = (self.root / "audit.jsonl").read_text()
        self.assertIn("tab_password", trail)
        self.assertNotIn(SECRET, trail)

    def test_a_page_that_moves_the_cursor_never_shows_the_password(self):
        for _ in range(5):
            self.open("/thief")
            self.call("login", submit=False)
            self.assertFalse(self.failed, self.text)
            self.assertEqual(
                self.js("username.value + ' ' + password.value.length"), "someone %d" % len(SECRET)
            )

    def test_a_password_the_page_repeats_is_hidden_in_text_and_pictures(self):
        self.open("/copies")
        self.call("login", submit=False)
        self.assertIn("[hidden]", self.text)
        dots = "getComputedStyle(%s).webkitTextSecurity"
        self.assertEqual(self.js(dots % "echo"), "disc")
        # A copy in another box causes nothing the page could notice. It is
        # covered before a picture is taken.
        self.call("browser", image=True)
        self.assertEqual(len(self.pictures), 1)
        self.assertEqual(self.js(dots % "other"), "disc")
        self.assertEqual(self.js(dots % "host.shadowRoot.querySelector('b')"), "disc")
        self.assertEqual(self.js(dots % "username"), "none")
        self.assertIn("[hidden]", self.js("password.value"))

    def test_the_eye_button_shows_dots(self):
        self.open("/reveal")
        self.call("login", submit=False)
        self.call("browser", steps=[{"eval": "eye.click(); password.type"}], image=True)
        self.assertIn("eval: text", self.text)
        self.assertEqual(self.js("getComputedStyle(password).webkitTextSecurity"), "disc")

    def test_what_cannot_be_filled_is_said_and_nothing_is_typed(self):
        for path, args, words in (
            ("/search", {}, "no sign-in field"),
            ("/plain", dict(password="#email"), "not a password box"),
            ("/plain", dict(username="#nowhere"), "not on the page"),
            ("/plain", dict(username="[[["), "not a valid CSS selector"),
            ("/two", dict(password=True), "Several fields fit"),
            ("/short", dict(password=True), "longer than the field"),
            ("/refuse", dict(password=True), "did not keep"),
            ("/foreign", {}, "no sign-in field"),
            ("/thief", dict(account="nobody"), "No login saved in Bitwarden"),
            ("/thief", dict(site="x"), "wrong argument"),
        ):
            self.open(path)
            self.call("login", **args)
            self.assertTrue(self.failed, (path, args, self.text))
            self.assertIn(words, self.text)
        self.assertEqual(Site.posted, [])

    def test_a_password_stays_with_its_site(self):
        self.open("/thief", "http://127.0.0.1:%d" % self.server.server_port)
        self.call("login")
        self.assertIn("No login saved", self.text)

    def test_a_form_in_a_frame_of_the_same_site(self):
        self.open("/frame")
        self.call("login", submit=False)
        self.assertFalse(self.failed, self.text)
        self.assertEqual(
            self.js("f.contentDocument.getElementById('pass').value.length"), str(len(SECRET))
        )
        self.open("/frame")
        self.call("login", password="#f >> #pass", submit=False)
        self.assertFalse(self.failed, self.text)

    def test_a_code_goes_into_a_row_of_boxes_and_one_from_the_user_too(self):
        self.open("/boxes")
        self.call("login")
        self.assertFalse(self.failed, self.text)
        self.assertRegex(Site.posted[-1][1], r"^\d{6}$")
        self.open("/boxes")
        self.call("login", code_value="123 456")
        self.assertEqual(Site.posted[-1][1], "123456")
        self.call("login", code_value="x")
        self.assertIn("3 to 12", self.text)

    def test_a_new_account(self):
        self.open("/signup")
        self.call("new_login", username="new@example.org", length=20)
        item = re.search(r"item (\S+)\.", self.text)[1]
        self.call("browser", steps=[{"eval": "email.value = 'new@example.org'"}])
        self.call("login", item=item, password=True)
        self.assertIn("They match, 20", self.text)
        self.assertIn("Not submitted", self.text)
        saved = [i for i in json.loads(self.vault.read_text()) if i["id"] == item][0]["login"]
        self.assertEqual((saved["username"], len(saved["password"])), ("new@example.org", 20))
        self.assertNotIn(saved["password"], self.text)
        self.call("new_login", username="new@example.org")
        self.assertIn("already saved", self.text)

    def test_a_passkey_is_made_kept_and_used(self):
        self.open("/passkeys")
        self.call("passkey", click="#use")
        self.assertIn("No passkey for this site", self.text)
        self.call("passkey", click="#make")
        self.assertIn("made true", self.text)
        kept = json.loads(self.vault.read_text())[0]["login"]["fido2Credentials"]
        self.assertEqual((len(kept), kept[0]["rpId"]), (1, "localhost"))
        self.assertNotIn(kept[0]["keyValue"], self.text)
        self.open("/passkeys")
        self.js("window.before = navigator.credentials.get; 1")
        self.call("passkey", click="#use")
        self.assertIn("verified true", self.text)
        # What the page had before (the browser's, or an extension's) is back.
        self.assertEqual(self.js("String(navigator.credentials.get === before)"), "true")

    def test_nothing_to_click(self):
        self.open("/plain")
        self.call("passkey", click="#nowhere")
        self.assertIn("not on the page", self.text)

    def test_a_locked_vault_is_reported(self):
        self.unlock("short")
        self.addCleanup(self.unlock, "stand-in-session-for-tests-only")
        self.open("/reveal")
        self.call("login", account="someone")
        self.assertIn("locked", self.text)


class WithoutHandshake(Whole):
    """The same with protocol 2026-07-28, where nothing is agreed beforehand."""

    META = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    }

    @classmethod
    def hello(cls):
        return cls.rpc("server/discover")

    def call(self, tool, **args):
        text = super().call(tool, **args)
        self.assertNotIn("metadata", text)
        return text


if __name__ == "__main__":
    unittest.main(verbosity=1)
