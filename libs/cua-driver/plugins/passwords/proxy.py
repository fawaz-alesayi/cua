"""The plugin: an MCP server that is the driver's own, with sign-in added.

It starts `cua-driver mcp` and passes everything through in both directions.
What it adds: three tools (login, new_login, passkey), which put saved values
into the page through the driver's own browser tool on the same connection, and
the removal of those values from everything that comes back afterwards.
"""

import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote

import codes
import host
import settings
import vault
import words
from host import GuardError, require

HERE = Path(__file__).resolve().parent
PAGE = (HERE / "page.js").read_text(encoding="utf-8")
PASSKEYS = (HERE / "passkeys.js").read_text(encoding="utf-8")
OURS = {tool["name"] for tool in words.TOOLS}
PREFIX = "passwords-"
REPLY = re.compile(r"@@(\{.*\})@@", re.S)
# Since protocol 2026-07-28 there is no handshake: each request says again what
# the client speaks, and the driver refuses one that does not.
SPEAKS = "io.modelcontextprotocol/"
TAB = re.compile(r"^Tabs: \*(t\d+)\b", re.M)
STEP = re.compile(r"^(?:\d+\. (?:eval|cdp|tab|open|close|show)\b|\d+/\d+ OK,)")
# Texted codes: how far back one may have come for this sign-in.
RECENT = 180
CODE_LIFE = 600


def driver():
    """The driver's program: the one named, else this fork's, else the released one."""
    if host.WINDOWS:
        programs = Path(os.environ.get("LOCALAPPDATA") or "") / "Programs/Cua"
    for name in (os.environ.get("CUA_DRIVER"), "cua-driver-local", "cua-driver"):
        if not name:
            continue
        usual = Path.home() / ".local/bin" / name
        if host.WINDOWS:
            usual = programs / name / "bin" / (name + ".exe")
        if found := shutil.which(name) or shutil.which(str(usual)):
            return found
    raise SystemExit(
        "cua-passwords: cua-driver was not found. Install it, or set CUA_DRIVER to its path."
    )


def spelled(value):
    """The forms a value can take in what comes back."""
    quoted = json.dumps(value)[1:-1]
    markup = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    plain = json.dumps(value, ensure_ascii=False)[1:-1]
    return {value, quoted, plain, json.dumps(quoted)[1:-1], quote(value, safe=""), markup}


class Hidden:
    """The values that were filled in, each with the site it belongs to."""

    def __init__(self):
        self.values = {}

    def add(self, value, origin, code=False):
        if code:
            # Short digits turn up in ordinary text too, so only for a while.
            form = re.compile(r"(?<![0-9A-Za-z])" + re.escape(value) + r"(?![0-9A-Za-z])")
            self.values[value] = (origin, time.monotonic() + CODE_LIFE, [form])
        elif len(value) >= 4:
            forms = [
                re.compile(re.escape(f)) for f in sorted(spelled(value), key=len, reverse=True)
            ]
            self.values[value] = (origin, None, forms)

    def current(self):
        now = time.monotonic()
        return {v: k for v, k in self.values.items() if k[1] is None or k[1] > now}

    def of(self, origin):
        return [value for value, (site, _, _) in self.current().items() if site == origin]

    def clean(self, data):
        """Anything the driver says, without the values. Pictures are handled
        before they are taken (see Plugin.picture)."""
        known = [form for _, _, forms in self.current().values() for form in forms]
        return self._clean(data, known) if known else data

    def _clean(self, data, known):
        if isinstance(data, str):
            for form in known:
                data = form.sub("[hidden]", data)
            return data
        if isinstance(data, list):
            return [self._clean(x, known) for x in data]
        if isinstance(data, dict):
            if data.get("type") == "image":
                return data
            return {self._clean(k, known): self._clean(v, known) for k, v in data.items()}
        return data


class Browser:
    """The driver's browser tool, used on the agent's own connection."""

    def __init__(self, ask):
        self.ask = ask
        self.at = None

    def whole(self):
        """The page as it is now, all of it. The driver only shows what changed
        since the last look, and by now the last look was ours, not the agent's."""
        return self.call(tab=self.at).view if self.at else []

    def call(self, steps=None, tab=None, **more):
        args = dict(more)
        if steps:
            args["steps"] = steps
        if tab:
            args["tab"] = tab
        turn = Turn(self.ask("tools/call", dict(name="browser", arguments=args)))
        if found := TAB.search(turn.text):
            self.at = found[1]
        return turn

    def run(self, source, *args, tab=None):
        """One of our functions in the page; its answer, or None if it gave none."""
        code = "(%s)(%s)" % (source, ", ".join(json.dumps(a) for a in args))
        return self.call([{"eval": code}], tab)


class Turn:
    """What one browser call brought back."""

    def __init__(self, result):
        self.content = result.get("content") or []
        self.failed = bool(result.get("isError"))
        texts = [c.get("text", "") for c in self.content if c.get("type") == "text"]
        self.said = next((m for t in texts if (m := REPLY.search(t))), None)
        self.navigated = any(t.endswith("eval: navigated") for t in texts)
        self.text = "\n".join(texts)
        # Without the lines about our own steps.
        self.view = [
            c for c in self.content if c.get("type") != "text" or not STEP.match(c.get("text", ""))
        ]

    def answer(self):
        try:
            found = json.loads(self.said[1]) if self.said else None
        except ValueError:
            return None
        return found if isinstance(found, dict) else None


class Refused(Exception):
    """The driver itself said no. Its own words go to the agent."""

    def __init__(self, turn):
        super().__init__()
        self.turn = turn


TYPES = {"string": str, "boolean": bool, "integer": int}


def check(name, args):
    """Only the arguments the tool has, each of a type it takes."""
    schema = next(t for t in words.TOOLS if t["name"] == name)["inputSchema"]
    known = schema["properties"]
    require(isinstance(args, dict) and set(args) <= set(known), "bad_request")
    require(set(schema.get("required", ())) <= set(args), "bad_request")
    for key, value in args.items():
        kinds = known[key]["type"]
        kinds = kinds if isinstance(kinds, list) else [kinds]
        require(type(value) in [TYPES[k] for k in kinds], "bad_request")


class Plugin:
    def __init__(self, ask):
        self.browser = Browser(ask)
        self.hidden = Hidden()
        self.lock = threading.Lock()
        self.fresh = set()
        self.began = 0.0

    # ---- pages ------------------------------------------------------------------

    def look(self, want, tab=None, fresh=False):
        """(origin, {field: "ok" or a reason}) for the page in the tab."""
        turn = self.browser.run(PAGE, {"do": "look", "want": want, "fresh": fresh}, tab=tab)
        found = turn.answer()
        if not found or not isinstance(found.get("fields"), dict):
            if turn.failed and not turn.said:
                raise Refused(turn)
            raise GuardError("no_reply")
        return str(found.get("origin")), found["fields"]

    def put(self, origin, kind, value, at, tab, fresh=False):
        # Remembered before it is sent: from then on nothing can show it.
        if kind != "username":
            self.hidden.add(value, origin, kind == "code")
        order = {
            "do": "fill",
            "kind": kind,
            "at": at,
            "value": value,
            "origin": origin,
            "fresh": fresh,
        }
        turn = self.browser.run(PAGE, order, tab=tab)
        said = turn.answer()
        if said is None:
            # Many pages go on by themselves with the last digit of a code.
            require(kind == "code" and turn.navigated, "no_reply")
        elif said.get("error"):
            raise GuardError(said["error"] if said["error"] in words.FAILURES else "no_reply")

    def enter(self, tab):
        key = dict(key="Enter", code="Enter", windowsVirtualKeyCode=13, nativeVirtualKeyCode=13)
        return self.browser.call(
            [
                {"cdp": "Input.dispatchKeyEvent", "params": dict(key, type="keyDown", text="\r")},
                {"cdp": "Input.dispatchKeyEvent", "params": dict(key, type="keyUp")},
                {"eval": "new Promise((done) => setTimeout(() => done('ok'), 1500))"},
            ],
            tab,
        )

    # ---- tools ------------------------------------------------------------------

    def login(self, args):
        tab, account, item = args.get("tab"), args.get("account"), args.get("item")
        given = args.get("code_value")
        if given is not None:
            given = re.sub(r"[\s-]", "", str(given))
            require(re.fullmatch(r"[0-9A-Za-z]{3,12}", given), "bad_code")
        fresh = item in self.fresh
        asked = {k: args[k] for k in ("username", "password", "code") if args.get(k)}
        if given and "code" not in asked:
            asked = {"code": True}
        auto = not asked
        want = [
            dict(kind=k, at=v if isinstance(v, str) else None, sure=auto)
            for k, v in (asked or dict.fromkeys(("username", "password", "code"), True)).items()
        ]
        origin, fields = self.look(want, tab, fresh)
        vault.site(origin)
        if auto:
            ready = {k: True for k, state in fields.items() if state in ("ok", "ok_filled")}
            # Next to a password box, a field that sounds like a code is not one.
            if "password" in ready:
                ready.pop("code", None)
            if "code" in ready:
                ready = {"code": True}
            # A name that is there already may be the user's choice.
            if fields.get("username") == "ok_filled" and len(ready) > 1:
                ready.pop("username", None)
            if not ready:
                unclear = [s for s in fields.values() if s == "target_many"]
                raise GuardError(unclear[0] if unclear else "no_fields")
            asked = ready
        for kind in asked:
            if not fields.get(kind, "no_reply").startswith("ok"):
                raise GuardError(fields[kind] if fields.get(kind) in words.FAILURES else "no_reply")
        spend = None
        done = []
        for kind, at in asked.items():
            if kind == "code":
                value, spend = (given, None) if given else self.code(origin, account, item)
            else:
                value = vault.credential(origin, kind, account, item)
                self.began = time.time()
            self.put(origin, kind, value, at if isinstance(at, str) else None, tab, fresh)
            if spend:
                spend()
            done.append(kind)
        filled = "Filled in " + " and ".join(done)
        if args.get("submit", not fresh):
            self.enter(tab)
            filled += ", then pressed Enter."
        else:
            filled += ". Not submitted."
        return self.reply(filled)

    def code(self, origin, account, item):
        """A saved one-time code, else one that is texted. And what to call
        once it is in the page."""
        try:
            return vault.credential(origin, "totp", account, item), None
        except GuardError as ex:
            if str(ex) != "unsupported_otp" or not codes.source("messages"):
                raise
        since = self.began if time.time() - self.began < RECENT else time.time() - RECENT
        return vault.texted(origin, since)

    def new_login(self, args):
        origin, _ = self.look([], args.get("tab"))
        length = args.get("length", 24)
        made = vault.register(
            origin, args.get("username"), length, args.get("symbols", True), args.get("name")
        )
        self.fresh.add(made)
        return self.reply(
            "Saved a new login with a strong password as item %s. Fill it in with login: item, password:true, "
            "submit:false." % made
        )

    def passkey(self, args):
        tab, account, item = args.get("tab"), args.get("account"), args.get("item")
        origin, _ = self.look([], tab)
        found, _ = vault.passkeys(origin, account, item)
        key = "k" + secrets.token_hex(16)
        ask = lambda **order: self.browser.run(PASSKEYS, key, order, tab=tab)  # noqa: E731
        answered, failed = 0, None
        with Authenticator(found, vault.can_save_passkeys()) as keys:
            try:
                ask()
                if args.get("click"):
                    self.press(args["click"], tab)
                until = time.monotonic() + 30
                while time.monotonic() < until:
                    # On a page that came since, this puts our function there.
                    state = ask().answer()
                    if state and state.get("request") and state.get("top") is True:
                        reply, failed = self.sign(keys, state, account, item)
                        ask(reply=reply)
                        answered += 1
                        # Some sites ask twice, or go on to a page of their own.
                        until = min(until, time.monotonic() + 3)
                    else:
                        time.sleep(0.2)
            finally:
                ask(stop=True)
        if not answered:
            raise GuardError("passkey_not_asked")
        if failed:
            raise GuardError(failed)
        return self.reply("Answered the site's passkey request with {vault}.")

    def sign(self, keys, state, account, item):
        """(the answer for the page, why there is none)."""
        origin, request = str(state.get("origin")), state["request"]
        before = {c["credentialId"]: c["signCount"] for c in keys.held}
        reply = keys.ask(op="answer", request=request, origin=origin)
        if not reply.get("ok"):
            making = request.get("kind") == "create"
            if making and not vault.can_save_passkeys():
                return reply, "passkey_not_kept"
            return reply, "passkey_failed" if making or keys.held else "no_saved_passkey"
        # Kept in the vault before the site hears of it: an account must never
        # depend on a key that is lost.
        for one in keys.held:
            if before.get(one["credentialId"]) != one["signCount"]:
                try:
                    vault.save_passkey(origin, one, account, item)
                except GuardError as ex:
                    if one["credentialId"] not in before:
                        return dict(error="NotAllowedError", message="Not allowed."), str(ex)
        return dict(ok=reply["ok"]), None

    def press(self, path, tab):
        turn = self.browser.run(
            "(path) => { const parts = path.split(/ (>>>|>>) /); let roots = [document], found = [];"
            " for (let i = 0; i < parts.length; i += 2) { found = roots.flatMap((r) => [...r.querySelectorAll(parts[i])]);"
            " roots = found.map((el) => parts[i + 1] === '>>>' ? el.shadowRoot : el.contentDocument).filter(Boolean); }"
            " if (found.length === 1) found[0].click();"
            " return '@@' + JSON.stringify({ found: found.length }) + '@@'; }",
            path,
            tab=tab,
        )
        said = turn.answer()
        if said is None:
            require(turn.navigated, "bad_selector")
        else:
            require(said.get("found"), "target_missing")
            require(said["found"] == 1, "target_many")

    def reply(self, text, failed=False):
        """What to tell the agent, and the page it is looking at."""
        try:
            view = self.browser.whole()
        except GuardError:
            view = []
        return dict(isError=failed, content=[dict(type="text", text=words.named(text)), *view])

    def tool(self, name, args):
        with self.lock:
            self.browser.at = None
            try:
                check(name, args)
                return getattr(self, name)(args)
            except GuardError as ex:
                return self.reply(words.failure(str(ex)), failed=True)
            except Refused as ex:
                return dict(isError=True, content=ex.turn.content)

    # ---- pictures ---------------------------------------------------------------

    def picture(self, args):
        """A browser call that wants a picture after something was filled in.
        First the agent's steps, then everything that shows a value is covered,
        and only then the picture is taken."""
        with self.lock:
            options = {k: args[k] for k in ("image", "format", "quality", "max_width") if k in args}
            first = self.browser.ask(
                "tools/call",
                dict(name="browser", arguments={k: v for k, v in args.items() if k not in options}),
            )
            if first.get("isError"):
                return first
            try:
                origin, _ = self.look([])
                values = self.hidden.of(origin)
                steps = None
                if values:
                    cover = {"do": "cover", "values": values, "origin": origin}
                    steps = [{"eval": "(%s)(%s)" % (PAGE, json.dumps(cover))}]
                turn = self.browser.call(steps, **options)
                covered = not values or (turn.answer() or {}).get("done")
            except (GuardError, Refused):
                covered = False
            if covered:
                first["content"] += [c for c in turn.content if c.get("type") == "image"]
            else:
                first["content"].append(
                    dict(
                        type="text",
                        text="No picture: the page changed while it was checked for a password. Ask again.",
                    )
                )
            return first


class Authenticator:
    """authenticator.cjs in a process of its own, for one passkey call."""

    def __init__(self, credentials, keeps):
        self.credentials, self.keeps, self.held = credentials, keeps, []

    def __enter__(self):
        node = host.node()
        require(node, "node_missing")
        self.process = subprocess.Popen(
            [node, str(HERE / "authenticator.cjs")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            **host.SPAWN,
        )
        self.ask(op="arm", credentials=self.credentials, keeps=self.keeps)
        return self

    def ask(self, **order):
        try:
            self.process.stdin.write(json.dumps(order) + "\n")
            self.process.stdin.flush()
            reply = json.loads(self.process.stdout.readline())
        except (OSError, ValueError):
            raise GuardError("passkey_failed") from None
        self.held = reply.pop("credentials")
        return reply

    def __exit__(self, *_):
        self.process.kill()
        self.process.wait()


class Server:
    """The two connections and what passes between them."""

    def __init__(self, command):
        self.child = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            **host.SPAWN,
        )
        self.out, self.into = threading.Lock(), threading.Lock()
        self.waiting, self.listing, self.starting = {}, set(), set()
        self.number = 0
        self.speaks = {}
        self.plugin = Plugin(self.ask)

    def send(self, message):
        with self.out:
            sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    def forward(self, message):
        with self.into:
            self.child.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
            self.child.stdin.flush()

    def ask(self, method, params, timeout=90):
        """A request of our own to the driver."""
        with self.into:
            self.number += 1
            ident = PREFIX + str(self.number)
        box = self.waiting[ident] = queue.Queue()
        if self.speaks:
            params = dict(params, _meta=self.speaks)
        try:
            self.forward(dict(jsonrpc="2.0", id=ident, method=method, params=params))
            reply = box.get(timeout=timeout)
        except (queue.Empty, OSError):
            raise GuardError("no_reply") from None
        finally:
            self.waiting.pop(ident, None)
        if "result" not in reply:
            text = str((reply.get("error") or {}).get("message") or "")
            return dict(isError=True, content=[dict(type="text", text=text)])
        return reply["result"]

    def from_driver(self):
        for line in self.child.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            ident = message.get("id")
            if isinstance(ident, str) and ident in self.waiting and "method" not in message:
                self.waiting[ident].put(message)
                continue
            token = (
                (message.get("params") or {}) if isinstance(message.get("params"), dict) else {}
            ).get("progressToken")
            if isinstance(token, str) and token.startswith(PREFIX):
                continue
            result = message.get("result")
            if isinstance(result, dict) and "method" not in message:
                if ident in self.listing and not result.get("nextCursor"):
                    result["tools"] = [*(result.get("tools") or []), *words.named(words.TOOLS)]
                if ident in self.starting:
                    result["instructions"] = (
                        (result.get("instructions") or "") + "\n\n" + words.INSTRUCTIONS
                    )
                self.listing.discard(ident)
                self.starting.discard(ident)
            self.send(self.plugin.hidden.clean(message))
        # The driver is gone, and so is this server.
        os._exit(self.child.wait() or 0)

    def answer(self, ident, job, *args):
        modern = bool(self.speaks)

        def run():
            try:
                result = job(*args)
            except GuardError as ex:
                result = dict(
                    isError=True, content=[dict(type="text", text=words.failure(str(ex)))]
                )
            except Exception as ex:
                # The class only: an error's text can quote what it was about.
                text = "The password plugin failed (%s). Report it." % type(ex).__name__
                result = dict(isError=True, content=[dict(type="text", text=text)])
            if modern:
                result = dict(result, resultType="complete")
            self.send(self.plugin.hidden.clean(dict(jsonrpc="2.0", id=ident, result=result)))

        threading.Thread(target=run, daemon=True).start()

    def from_client(self):
        for line in sys.stdin:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            method, ident = message.get("method"), message.get("id")
            if ident is not None and method == "tools/list":
                self.listing.add(ident)
            if ident is not None and method in ("initialize", "server/discover"):
                self.starting.add(ident)
            if ident is not None and method == "tools/call":
                params = message.get("params") or {}
                said = params.get("_meta")
                said = said if isinstance(said, dict) else {}
                self.speaks = {k: v for k, v in said.items() if k.startswith(SPEAKS)}
                name, args = params.get("name"), params.get("arguments") or {}
                if name in OURS:
                    self.answer(ident, self.plugin.tool, name, args)
                    continue
                if name == "browser" and isinstance(args, dict) and args.get("image") is True:
                    if self.plugin.hidden.current():
                        self.answer(ident, self.plugin.picture, args)
                        continue
            self.forward(message)
        self.child.stdin.close()
        try:
            self.child.wait(5)
        except subprocess.TimeoutExpired:
            self.child.kill()


def serve(more):
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    command = [driver(), "mcp", *(more or ["--grant", "existing-profile"])]
    server = Server(command)
    threading.Thread(target=server.from_driver, daemon=True).start()
    server.from_client()
