"""One-time codes that are not saved with the password: from Ente Auth, and
codes texted to the owner's phone, as the Mac's Messages receives them.

A code is only ever given to the tab of the site it belongs to. For a texted
one that has to follow from the message itself or from its sender. If it does
not, the code is not used: a page must not be able to have a code of another
site, such as a bank, typed into it."""

import ctypes
import datetime
import json
import os
import re
import select
import signal
import time

import keep
import providers
import settings
from host import GuardError, require
from settings import MAC, ROOT

# ---- Ente Auth -----------------------------------------------------------------


class Ente:
    """`ente`, logged in once by the owner in a home of its own here."""

    key = "ente-key"

    def env(self):
        secret = keep.get(self.key)
        require(secret, "codes_locked")
        return providers.environment(ENTE_CLI_HOME=str(ROOT / "ente"), ENTE_CLI_VAULT_KEY=secret)

    def ask(self, *args):
        command = [providers.tool("ente"), "auth", "code", *args, "--json", "--no-input"]
        code, out, _ = providers.run(command, env=self.env(), timeout=45)
        if code != 0:
            # Without a connection the codes of the last sync still count.
            code, out, _ = providers.run([*command, "--offline"], env=self.env(), timeout=45)
        require(code == 0, "codes_locked")
        return json.loads(out)

    def check(self):
        self.ask("list", "--limit", "1")

    def code(self, host, username=None):
        found = self.ask("list", "--website", host)
        found = found if isinstance(found, list) else found.get("codes", [])
        found = [c for c in found if c.get("type") != "hotp"]
        if username and len(found) > 1:
            found = [c for c in found if (c.get("accountName") or "").lower() == username.lower()]
        require(found, "unsupported_otp")
        require(len(found) == 1, "ambiguous_code")
        shown = self.ask("view", found[0]["id"])
        until = shown.get("validUntil")
        if until and _when(until) - time.time() < 5:
            time.sleep(max(0, _when(until) - time.time()) + 0.3)
            shown = self.ask("view", found[0]["id"])
        return shown["otp"]


# ---- texted codes --------------------------------------------------------------

# Second-level parts under a country, as in example.com.sa.
SECOND = frozenset(
    "com net org gov edu co ac mil sch med pub info biz ne or go gob govt nic ltd plc me".split()
)
# Places where every customer has a subdomain: the name in front of these is
# not the site's.
SHARED = (
    "github.io gitlab.io pages.dev workers.dev vercel.app netlify.app web.app firebaseapp.com "
    "herokuapp.com azurewebsites.net cloudfront.net amazonaws.com blogspot.com myshopify.com "
    "wordpress.com wixsite.com weebly.com notion.site webflow.io glitch.me replit.app onrender.com "
    "fly.dev surge.sh trycloudflare.com ngrok.io ngrok-free.app ngrok.app sharepoint.com"
).split()
# Words such messages use about any site.
ORDINARY = frozenset(
    "code codes verify verification verified confirm password passcode one time otp pin your you the use "
    "using for from not never share with this that anyone minutes minute valid expires bank purchase "
    "account sms text message hello dear customer card amount payment pay login signin secure security "
    "please enter app online service support team new".split()
)
WORDS = re.compile(
    r"(?i)code|passcode|password|\bpin\b|\botp\b|verif|one.?time|رمز|كود|الرقم السري|كلمة المرور|كلمة السر|تحقق"
)
MONEY = r"(?:sar|sr|usd|eur|gbp|aed|egp|rs|inr|ريال|ر\.س|[$€£₹])"
CANDIDATE = re.compile(
    r"(?<![\w.,/:+*-])(?:[A-Za-z]{1,3}-)?(\d{3}[ -]\d{3}|\d{4,8})(?![\w/:%*]|[.,-]\d)"
)
LED = re.compile(
    "(?:"
    + WORDS.pattern.removeprefix("(?i)")
    + ")([^0-9\\n]{0,25}?)(?<![\\w.,/:+*-])(\\d{3}[ -]\\d{3}|\\d{4,8})(?!\\d)",
    re.I,
)
BOUND = re.compile(r"(?m)^\s*@([a-z0-9.-]+)\s+#([A-Za-z0-9]{3,12})\b")


def _when(text):
    if not isinstance(text, str):
        return 0.0  # no time given: as old as can be
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def _plain(text):
    """Arabic and Persian digits as ASCII ones; no invisible direction marks."""
    out = "".join(str("٠١٢٣٤٥٦٧٨٩".find(c)) if c in "٠١٢٣٤٥٦٧٨٩" else c for c in text)
    out = "".join(str("۰۱۲۳۴۵۶۷۸۹".find(c)) if c in "۰۱۲۳۴۵۶۷۸۹" else c for c in out)
    return re.sub(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]", "", out)


def read_code(text):
    """The one-time code a message contains, or None if there is none or it is
    not clear which number it is."""
    text = _plain(text)
    bound = BOUND.search(text)
    if bound:
        return bound[2]
    text = re.sub(r"https?://\S+", " ", text)
    words = [m.start() for m in WORDS.finditer(text)]
    if not words:
        return None
    found = []
    for m in CANDIDATE.finditer(text):
        before, after = text[: m.start()][-14:], text[m.end() :][:8]
        if re.search("(?i)" + MONEY + r"\s*$", before) or re.match("(?i)\\s*" + MONEY, after):
            continue
        if re.search(
            r"(?i)(ending|ends|card|account|بطاقة|حساب|تنتهي)( in| with| بـ| ب)?\W*$", before
        ):
            continue
        near = min(abs(m.start() - w) for w in words)
        found.append((near, re.sub(r"[ -]", "", m[1])))
    if not found:
        return None
    if len({c for _, c in found}) == 1:
        return found[0][1]
    # Several numbers: only one that a word for "code" leads up to.
    led = {re.sub(r"[ -]", "", m[2]) for m in LED.finditer(text)} & {c for _, c in found}
    return led.pop() if len(led) == 1 else None


def owner(host):
    """The part of a host its owner chose: `zatca` in login.zatca.gov.sa, and
    never something in front of it, which any page can have. "" if unclear."""
    parts = host.split(".")
    if len(parts) < 2 or any(host == s or host.endswith("." + s) for s in SHARED):
        return ""
    at = -3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND else -2
    return parts[at]


def belongs(host, sender, text):
    """Whether a message is about this site: True, False (it names another
    one) or None (it does not say)."""
    text = _plain(text)
    bound = BOUND.search(text)
    if bound:
        return host == bound[1] or host.endswith("." + bound[1])
    for site, senders in settings.load()["codeSenders"].items():
        if host == site or host.endswith("." + site):
            if sender.lower() in (s.lower() for s in senders):
                return True
    name = owner(host).replace("-", "")
    if len(name) < 3 or name in ORDINARY:
        return None
    said = re.findall(r"[a-z0-9]+", (sender + " " + text).lower())
    joined = {a + b for a, b in zip(said, said[1:], strict=False)}
    return True if name in said or name in joined else None


def run_as_itself(command, env, timeout):
    """macOS: start a program that answers for its own permissions. Otherwise
    the one that starts it does: Full Disk Access would have to be given to
    Python itself, so to every Python script, and again after each update."""
    libc = ctypes.CDLL(None, use_errno=True)
    attr, acts, pid = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_int()
    read, write = os.pipe()
    libc.posix_spawnattr_init(ctypes.byref(attr))
    libc.posix_spawn_file_actions_init(ctypes.byref(acts))
    try:
        require(libc.responsibility_spawnattrs_setdisclaim(ctypes.byref(attr), 1) == 0, "no_texts")
        libc.posix_spawn_file_actions_addopen(ctypes.byref(acts), 0, b"/dev/null", os.O_RDONLY, 0)
        libc.posix_spawn_file_actions_adddup2(ctypes.byref(acts), write, 1)
        libc.posix_spawn_file_actions_addopen(ctypes.byref(acts), 2, b"/dev/null", os.O_WRONLY, 0)
        argv = (ctypes.c_char_p * (len(command) + 1))(*[os.fsencode(c) for c in command], None)
        envp = (ctypes.c_char_p * (len(env) + 1))(
            *[os.fsencode(k + "=" + v) for k, v in env.items()], None
        )
        failed = libc.posix_spawn(
            ctypes.byref(pid), argv[0], ctypes.byref(acts), ctypes.byref(attr), argv, envp
        )
        require(failed == 0, "no_texts")
    except BaseException:
        os.close(read)
        raise
    finally:
        os.close(write)
        libc.posix_spawnattr_destroy(ctypes.byref(attr))
        libc.posix_spawn_file_actions_destroy(ctypes.byref(acts))
    out, until = b"", time.monotonic() + timeout
    try:
        while (left := until - time.monotonic()) > 0:
            if select.select([read], [], [], left)[0]:
                part = os.read(read, 65536)
                if not part:
                    break
                out += part
    finally:
        os.close(read)
        if time.monotonic() >= until:
            os.kill(pid.value, signal.SIGKILL)
        _, status = os.waitpid(pid.value, 0)
    return os.waitstatus_to_exitcode(status), out.decode(errors="replace")


class Messages:
    """`imsg`, which reads the Mac's own Messages database. It is only asked
    for what arrived since the sign-in began, and only a code leaves here."""

    used = set()

    def ask(self, *args, timeout=15):
        require(MAC, "no_texts")
        return run_as_itself([str(ROOT / "imsg/imsg"), *args], providers.environment(), timeout)

    def check(self):
        path = str(providers.HOME / "Library/Messages/chat.db")
        code, out = self.ask("database-check", "--db", path, "--json")
        require(code == 0 and '"ok":true' in out.replace(" ", ""), "no_texts")

    def lines(self, *args):
        code, out = self.ask(*args, "--json", "--no-contacts")
        require(code == 0, "no_texts")
        return [json.loads(line) for line in out.splitlines() if line.strip()]

    def since(self, moment):
        start = datetime.datetime.fromtimestamp(moment, datetime.timezone.utc)
        start = start.strftime("%Y-%m-%dT%H:%M:%SZ")
        found = []
        for chat in self.lines("chats", "--limit", "12"):
            if _when(chat.get("last_message_at")) < moment - 1:
                continue
            for m in self.lines(
                "history", "--chat-id", str(chat["id"]), "--start", start, "--limit", "10"
            ):
                if (
                    not m.get("is_from_me")
                    and m["guid"] not in self.used
                    and _when(m.get("created_at")) >= moment - 1
                ):
                    found.append(m)
        return sorted(found, key=lambda m: m["created_at"], reverse=True)

    def code(self, host, moment, wait):
        """The newest unused code for this site that arrived after `moment`,
        and what to call once it has been used."""
        until = time.monotonic() + wait
        unsure = False
        while True:
            for m in self.since(moment):
                sender, text = m.get("sender") or "", m.get("text") or ""
                code = read_code(text)
                if not code:
                    continue
                mine = belongs(host, sender, text)
                if mine:
                    return code, lambda guid=m["guid"]: self.used.add(guid)
                unsure = unsure or mine is None
            if time.monotonic() > until:
                raise GuardError("text_unsure" if unsure else "no_text_yet")
            time.sleep(1.5)


SOURCES = {"ente": Ente, "messages": Messages}


def source(name):
    """That source of codes, if the owner connected it."""
    return SOURCES[name]() if name in settings.load()["codes"] else None
