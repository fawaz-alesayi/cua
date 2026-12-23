"""Password managers other than Bitwarden, each through its own open-source
command line tool: Proton Pass (`pass-cli`) and KeePassXC (`keepassxc-cli`).

Both answer with rows in the shape vault.py uses for Bitwarden's, so that the
rules about sites, accounts and confirmations are the same for all. Neither
tool can store a passkey, so none is ever created with them."""

import base64
import json
import os
import re
import shutil
import stat
import subprocess as sp
import uuid
import xml.etree.ElementTree as xml
from pathlib import Path
from urllib.parse import urlsplit

import host
import keep
import settings
from host import GuardError, require
from settings import ROOT

HOME = Path.home()
# The object identifier of the curve P-256, as it appears in a private key.
P256 = bytes.fromhex("2a8648ce3d030107")


def label():
    return settings.PASSWORDS[settings.load()["passwords"]]


def places(name):
    """Where a tool may be: where `connect` found it, else where such tools
    usually are. An update of Node.js moves Bitwarden's, for one."""
    known = settings.load()["tools"].get(name)
    if known:
        yield Path(known)
    if found := shutil.which(name):
        yield Path(found)
    if not host.WINDOWS:
        for folder in ("/opt/homebrew/bin", "/usr/local/bin", str(HOME / ".local/bin")):
            yield Path(folder) / name
        yield from sorted((HOME / ".nvm/versions/node").glob("*/bin/" + name), reverse=True)


def tool(name):
    """The path of a command line tool that nobody else could have changed."""
    for path in places(name):
        if safe(path):
            return str(path)
    raise GuardError("vault_cli_missing")


def safe(path):
    try:
        st = path.stat()
        good = path.is_absolute() and stat.S_ISREG(st.st_mode)
        if not host.WINDOWS:
            good = good and st.st_uid in (0, os.getuid()) and not st.st_mode & 0o022
        return good
    except OSError:
        return False


def environment(**more):
    if host.WINDOWS:
        names = (
            "SystemRoot",
            "SystemDrive",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "TEMP",
            "TMP",
        )
        base = {k: os.environ[k] for k in names if k in os.environ}
        base["PATH"] = base.get("SystemRoot", r"C:\Windows") + r"\System32"
    else:
        base = {"HOME": str(HOME), "PATH": "/usr/bin:/bin"}
        # Linux: where the desktop's keyring listens.
        for name in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
            if name in os.environ:
                base[name] = os.environ[name]
    return dict(base, LANG="en_US.UTF-8", **more)


def run(command, data=None, env=None, timeout=60):
    """(exit code, output, the tool's own one-line reason)."""
    done = sp.run(
        command,
        check=False,
        input=data,
        stdin=sp.DEVNULL if data is None else None,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        cwd=HOME,
        env=env or environment(),
        timeout=timeout,
        **host.SPAWN,
    )
    return (
        done.returncode,
        done.stdout.decode(errors="replace"),
        done.stderr.decode(errors="replace"),
    )


def saved_for(row, origin, name):
    """Whether a login may be offered on this page. The page's host must be the
    saved one or lie below it; `www.` in what was saved does not count. (There
    is no list of public suffixes here, so a sibling such as another customer's
    subdomain of a hosting service is never taken for the same site.)"""
    for entry in row["login"]["uris"]:
        raw = entry.get("uri") or ""
        try:
            u = urlsplit(raw if "://" in raw else "https://" + raw)
            other, port = (u.hostname or "").lower().rstrip("."), u.port
        except ValueError:
            continue
        if not other:
            continue
        if name in ("localhost", "127.0.0.1"):
            if u.scheme == "http" and "http://%s:%s" % (other, port) == origin:
                return True
            continue
        if u.scheme != "https" and "://" in raw or port not in (None, 443):
            continue
        if other == name:
            return True
        below = other.removeprefix("www.")
        if (
            not entry.get("exact")
            and "." in below
            and (name == below or name.endswith("." + below))
        ):
            return True
    return False


class ProtonPass:
    """`pass-cli`, with a personal access token the owner made for it. It has
    its own session folder here, apart from one the owner may use."""

    token = "proton-pass-token"
    key = "proton-pass-key"
    names = (token, key)

    def __init__(self):
        self.seen = {}

    def env(self):
        secret = keep.get(self.key)
        require(secret, "vault_locked")
        return environment(
            PROTON_PASS_SESSION_DIR=str(ROOT / "proton-pass"),
            PROTON_PASS_KEY_PROVIDER="env",
            PROTON_PASS_ENCRYPTION_KEY=secret,
            PROTON_PASS_AGENT_REASON="Signing in to a website for the owner",
            PROTON_PASS_NO_UPDATE_CHECK="1",
            PROTON_PASS_DISABLE_TELEMETRY="1",
        )

    def log_in(self):
        token = keep.get(self.token)
        require(token, "vault_locked")
        (ROOT / "proton-pass").mkdir(mode=0o777 if host.WINDOWS else 0o700, exist_ok=True)
        env = dict(self.env(), PROTON_PASS_PERSONAL_ACCESS_TOKEN=token)
        code, _, _ = run([tool("pass-cli"), "login"], env=env, timeout=90)
        require(code == 0, "vault_locked")

    def ask(self, *args, data=None):
        """One command. The session of a token ends after two hours: it is
        renewed when a command fails and there is no session any more."""
        command = [tool("pass-cli"), *args]
        code, out, why = run(command, data, self.env(), 90)
        if code != 0 and "agent session" not in why:
            alive, _, _ = run([tool("pass-cli"), "info"], env=self.env())
            if alive != 0:
                self.log_in()
                code, out, why = run(command, data, self.env(), 90)
        if code != 0:
            raise GuardError(
                "vault_agent_session" if "agent session" in why else "vault_request_failed"
            )
        return out

    def vaults(self):
        return json.loads(self.ask("vault", "list", "--output", "json"))["vaults"]

    def check(self):
        self.vaults()

    def rows(self):
        out = []
        for one in self.vaults():
            share = ["--share-id", one["share_id"]]
            listing = ["item", "list", *share, "--filter-type", "login", "--filter-state", "active"]
            listing += ["--output", "json"]
            try:
                items = json.loads(self.ask(*listing, "--show-secrets"))["items"]
            except GuardError as ex:
                if str(ex) != "vault_agent_session":
                    raise
                # A token made with `pass-cli agent create` may only open
                # items one by one, and each opening is on record.
                items = [
                    self.view(one["share_id"], i["id"])
                    for i in json.loads(self.ask(*listing))["items"]
                ]
            out += [self.row(i) for i in items]
        return [r for r in out if r]

    def view(self, share, item):
        reply = self.ask("item", "view", "--share-id", share, "--item-id", item, "--output", "json")
        return json.loads(reply)["item"]

    @staticmethod
    def row(item):
        content = item["content"]
        login = content["content"].get("Login")
        if not login:
            return None
        modes = {u.get("url"): u.get("mode") for u in login.get("autofill_urls") or []}
        return dict(
            id=item["id"],
            type=1,
            name=content["title"],
            login=dict(
                username=login.get("username") or login.get("email") or "",
                password=login.get("password") or "",
                totp=login.get("totp_uri") or "",
                uris=[
                    dict(uri=u, exact=modes.get(u) == "Exact")
                    for u in {*login.get("urls", []), *modes}
                    if u and modes.get(u) != "Never"
                ],
                fido2Credentials=[],
            ),
        )

    def create(self, origin, name, username, password, _length, _symbols):
        vaults = self.vaults()
        wanted = settings.load()["protonVault"]
        target = [v for v in vaults if v["name"] == wanted] if wanted else vaults[:1]
        require(target, "vault_request_failed")
        mail = "@" in username
        item = dict(
            title=name, username=None if mail else username, email=username if mail else None
        )
        item.update(password=password, urls=[origin])
        made = self.ask(
            *(
                "item",
                "create",
                "login",
                "--share-id",
                target[0]["share_id"],
                "--from-template",
                "-",
            ),
            data=json.dumps(item).encode(),
        )
        return made.strip().splitlines()[-1]


class KeePassXC:
    """`keepassxc-cli` on the owner's own database file."""

    secret = "keepassxc-password"

    def command(self, action, *more):
        config = settings.load()
        database = Path(config["keepassxcDatabase"] or "/nonexistent")
        require(database.is_file(), "vault_file_missing")
        password = keep.get(self.secret)
        opened = ["-k", config["keepassxcKeyFile"]] if config["keepassxcKeyFile"] else []
        require(password or opened, "vault_locked")
        if not password:
            opened.append("--no-password")
        command = [tool("keepassxc-cli"), action, *opened, *more, str(database)]
        return command, (password + "\n").encode() if password else b""

    def check(self):
        self.export()

    def export(self):
        command, password = self.command("export", "-f", "xml")
        code, out, why = run(command, password, timeout=90)
        require(code == 0, "vault_locked" if "credentials" in why else "vault_request_failed")
        return xml.fromstring(out)

    def rows(self):
        whole = self.export()
        bin_id = whole.findtext("Meta/RecycleBinUUID")
        out = []

        def visit(group):
            if bin_id and group.findtext("UUID") == bin_id:
                return
            for entry in group.findall("Entry"):
                fields = {
                    s.findtext("Key"): s.findtext("Value") or "" for s in entry.findall("String")
                }
                if row := self.row(entry.findtext("UUID"), fields):
                    out.append(row)
            for inner in group.findall("Group"):
                visit(inner)

        for group in whole.findall("Root/Group"):
            visit(group)
        return out

    @staticmethod
    def row(ident, fields):
        if fields.get("BrowserHideEntry", "").lower() == "true":
            return None
        links = [fields.get("URL", "")] + [v for k, v in fields.items() if k.startswith("KP2A_URL")]
        return dict(
            id=str(uuid.UUID(bytes=base64.b64decode(ident))),
            type=1,
            name=fields.get("Title", ""),
            login=dict(
                username=fields.get("UserName", ""),
                password=fields.get("Password", ""),
                totp=fields.get("otp", ""),
                # KeePassXC: an address in quotation marks means exactly this one.
                uris=[dict(uri=u.strip('"'), exact=u.startswith('"')) for u in links if u],
                fido2Credentials=KeePassXC.passkey(fields),
            ),
        )

    @staticmethod
    def passkey(fields):
        def value(name):
            return fields.get("KPEX_PASSKEY_" + name) or ""

        pem = re.sub(r"-----[A-Z ]+-----|\s", "", value("PRIVATE_KEY_PEM"))
        try:
            der = base64.b64decode(pem, validate=True)
        except ValueError:
            return []
        if not value("CREDENTIAL_ID") or P256 not in der:
            return []
        return [
            dict(
                credentialId="b64." + value("CREDENTIAL_ID"),
                keyType="public-key",
                keyAlgorithm="ECDSA",
                keyCurve="P-256",
                keyValue=base64.urlsafe_b64encode(der).rstrip(b"=").decode(),
                rpId=value("RELYING_PARTY"),
                userHandle=value("USER_HANDLE") or None,
                userName=value("USERNAME") or fields.get("UserName") or None,
                counter="0",
                discoverable="true",
            )
        ]

    def create(self, origin, name, username, _password, length, symbols):
        # The tool makes the password itself, so it never leaves the database
        # before it is filled in.
        plain = re.sub(r"[/\\]", " ", "%s (%s)" % (name, username))
        # Two entries of a group cannot have the same name.
        taken, title = {r["name"] for r in self.rows()}, plain
        for number in range(2, 100):
            if title not in taken:
                break
            title = "%s %d" % (plain, number)
        kinds = ["-l", "-U", "-n", *(["-s"] if symbols else []), "--every-group"]
        command, password = self.command(
            "add", "-u", username, "--url", origin, "-g", "-L", str(length), *kinds
        )
        code, _, why = run([*command, title], password, timeout=90)
        require(code == 0, "vault_locked" if "credentials" in why else "vault_request_failed")
        found = [r for r in self.rows() if r["name"] == title]
        require(len(found) == 1, "vault_request_failed")
        return found[0]["id"]


_made = {}


def passwords():
    """The chosen password manager, or None for Bitwarden (see vault.py)."""
    chosen = settings.load()["passwords"]
    if chosen not in _made:
        _made[chosen] = {"proton-pass": ProtonPass, "keepassxc": KeePassXC}.get(
            chosen, lambda: None
        )()
    return _made[chosen]
