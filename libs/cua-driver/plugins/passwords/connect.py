"""`connect`: where passwords and one-time codes come from.

Every secret typed here goes to the system's own store (keep.py) or to the
other program, never onto a command line, the screen or into a file as it is."""

import base64
import contextlib
import getpass
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import host
import settings
from settings import MAC, ROOT, WINDOWS, save

NAMES = (*settings.PASSWORDS, *settings.CODES)
WHERE = {
    "bw": "https://bitwarden.com/help/cli/ (npm install -g @bitwarden/cli)",
    "pass-cli": "https://protonpass.github.io/pass-cli/get-started/installation/",
    "keepassxc-cli": "https://keepassxc.org/download/",
    "ente": "https://ente.com/help/cli/",
    "imsg": "https://imsg.sh (brew install steipete/tap/imsg)",
}
PLACES = {
    "keepassxc-cli": [
        "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli",
        str(Path.home() / "Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli"),
        r"C:\Program Files\KeePassXC\keepassxc-cli.exe",
    ],
}


class Stop(Exception):
    """Something the person has to put right first."""


def find(name):
    for place in (shutil.which(name), *PLACES.get(name, ())):
        if place and Path(place).is_file():
            return str(Path(place).resolve())
    raise Stop("%s was not found. Install it first: %s" % (name, WHERE[name]))


def with_tool(name, path):
    return dict(settings.load()["tools"], **{name: path})


def keeper():
    import keep

    return keep


@contextlib.contextmanager
def trying(message, *names):
    """Put settings and kept secrets back as they were if what is tried inside
    does not work: a slip must not cost a connection that did."""
    before = settings.load()
    kept = {name: keeper().get(name) for name in names}
    try:
        yield
    except Exception:
        save(**before)
        for name, value in kept.items():
            if value is None:
                keeper().drop(name)
            else:
                keeper().put(name, value)
        raise Stop(message + " Nothing was changed.") from None


def bitwarden(args):
    """The session is made and kept by the owner, as `bw unlock --raw` gives it,
    or made here again and again with a master password left for that."""
    import vault

    find("bw")
    if args.unattended:
        password = getpass.getpass("Master password of Bitwarden (it stays hidden): ")
        with trying("Bitwarden did not open with that.", vault.MASTER):
            save(passwords="bitwarden")
            keeper().put(vault.MASTER, password)
            vault.unlock(vault.current())
            vault.ready()
        return
    before = settings.load()["passwords"]
    save(passwords="bitwarden")
    try:
        vault.ready()
        return
    except Exception:
        pass
    print(
        "Bitwarden is locked. In another terminal:\n\n"
        "  bw login          (only the first time)\n"
        "  bw unlock --raw\n"
    )
    session = getpass.getpass("Paste what it printed (it stays hidden): ").strip()
    try:
        if not re.fullmatch(r"[A-Za-z0-9+/=]{40,200}", session):
            raise ValueError
        vault.keep_session(session)
        vault.ready()
    except Exception:
        save(passwords=before)
        raise Stop("Bitwarden did not open with that. Nothing was changed.") from None


def proton_pass(args):
    import providers

    tool = find("pass-cli")
    print(
        "This needs a token of its own. In another terminal:\n\n"
        "  pass-cli login\n"
        "  pass-cli pat create --name cua --expiration 1y\n"
        "  pass-cli pat access grant --personal-access-token-name cua \\\n"
        "      --vault-name <vault> --role editor\n\n"
        "Give it only the vaults your agents may use. `viewer` instead of `editor` is enough if\n"
        "they should not create accounts.\n"
    )
    token = getpass.getpass("Paste the token (it stays hidden): ").strip()
    token = token.removeprefix("PROTON_PASS_PERSONAL_ACCESS_TOKEN=").strip("\"'")
    if "::" not in token:
        raise Stop("That does not look like a token: it has two parts with :: between them.")
    session, aside = ROOT / "proton-pass", ROOT / "proton-pass.before"
    shutil.rmtree(aside, ignore_errors=True)
    if session.exists():
        os.replace(session, aside)
    try:
        with trying("Proton Pass did not accept the token.", *providers.ProtonPass.names):
            save(
                passwords="proton-pass",
                tools=with_tool("pass-cli", tool),
                protonVault=args.vault or "",
            )
            keeper().put(providers.ProtonPass.token, token)
            fresh = base64.b64encode(secrets.token_bytes(32)).decode()
            keeper().put(providers.ProtonPass.key, fresh)
            providers.ProtonPass().log_in()
    except Stop:
        shutil.rmtree(session, ignore_errors=True)
        if aside.exists():
            os.replace(aside, session)
        raise
    shutil.rmtree(aside, ignore_errors=True)


def keepassxc(args):
    import providers

    tool = find("keepassxc-cli")
    database = args.database or settings.load()["keepassxcDatabase"]
    if not database:
        raise Stop("Say which database: connect keepassxc --database <file.kdbx>")
    database = Path(database).expanduser().resolve()
    key = str(Path(args.key_file).expanduser().resolve()) if args.key_file else ""
    for path in (database, *([Path(key)] if key else [])):
        if not path.is_file():
            raise Stop("There is no file %s." % path)
    password = getpass.getpass(
        "Password of the database%s: " % (" (empty if it only has the key file)" if key else "")
    )
    with trying("The database did not open with that.", providers.KeePassXC.secret):
        save(
            passwords="keepassxc",
            tools=with_tool("keepassxc-cli", tool),
            keepassxcDatabase=str(database),
            keepassxcKeyFile=key,
        )
        if password:
            keeper().put(providers.KeePassXC.secret, password)
        else:
            keeper().drop(providers.KeePassXC.secret)
        providers.KeePassXC().check()


def also(name):
    return [c for c in settings.CODES if c == name or c in settings.load()["codes"]]


def ente(_args):
    import codes

    tool = find("ente")
    made = subprocess.run(
        [tool, "vault", "key", "generate"], capture_output=True, text=True, timeout=30, check=False
    )
    if made.returncode != 0 or not made.stdout.strip():
        raise Stop("This version of the Ente tool cannot be used. Update it: " + WHERE["ente"])
    with trying("Ente did not give any codes.", codes.Ente.key):
        save(tools=with_tool("ente", tool), codes=also("ente"))
        if not keeper().get(codes.Ente.key):
            keeper().put(codes.Ente.key, made.stdout.strip())
        (ROOT / "ente").mkdir(mode=0o777 if WINDOWS else 0o700, exist_ok=True)
        print("Log in to Ente Auth. This login is this plugin's own.\n")
        env = dict(codes.Ente().env(), TERM=os.environ.get("TERM", "xterm"))
        subprocess.run([tool, "account", "login", "--app", "auth"], env=env, check=False)
        codes.Ente().check()


def program(path):
    """The program itself: Homebrew's command is a small script that starts it,
    and a permission given to that would go to a path with a version in it."""
    for one in (path, path.parent.parent / "libexec" / path.name):
        with contextlib.suppress(OSError), open(one, "rb") as f:
            if f.read(4) in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
                return one
    raise Stop(
        "%s is not the program itself. Install imsg as its site says: %s" % (path, WHERE["imsg"])
    )


def messages(_args):
    if not MAC:
        raise Stop("Only a Mac receives your texts, in its Messages app.")
    tool = program(Path(find("imsg")))
    # A place of its own that no update changes: macOS ties the permission to it.
    home = ROOT / "imsg"
    shutil.rmtree(home, ignore_errors=True)
    home.mkdir(mode=0o700)
    shutil.copy2(tool, home / "imsg")
    for more in tool.parent.glob("*.bundle"):
        shutil.copytree(more, home / more.name)
    save(codes=also("messages"))
    import codes

    if allowed(codes):
        return
    print(
        "Your Mac has to receive your texts: on your iPhone, Settings > Messages > Text Message\n"
        "Forwarding, and turn on this Mac.\n\n"
        "Then allow one small program, imsg, to read them. In the window that opens now, press +,\n"
        "choose the file imsg that Finder shows, and turn it on. Only a code for the site your\n"
        "agent is signing in to is ever used, and your agent does not see it.\n"
    )
    pane = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
    subprocess.run(["/usr/bin/open", "-R", str(home / "imsg")], check=False)
    subprocess.run(["/usr/bin/open", pane], check=False)
    print("Waiting for you to turn it on (up to five minutes) ...", flush=True)
    until = time.monotonic() + 300
    while time.monotonic() < until:
        time.sleep(2)
        if allowed(codes):
            return
    raise Stop("It is not allowed yet. Turn it on when you like; doctor tells if it works.")


def allowed(codes):
    try:
        codes.Messages().check()
        return True
    except Exception:
        return False


def connect(args):
    host.root()
    {
        "bitwarden": bitwarden,
        "proton-pass": proton_pass,
        "keepassxc": keepassxc,
        "ente": ente,
        "messages": messages,
    }[args.what](args)


def disconnect(what):
    """Forget what is kept here for it. Nothing in the other program changes."""
    import codes
    import providers

    held = {
        "proton-pass": providers.ProtonPass.names,
        "keepassxc": (providers.KeePassXC.secret,),
        "ente": (codes.Ente.key,),
    }
    for name in held.get(what, ()):
        keeper().drop(name)
    if what == "bitwarden":
        import vault

        keeper().drop(vault.MASTER)
        (ROOT / ("bw-session.dpapi" if WINDOWS else "bw-session")).unlink(missing_ok=True)
    if what in ("proton-pass", "ente"):
        shutil.rmtree(ROOT / what, ignore_errors=True)
    if what == "messages":
        shutil.rmtree(ROOT / "imsg", ignore_errors=True)
    if not settings.CONFIG.exists():
        return
    config = settings.load()
    used = {"proton-pass": "pass-cli", "keepassxc": "keepassxc-cli", "ente": "ente"}.get(what)
    changes = dict(tools={k: v for k, v in config["tools"].items() if k != used})
    changes["codes"] = [c for c in config["codes"] if c != what]
    if config["passwords"] == what:
        changes["passwords"] = "bitwarden"
    if what == "keepassxc":
        changes.update(keepassxcDatabase="", keepassxcKeyFile="")
    if what == "proton-pass":
        changes["protonVault"] = ""
    save(**changes)
