"""The owner's password manager. Values never reach an MCP client.

Bitwarden is handled here, through its CLI; Proton Pass and KeePassXC in
providers.py, and one-time codes kept or received elsewhere in codes.py. The
rules about sites, accounts and what is written down are here, for all of them.

A secret goes from the password manager's own tool straight to the tab (or
from the software authenticator straight to the vault). Nothing is logged
except a value-free trail. A locked vault stays locked, unless its owner left
the master password in the system's own store for it (`connect bitwarden
--unattended`). Nothing is ever exported or printed.
"""

import base64
import contextlib
import datetime
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import string
import struct
import subprocess as sp
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import codes
import host
import keep
import providers
import settings
from host import GuardError, require

HOME = Path.home()
ROOT = settings.ROOT
# The unlocked session. Windows: protected with DPAPI for this user. Elsewhere:
# an owner-only file, or the owner's keyring.
SESSION = ROOT / ("bw-session.dpapi" if sys.platform == "win32" else "bw-session")
# The keyring entry looked up when there is no session file.
KEYRING = "BW_SESSION"
# The master password, if the owner chose to leave it (see keep.py).
MASTER = "bitwarden-master"
LOCK = threading.Lock()
SYNC_EVERY = 600
LOCAL = ("localhost", "127.0.0.1")
# A sign-in asks for a username, a password and a code within a minute. The
# login found for the first is kept in memory for the rest, because each run of
# the CLI takes seconds, and a minute on a busy machine.
KEEP = 90
kept = {}
synced = 0.0
last_error = ""


def audit(operation, target, status, item=None):
    """What was used where and when, for the owner. No values, names or full addresses."""
    event = dict(
        operation=operation,
        target=target,
        item_id=item,
        detail=last_error if "failed" in status else None,
        time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        status=status,
    )
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(host.root() / "audit.jsonl", flags, 0o600)
        with os.fdopen(fd, "ab", buffering=0) as log:
            log.write((json.dumps(event, separators=(",", ":")) + "\n").encode())
    except OSError:
        pass


def note(error):
    global last_error
    last_error = type(error).__name__


def unprotect(blob):
    """DPAPI, current user. ConvertFrom-SecureString writes this as hex."""
    value = keep.dpapi(blob, False)
    require(value is not None, "vault_locked")
    return value


def session():
    if host.WINDOWS:
        try:
            host.private(SESSION)
            raw = bytes.fromhex(SESSION.read_text().strip())
        except (OSError, ValueError, GuardError):
            raise GuardError("vault_locked") from None
        value = unprotect(raw).decode("utf-16-le").strip()
        require(len(value) > 20, "vault_locked")
        return value
    if SESSION.exists():
        try:
            host.private(SESSION)
            value = SESSION.read_text().strip()
        except (OSError, GuardError):
            raise GuardError("vault_locked") from None
        require(len(value) > 20, "vault_locked")
        return value
    if sys.platform == "darwin":
        lookup = [
            "/usr/bin/security",
            "find-generic-password",
            "-a",
            getpass.getuser(),
            "-s",
            KEYRING,
            "-w",
        ]
    else:
        tool = shutil.which("secret-tool")
        require(tool, "vault_locked")
        lookup = [tool, "lookup", "service", KEYRING]
    r = sp.run(lookup, check=False, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=10)
    value = r.stdout.decode().strip()
    require(r.returncode == 0 and len(value) > 20, "vault_locked")
    return value


def keep_session(value):
    """Where session() looks for it."""
    if settings.MAC and not SESSION.exists():
        # Other tools of the owner read the same entry. Through stdin, not as
        # an argument.
        line = 'add-generic-password -U -a "%s" -s "%s" -w "%s"\n' % (
            getpass.getuser(),
            KEYRING,
            value,
        )
        sp.run(["/usr/bin/security", "-i"], input=line.encode(), stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
        require(session() == value, "vault_locked")
        return
    if host.WINDOWS:
        data = keep.dpapi(value.encode("utf-16-le"), True)
        require(data is not None, "vault_locked")
        value = data.hex()
    tmp = SESSION.with_name(".tmp-session")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)
    os.replace(tmp, SESSION)


def run_bw(args, data=None, timeout=60, **env):
    program = Path(providers.tool("bw"))
    env = providers.environment(BW_NOINTERACTION="true", **env)
    # The tool is a script for Node.js, which is usually installed beside it.
    env["PATH"] = str(program.parent) + os.pathsep + env["PATH"]
    command = [str(program)]
    script = program.parent / "node_modules/@bitwarden/cli/build/bw.js"
    if host.WINDOWS and script.is_file():
        # Past npm's batch file, which would read special characters its own way.
        node = host.node()
        require(node, "vault_cli_missing")
        command = [node, str(script)]
    return sp.run(
        [*command, *args, "--nointeraction"],
        check=False,
        input=data,
        stdin=sp.DEVNULL if data is None else None,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        cwd=HOME,
        env=env,
        timeout=timeout,
        **host.SPAWN,
    )


def reason(r):
    """The CLI's own one-line reason (for example "Vault is locked."), for the
    audit trail only. It never contains a stored value."""
    global last_error
    last_error = re.sub(r"[^A-Za-z0-9 .,:'_-]", "", r.stderr.decode(errors="replace"))[:90]
    return last_error


@contextlib.contextmanager
def one_at_a_time():
    """Across programs: every unlock ends the session before it."""
    with open(host.root() / ".unlock", "a+b") as f:
        if host.WINDOWS:
            import msvcrt

            f.seek(0)
            for _ in range(6):
                with contextlib.suppress(OSError):
                    msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                    break
        else:
            import fcntl

            fcntl.flock(f, fcntl.LOCK_EX)
        yield


def current():
    try:
        return session()
    except GuardError:
        return None


def unlock(spent):
    """A session that works, after `spent` did not: another program's newer one,
    or one made with the master password the owner left for this."""
    with one_at_a_time():
        now = current()
        if now and now != spent:
            return now
        password = keep.get(MASTER)
        require(password, "vault_locked")
        r = run_bw(["unlock", "--raw", "--passwordenv", "BW_PASSWORD"], BW_PASSWORD=password, timeout=90)
        value = r.stdout.decode().strip()
        if r.returncode == 0 and re.fullmatch(r"[A-Za-z0-9+/=]{40,200}", value):
            keep_session(value)
            audit("unlock", "bitwarden", "ok")
            return value
        if re.search(r"(?i)invalid master password", reason(r)):
            # It was changed. Do not knock on the door with the old one again.
            keep.drop(MASTER)
        audit("unlock", "bitwarden", "failed")
        raise GuardError("vault_locked")


def bw(*args, data=None, timeout=60):
    used = current()
    for again in (False, True):
        if not used or again:
            used = unlock(used)
        r = run_bw(args, data, timeout, BW_SESSION=used)
        if args[0] == "status" and r.returncode == 0:
            locked = json.loads(r.stdout).get("status") == "locked"
        else:
            locked = r.returncode != 0 and re.search(r"(?i)\blocked\b|not logged in", reason(r))
        if not locked:
            break
        # Nothing was done with a locked vault, so doing it again is safe.
        require(not again, "vault_locked")
    require(r.returncode == 0, "vault_request_failed")
    return r.stdout.decode()


def sync(force=False):
    """Bitwarden: fetch what was changed elsewhere. Without a connection the CLI's own
    copy still answers, so only a sync that is needed has to succeed."""
    global synced
    if providers.passwords():
        return  # these always read the present state
    if force or not synced or time.monotonic() - synced > SYNC_EVERY:
        try:
            bw("sync", timeout=90)
        except (GuardError, sp.SubprocessError) as ex:
            if force or str(ex) == "vault_locked":
                raise
        synced = time.monotonic()


def remember(key, row):
    kept[key] = row
    gone = threading.Timer(KEEP, kept.pop, (key, None))
    gone.daemon = True
    gone.start()


def one_time_code(seed):
    """The current code for a stored secret (RFC 6238), or None for a kind that
    is left to the CLI. Never one that is about to run out."""
    digits, period, algorithm = 6, 30, "sha1"
    seed = (seed or "").strip()
    if seed.lower().startswith("otpauth://"):
        parts = urlsplit(seed)
        query = {k.lower(): v[-1] for k, v in parse_qs(parts.query).items()}
        if parts.netloc.lower() != "totp":
            return None
        try:
            digits, period = int(query.get("digits", 6)), int(query.get("period", 30))
        except ValueError:
            return None
        algorithm = query.get("algorithm", "SHA1").lower().replace("-", "")
        seed = query.get("secret", "")
    seed = re.sub(r"[\s-]", "", seed).upper().rstrip("=")
    if (
        not re.fullmatch(r"[A-Z2-7]{8,}", seed)
        or algorithm not in ("sha1", "sha256", "sha512")
        or not 6 <= digits <= 8
        or not 15 <= period <= 120
    ):
        return None
    left = period - time.time() % period
    if left < 5:
        time.sleep(left + 0.3)
    key = base64.b32decode(seed + "=" * (-len(seed) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time() // period)), algorithm).digest()
    at = mac[-1] & 15
    return str((struct.unpack(">I", mac[at : at + 4])[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)


def site(origin):
    """Accept https anywhere and plain http only on this machine. Returns (origin, host)."""
    require(isinstance(origin, str) and origin.isascii() and len(origin) < 300, "bad_origin")
    u = urlsplit(origin)
    host = (u.hostname or "").lower()
    require(
        host
        and re.fullmatch(r"[a-z0-9.-]+", host)
        and not u.username
        and not u.password
        and u.path in ("", "/")
        and not u.query
        and not u.fragment,
        "bad_origin",
    )
    if u.scheme == "https":
        require(u.port in (None, 443), "bad_origin")
        return "https://" + host, host
    require(u.scheme == "http" and host in LOCAL and u.port, "bad_origin")
    return "http://" + host + ":" + str(u.port), host


def uri_matches(entry, origin, host):
    """Bitwarden already applied its own domain rules; never accept regex,
    starts-with or never-match entries, and keep local test sites port-exact."""
    kind = entry.get("match")
    raw = entry.get("uri") or ""
    try:
        u = urlsplit(raw if "://" in raw else "https://" + raw)
        other = (u.hostname or "").lower()
    except ValueError:
        return False
    if not other or kind not in (None, 0, 1, 3):
        return False
    if host in LOCAL:
        return (
            u.scheme == "http" and other == host and "http://" + other + ":" + str(u.port) == origin
        )
    if u.scheme != "https":
        return False
    if other == host:
        return True
    related = host.endswith("." + other) or other.endswith("." + host)
    return kind in (None, 0) and (related or other.split(".")[-2:] == host.split(".")[-2:])


def logins(origin, host):
    """The saved logins that may be offered on this page."""
    other = providers.passwords()
    if other:
        return [row for row in other.rows() if providers.saved_for(row, origin, host)]
    rows = json.loads(bw("list", "items", "--url", origin))
    out = []
    for row in rows:
        login = row.get("login") or {}
        if row.get("type") != 1 or row.get("deletedDate"):
            continue
        if any(uri_matches(u, origin, host) for u in login.get("uris") or []):
            out.append(row)
    return out


def pick(origin, account=None, item=None):
    origin, host = site(origin)
    rows = logins(origin, host)
    if item:
        rows = [r for r in rows if item in (r.get("id"), r.get("name"))]
    if account:
        rows = [r for r in rows if (r.get("login") or {}).get("username") == account]
    require(rows, "no_matching_login")
    require(len(rows) == 1, "ambiguous_login")
    row = rows[0]
    require(not row.get("reprompt"), "item_requires_confirmation")
    if not providers.passwords():
        row["id"] = str(uuid.UUID(row["id"]))
    return row


def login(target, account=None, item=None):
    """pick(), remembered for the rest of the sign-in."""
    key = (target, account, item)
    row = kept.get(key)
    if row is None:
        sync()
        try:
            row = pick(target, account, item)
        except GuardError as ex:
            if str(ex) != "no_matching_login" or providers.passwords():
                raise
            sync(force=True)
            row = pick(target, account, item)
        remember(key, row)
    return row


def saved_code(row, host):
    """The current code for a login: from the secret saved with it, else from
    an authenticator app the owner connected."""
    seed = (row.get("login") or {}).get("totp")
    if seed:
        value = one_time_code(seed)
        if not value and not providers.passwords():
            value = bw("get", "totp", row["id"]).strip()
        if value:
            return value
    elsewhere = codes.source("ente")
    require(elsewhere, "unsupported_otp")
    return elsewhere.code(host, (row.get("login") or {}).get("username"))


def texted(origin, moment, wait=40):
    """A code texted to the owner since `moment`, for the site in the tab, and
    what to call once it has been typed: until then it can be asked for again."""
    target = "unknown"
    try:
        target, host = site(origin)
        source = codes.source("messages")
        require(source, "no_texts")
        with LOCK:
            # Only for a site the owner has an account with, so that a page
            # that merely looks like one cannot ask for its codes.
            if not any(key[0] == target for key in kept):
                sync()
                rows = logins(target, host)
                require(rows, "no_matching_login")
                # One the owner keeps for themselves stays theirs.
                require(any(not r.get("reprompt") for r in rows), "item_requires_confirmation")
        found = source.code(host, moment, wait)
        audit("tab_texted", target, "dispatch")
        return found
    except GuardError as ex:
        audit("tab_texted", target, "refused:" + str(ex))
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sp.SubprocessError) as ex:
        note(ex)
        audit("tab_texted", target, "refused:no_texts")
        raise GuardError("no_texts") from None


def check():
    """Whether the password manager and the sources of codes answer: for the
    installer, asked of the service, because only it has the right place and
    permissions. Codes only, never a value."""
    out = {}
    other = providers.passwords()
    parts = {"passwords": other.check if other else ready}
    for name in codes.SOURCES:
        if source := codes.source(name):
            parts[name] = source.check
    for name, job in parts.items():
        try:
            job()
            out[name] = "ok"
        except GuardError as ex:
            out[name] = str(ex)
        except (OSError, ValueError, KeyError, sp.SubprocessError):
            out[name] = "vault_request_failed"
    return out


def ready():
    require(json.loads(bw("status")).get("status") == "unlocked", "vault_locked")


def credential(origin, field, account=None, item=None):
    """Return one value for the tab. field: username, password or totp."""
    with LOCK:
        target = "unknown"
        try:
            target, host = site(origin)
            row = login(target, account, item)
            if field == "totp":
                value = saved_code(row, host)
                require(re.fullmatch("[0-9A-Z]{5,8}", value), "unsupported_otp")
            else:
                require(field in ("username", "password"), "bad_field")
                value = (row.get("login") or {}).get(field)
            require(isinstance(value, str) and value and "\0" not in value, "empty_value")
            audit("tab_" + field, target, "dispatch", row["id"])
            return value
        except GuardError as ex:
            audit("tab_" + field, target, "refused:" + str(ex))
            raise
        except (OSError, ValueError, KeyError, sp.SubprocessError) as ex:
            note(ex)
            audit("tab_" + field, target, "refused:vault_request_failed")
            raise GuardError("vault_request_failed") from None


def new_password(length=24, symbols=True):
    require(isinstance(length, int) and 12 <= length <= 64, "bad_length")
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        pools.append("!@#$%^&*-_=+")
    while True:
        chars = [secrets.choice(pool) for pool in pools]
        chars += [secrets.choice("".join(pools)) for _ in range(length - len(chars))]
        secrets.SystemRandom().shuffle(chars)
        value = "".join(chars)
        if not re.search(r"(.)\1\1", value):
            return value


def template(name, origin, username=None, password=None, passkeys=None):
    return dict(
        organizationId=None,
        collectionIds=None,
        folderId=None,
        type=1,
        name=name,
        notes=None,
        favorite=False,
        fields=[],
        reprompt=0,
        login=dict(
            uris=[dict(match=None, uri=origin)],
            username=username,
            password=password,
            totp=None,
            fido2Credentials=passkeys or [],
        ),
    )


def encode(item):
    return base64.b64encode(json.dumps(item).encode())


def register(origin, username, length=24, symbols=True, name=None):
    """Create a login with a new random password. Returns the non-secret item id."""
    with LOCK:
        target = "unknown"
        try:
            target, host = site(origin)
            require(
                isinstance(username, str) and 0 < len(username) <= 200 and "\0" not in username,
                "bad_username",
            )
            require(name is None or (isinstance(name, str) and 0 < len(name) <= 120), "bad_name")
            kept.clear()
            sync()
            for row in logins(target, host):
                require((row.get("login") or {}).get("username") != username, "login_already_saved")
            other = providers.passwords()
            if other:
                secret = new_password(length, symbols)
                made = other.create(target, name or host, username, secret, length, symbols)
                audit("tab_register", target, "created", made)
                return made
            item = template(name or host, target, username, new_password(length, symbols))
            made = json.loads(bw("create", "item", data=encode(item)))
            audit("tab_register", target, "created", made["id"])
            return str(uuid.UUID(made["id"]))
        except GuardError as ex:
            audit("tab_register", target, "refused:" + str(ex))
            raise
        except (OSError, ValueError, KeyError, sp.SubprocessError) as ex:
            note(ex)
            audit("tab_register", target, "refused:vault_request_failed")
            raise GuardError("vault_request_failed") from None


# ---- passkeys ----------------------------------------------------------------


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def credential_id_bytes(stored):
    if stored.startswith("b64."):
        return unb64url(stored[4:])
    return uuid.UUID(stored).bytes


def credential_id_text(raw):
    return str(uuid.UUID(bytes=raw)) if len(raw) == 16 else "b64." + b64url(raw)


def rp_allowed(rp, host):
    return isinstance(rp, str) and bool(rp) and (host == rp or host.endswith("." + rp))


def to_browser(stored):
    """Bitwarden's stored passkey -> the browser's virtual authenticator format."""
    require(
        stored.get("keyType") == "public-key"
        and stored.get("keyAlgorithm") == "ECDSA"
        and stored.get("keyCurve") == "P-256",
        "unsupported_passkey",
    )
    out = dict(
        credentialId=base64.b64encode(credential_id_bytes(stored["credentialId"])).decode(),
        isResidentCredential=str(stored.get("discoverable")).lower() == "true",
        rpId=stored["rpId"],
        privateKey=base64.b64encode(unb64url(stored["keyValue"])).decode(),
        signCount=int(stored.get("counter") or 0),
        backupEligibility=True,
        backupState=True,
    )
    if stored.get("userHandle"):
        out["userHandle"] = base64.b64encode(unb64url(stored["userHandle"])).decode()
    for ours, theirs in (("userName", "userName"), ("userDisplayName", "userDisplayName")):
        if stored.get(theirs):
            out[ours] = stored[theirs]
    return out


def from_browser(found):
    """A passkey the tab's virtual authenticator just created -> Bitwarden's format."""
    handle = found.get("userHandle")
    return dict(
        credentialId=credential_id_text(base64.b64decode(found["credentialId"])),
        keyType="public-key",
        keyAlgorithm="ECDSA",
        keyCurve="P-256",
        keyValue=b64url(base64.b64decode(found["privateKey"])),
        rpId=found["rpId"],
        userHandle=b64url(base64.b64decode(handle)) if handle else None,
        userName=found.get("userName") or None,
        counter=str(int(found.get("signCount") or 0)),
        rpName=found.get("rpName") or found["rpId"],
        userDisplayName=found.get("userDisplayName") or None,
        discoverable="true" if found.get("isResidentCredential") else "false",
        creationDate=datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z"
        ),
    )


def passkeys(origin, account=None, item=None):
    """Saved passkeys this page may use, in browser format, and their (non-secret)
    usernames. account or item narrows it to one login when a site has several."""
    with LOCK:
        target = "unknown"
        try:
            target, host = site(origin)
            sync()
            found, names = [], []
            other = providers.passwords()
            require(not isinstance(other, providers.ProtonPass), "no_passkeys_here")
            for row in other.rows() if other else json.loads(bw("list", "items")):
                if row.get("type") != 1 or row.get("deletedDate") or row.get("reprompt"):
                    continue
                if item and item not in (row.get("id"), row.get("name")):
                    continue
                for stored in (row.get("login") or {}).get("fido2Credentials") or []:
                    if not rp_allowed(stored.get("rpId"), host):
                        continue
                    name = stored.get("userName") or (row.get("login") or {}).get("username") or ""
                    if account and account not in (name, (row.get("login") or {}).get("username")):
                        continue
                    try:
                        found.append(to_browser(stored))
                        names.append(name)
                    except (GuardError, ValueError, KeyError):
                        continue
            audit("tab_passkeys", target, "loaded:" + str(len(found)))
            return found, names
        except GuardError as ex:
            audit("tab_passkeys", target, "refused:" + str(ex))
            raise
        except (OSError, ValueError, sp.SubprocessError) as ex:
            note(ex)
            audit("tab_passkeys", target, "refused:vault_request_failed")
            raise GuardError("vault_request_failed") from None


def can_save_passkeys():
    return providers.passwords() is None


def same_id(stored, found):
    try:
        return credential_id_bytes(stored["credentialId"]) == base64.b64decode(
            found["credentialId"]
        )
    except (ValueError, KeyError):
        return False


def owner(found):
    """The vault item that holds this passkey, or None."""
    for row in json.loads(bw("list", "items")):
        if row.get("type") != 1 or row.get("deletedDate"):
            continue
        for stored in (row.get("login") or {}).get("fido2Credentials") or []:
            if same_id(stored, found):
                return row
    return None


def save_passkey(origin, found, account=None, item=None):
    """Store a new passkey, or the new signature counter of a known one."""
    with LOCK:
        target = "unknown"
        try:
            # The browser only lets a page create a passkey for its own site,
            # so the passkey's rpId names the site even after a redirect.
            rp = found.get("rpId")
            require(
                isinstance(rp, str) and re.fullmatch(r"[a-z0-9.-]+", rp), "passkey_site_mismatch"
            )
            if rp in LOCAL:
                target, host = site(origin)
                require(host == rp, "passkey_site_mismatch")
            else:
                target, host = site("https://" + rp)
            kept.clear()
            # Never reached with a new one: the tab refuses to make a passkey
            # that could not be kept (see can_save_passkeys).
            require(can_save_passkeys(), "passkey_not_kept")
            row = owner(found)
            if row is not None:
                for stored in row["login"]["fido2Credentials"]:
                    if same_id(stored, found):
                        stored["counter"] = str(int(found.get("signCount") or 0))
                bw("edit", "item", row["id"], data=encode(row))
                audit("tab_passkey_counter", target, "saved", row["id"])
                return "updated"
            fresh = from_browser(found)
            rows = logins(target, host)
            if item:
                rows = [r for r in rows if item in (r.get("id"), r.get("name"))]
                require(len(rows) == 1, "no_matching_login")
            else:
                wanted = account or fresh["userName"]
                rows = [
                    r for r in rows if wanted and (r.get("login") or {}).get("username") == wanted
                ]
            # One passkey per login, as in Bitwarden's own apps. Never overwrite a key.
            rows = [
                r
                for r in rows
                if not r.get("reprompt") and not (r.get("login") or {}).get("fido2Credentials")
            ]
            if len(rows) == 1:
                row = rows[0]
                row["login"]["fido2Credentials"] = [fresh]
                bw("edit", "item", row["id"], data=encode(row))
                audit("tab_passkey_new", target, "attached", row["id"])
                return "attached"
            require(not item, "login_already_has_passkey")
            made = json.loads(
                bw(
                    "create",
                    "item",
                    data=encode(
                        template(host, target, account or fresh["userName"], None, [fresh])
                    ),
                )
            )
            audit("tab_passkey_new", target, "created", made["id"])
            return "created"
        except GuardError as ex:
            audit("tab_passkey_new", target, "refused:" + str(ex))
            raise
        except (OSError, ValueError, KeyError, sp.SubprocessError) as ex:
            note(ex)
            audit("tab_passkey_new", target, "refused:vault_request_failed")
            raise GuardError("vault_request_failed") from None


def fingerprint(found):
    """Non-secret change detector for one browser credential."""
    return hashlib.sha256(
        (found.get("credentialId", "") + ":" + str(found.get("signCount", 0))).encode()
    ).hexdigest()
