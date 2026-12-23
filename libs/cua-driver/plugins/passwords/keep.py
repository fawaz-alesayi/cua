"""The few secrets this plugin itself has to keep, such as the password of a
KeePassXC database, in the system's own store: the login keychain (macOS), the
desktop's keyring (Linux, else a file only this user can read) or a file that
only this Windows user can decrypt. Nothing here prints or logs a value, and
none is ever part of a command line, which other programs could read."""

import base64
import getpass
import os
import re
import shutil
import subprocess as sp

import settings
from settings import MAC, ROOT, WINDOWS


def _name(name):
    if not re.fullmatch(r"[a-z-]{3,40}", name):
        raise ValueError("bad name")
    return settings.APP + "-" + name


def _file(name):
    return ROOT / ("kept-" + name)


def dpapi(data, protect):
    """Windows: encrypt or decrypt for this user. None if it is refused."""
    import ctypes
    import ctypes.wintypes as wt

    class Blob(ctypes.Structure):
        _fields_ = [("size", wt.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    crypt = ctypes.WinDLL("crypt32")
    run = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    run.argtypes = [ctypes.POINTER(Blob)] + [ctypes.c_void_p] * 4 + [wt.DWORD, ctypes.POINTER(Blob)]
    buffer = ctypes.create_string_buffer(data, len(data))
    given, made = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), Blob()
    if not run(ctypes.byref(given), None, None, None, None, 1, ctypes.byref(made)):
        return None
    try:
        return ctypes.string_at(made.data, made.size)
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(made.data)


def _run(command, data=None):
    return sp.run(command, input=data, stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=20, check=False)


def _write(name, data):
    path = _file(name)
    tmp = path.with_name(".tmp-" + path.name)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def put(name, value):
    """Keep a value. Encoded, so that any character survives every store."""
    label = _name(name)
    plain = base64.b64encode(value.encode())
    if WINDOWS:
        data = dpapi(plain, True)
        if data is None:
            raise OSError("the value could not be protected")
        _write(name, data)
    elif MAC:
        # Through stdin, not as an argument.
        line = 'add-generic-password -U -a "%s" -s "%s" -X %s\n' % (
            getpass.getuser(),
            label,
            plain.hex(),
        )
        _run(["/usr/bin/security", "-i"], line.encode())
        if get(name) != value:
            raise OSError("the login keychain did not keep the value")
    else:
        tool = shutil.which("secret-tool")
        done = tool and _run([tool, "store", "--label=Cua passwords", "service", label], plain)
        # Asked of the keyring itself: get() would find an older file first.
        kept = done and done.returncode == 0 and _run([tool, "lookup", "service", label]).stdout
        if kept and kept.strip() == plain:
            _file(name).unlink(missing_ok=True)
        else:
            _write(name, plain)


def get(name):
    """The value, or None."""
    label = _name(name)
    plain = b""
    try:
        if WINDOWS:
            plain = dpapi(_file(name).read_bytes(), False) or b""
        elif MAC:
            find = ["/usr/bin/security", "find-generic-password", "-a", getpass.getuser(), "-s"]
            plain = _run([*find, label, "-w"]).stdout.strip()
        elif _file(name).exists():
            plain = _file(name).read_bytes()
        elif tool := shutil.which("secret-tool"):
            plain = _run([tool, "lookup", "service", label]).stdout.strip()
        return base64.b64decode(plain, validate=True).decode() if plain else None
    except (OSError, ValueError, sp.SubprocessError):
        return None


def drop(name):
    label = _name(name)
    _file(name).unlink(missing_ok=True)
    try:
        if MAC:
            _run(
                [
                    "/usr/bin/security",
                    "delete-generic-password",
                    "-a",
                    getpass.getuser(),
                    "-s",
                    label,
                ]
            )
        elif not WINDOWS and (tool := shutil.which("secret-tool")):
            _run([tool, "clear", "service", label])
    except (OSError, sp.SubprocessError):
        pass
