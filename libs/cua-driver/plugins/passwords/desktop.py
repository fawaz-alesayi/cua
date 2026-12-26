"""Windows: for agents that run outside the signed-in user's desktop, such as
in a service, over SSH or in WSL. Nothing there can reach the browser, or the
session key of the password manager, which Windows protects for the desktop's
user. So a small helper runs in the desktop session. For each agent it starts
this plugin there, and passes on what the two say to each other."""

import ctypes
import getpass
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from multiprocessing.connection import Client, Listener
from pathlib import Path

import host
from settings import APP, ROOT

HERE = Path(__file__).resolve().parent
PIPE = r"\\.\pipe\%s-%s" % (APP, re.sub(r"\W", "_", getpass.getuser()))
KEY = ROOT / "desktop.key"
CHUNK = 65536
# How a question for the vault begins; what an MCP client says never does.
QUESTION = b"\0"
# The owner's other programs may read through the helper, and nothing else.
READS = (("sync",), ("list", "items"), ("get", "item"), ("get", "totp"))


def outside():
    """Whether this process has no desktop: services and SSH are session 0."""
    if not host.WINDOWS:
        return False
    session = ctypes.c_ulong()
    ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session))
    return session.value == 0


def key():
    """What the two ends prove to each other that they know."""
    host.root()
    if not KEY.exists():
        KEY.write_text(secrets.token_hex(32))
    return KEY.read_text().strip().encode()


def serve(more):
    with Listener(PIPE, "AF_PIPE", authkey=key()) as listener:
        while True:
            try:
                agent = listener.accept()
            except (OSError, EOFError, ConnectionError):
                continue  # one that went away or did not know the key
            except Exception as ex:
                if type(ex).__name__ != "AuthenticationError":
                    raise
                continue
            threading.Thread(target=attend, args=(agent, more), daemon=True).start()


def look(args):
    """Bitwarden's answer to one of READS, for the owner's own programs."""
    import vault

    try:
        host.require(
            isinstance(args, list)
            and all(isinstance(a, str) for a in args)
            and any(tuple(args[: len(r)]) == r for r in READS),
            "bad_request",
        )
        return dict(ok=True, out=vault.bw(*args, timeout=90))
    except host.GuardError as ex:
        return dict(ok=False, error=str(ex))
    except (OSError, ValueError, subprocess.SubprocessError):
        return dict(ok=False, error="vault_request_failed")


def ask(args):
    """look(), from wherever the program runs."""
    if not outside():
        return look(args)
    helper = reach()
    try:
        helper.send_bytes(QUESTION + json.dumps(args).encode())
        if helper.poll(200):
            return json.loads(helper.recv_bytes())
    except (OSError, EOFError, ValueError):
        pass
    finally:
        helper.close()
    return dict(ok=False, error="vault_request_failed")


def attend(agent, more):
    try:
        first = agent.recv_bytes()
        if first.startswith(QUESTION):
            agent.send_bytes(json.dumps(look(json.loads(first[1:]))).encode())
            agent.close()
            return
    except (OSError, EOFError, ValueError):
        agent.close()
        return
    python = Path(sys.executable).with_name("python.exe")
    child = subprocess.Popen(
        [str(python), str(HERE), "mcp", *more],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        **host.SPAWN,
    )

    def back():
        try:
            while data := child.stdout.read1(CHUNK):
                agent.send_bytes(data)
        except (OSError, EOFError):
            pass
        agent.close()

    threading.Thread(target=back, daemon=True).start()
    try:
        while True:
            child.stdin.write(first)
            child.stdin.flush()
            first = agent.recv_bytes()
    except (OSError, EOFError):
        pass
    try:
        child.stdin.close()
        child.wait(10)
    except (OSError, subprocess.TimeoutExpired):
        child.kill()
    sweep()


def sweep():
    """Close the browser windows of drivers that ended without doing it. They
    are out of sight, so nobody else could."""
    user, kernel = ctypes.windll.user32, ctypes.windll.kernel32
    user.GetPropW.restype = ctypes.c_void_p
    user.GetPropW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    user.IsWindow.argtypes = [ctypes.c_void_p]
    whole = ctypes.c_void_p
    user.SendMessageTimeoutW.argtypes = [
        whole,
        ctypes.c_uint,
        whole,
        whole,
        *[ctypes.c_uint] * 2,
        whole,
    ]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def each(window, _):
        if keeper := user.GetPropW(window, "CuaDriverKeeper"):
            process = kernel.OpenProcess(0x00100000, False, keeper & 0xFFFFFFFF)  # SYNCHRONIZE
            runs = bool(process) and kernel.WaitForSingleObject(process, 0) == 258  # still going
            if process:
                kernel.CloseHandle(process)
            if not runs:
                # Tab by tab: closing a window with several makes some browsers
                # ask the person whether they mean it.
                for _ in range(30):
                    close_tab = 31 << 16  # WM_APPCOMMAND, APPCOMMAND_CLOSE
                    user.SendMessageTimeoutW(window, 0x0319, window, close_tab, 2, 500, None)
                    time.sleep(0.05)
                    if not user.IsWindow(window):
                        break
        return True

    user.EnumWindows(each, None)


def reach():
    """The helper, started if it does not run."""
    until = time.monotonic() + 20
    asked = False
    while True:
        try:
            return Client(PIPE, "AF_PIPE", authkey=key())
        except OSError:
            if time.monotonic() > until:
                raise SystemExit("cua-passwords: nobody is signed in to the desktop.") from None
        if not asked:
            asked = True
            subprocess.run(["schtasks", "/Run", "/TN", APP], capture_output=True, check=False)
        time.sleep(0.3)


def relay():
    """The agent's side."""
    helper = reach()

    def there():
        try:
            while data := sys.stdin.buffer.read1(CHUNK):
                helper.send_bytes(data)
        except (OSError, EOFError):
            pass
        helper.close()

    threading.Thread(target=there, daemon=True).start()
    try:
        while True:
            sys.stdout.buffer.write(helper.recv_bytes())
            sys.stdout.buffer.flush()
    except (OSError, EOFError):
        os._exit(0)


TASK = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Lets agents use the browser and password manager of this desktop.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="A"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>10</Count></RestartOnFailure></Settings>
  <Actions Context="A"><Exec><Command>{python}</Command><Arguments>"{here}" desktop {more}</Arguments></Exec></Actions>
</Task>"""


def install(more):
    from xml.sax.saxutils import escape

    key()
    # Over SSH the environment names the wrong domain.
    user = subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip()
    python = str(Path(sys.executable).with_name("pythonw.exe"))
    text = TASK.format(
        user=escape(user),
        python=escape(python),
        here=escape(str(HERE)),
        more=escape(" ".join(more)),
    )
    file = ROOT / "desktop-task.xml"
    file.write_text(text, encoding="utf-16")
    try:
        subprocess.run(["schtasks", "/End", "/TN", APP], capture_output=True, check=False)
        made = subprocess.run(
            ["schtasks", "/Create", "/F", "/TN", APP, "/XML", str(file)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        file.unlink(missing_ok=True)
    if made.returncode:
        raise SystemExit("cua-passwords: " + (made.stderr or made.stdout).strip())
    subprocess.run(["schtasks", "/Run", "/TN", APP], capture_output=True, check=False)


def remove():
    subprocess.run(["schtasks", "/End", "/TN", APP], capture_output=True, check=False)
    subprocess.run(["schtasks", "/Delete", "/F", "/TN", APP], capture_output=True, check=False)
    KEY.unlink(missing_ok=True)
