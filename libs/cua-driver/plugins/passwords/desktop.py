"""Windows: for agents that run outside the signed-in user's desktop, such as
in a service, over SSH or in WSL. Nothing there can reach the browser, or the
session key of the password manager, which Windows protects for the desktop's
user. So a small helper runs in the desktop session. For each agent it starts
this plugin there, and passes on what the two say to each other."""

import ctypes
import getpass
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


def attend(agent, more):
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
            child.stdin.write(agent.recv_bytes())
            child.stdin.flush()
    except (OSError, EOFError):
        pass
    try:
        child.stdin.close()
        child.wait(10)
    except (OSError, subprocess.TimeoutExpired):
        child.kill()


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
    user = "%s\\%s" % (os.environ["USERDOMAIN"], os.environ["USERNAME"])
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
