"""What differs between the systems, and the one kind of error agents are told about."""

import os
import stat
import subprocess

from settings import MAC, ROOT, WINDOWS

SPAWN = {"creationflags": subprocess.CREATE_NO_WINDOW} if WINDOWS else {}
MACHINE = "this Mac" if MAC else "this computer"


class GuardError(Exception):
    """Carries only a fixed code (see words.py), never a value or a page's text."""


def require(ok, code):
    if not ok:
        raise GuardError(code)


def private(path):
    """A file only this user can read. On Windows the folder's own rules hold:
    it is inside the user's profile."""
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode), "private_permissions")
    if not WINDOWS:
        require(st.st_uid == os.getuid() and not st.st_mode & 0o077, "private_permissions")


def root():
    """The folder of this plugin, made on first use."""
    ROOT.mkdir(mode=0o777 if WINDOWS else 0o700, parents=True, exist_ok=True)
    return ROOT
