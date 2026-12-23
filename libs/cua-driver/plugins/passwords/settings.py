"""Where things are and what the owner chose. Nothing here starts a process."""

import json
import os
import sys
from pathlib import Path

APP = "cua-passwords"
VERSION = "0.1.0"
WINDOWS = sys.platform == "win32"
MAC = sys.platform == "darwin"

if os.environ.get("CUA_PASSWORDS_HOME"):
    ROOT = Path(os.environ["CUA_PASSWORDS_HOME"])
elif WINDOWS:
    ROOT = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local") / APP
else:
    ROOT = Path.home() / ".config" / APP
CONFIG = ROOT / "config.json"

PASSWORDS = {"bitwarden": "Bitwarden", "proton-pass": "Proton Pass", "keepassxc": "KeePassXC"}
CODES = {"ente": "Ente Auth", "messages": "Messages"}
DEFAULTS = {
    # Where passwords come from, and one-time codes that are not saved with
    # them. `connect` sets these.
    "passwords": "bitwarden",
    "codes": [],
    # What `connect` learned: paths of the command line tools, the KeePassXC
    # database and key file, the Proton Pass vault for new logins.
    "tools": {},
    "keepassxcDatabase": "",
    "keepassxcKeyFile": "",
    "protonVault": "",
    # Who texts codes for a site whose messages do not name it, for example
    # {"login.example.com": ["ACME"]}.
    "codeSenders": {},
}


def load():
    """The configuration, with defaults for anything missing or malformed."""
    out = json.loads(json.dumps(DEFAULTS))
    try:
        data = json.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if isinstance(data, dict):
        for key, default in DEFAULTS.items():
            if type(data.get(key)) is type(default) and data[key]:
                out[key] = data[key]
    if out["passwords"] not in PASSWORDS:
        out["passwords"] = DEFAULTS["passwords"]
    out["codes"] = [c for c in CODES if c in out["codes"]]
    out["tools"] = {k: v for k, v in out["tools"].items() if isinstance(v, str)}
    out["codeSenders"] = {
        k.lower(): [s for s in v if isinstance(s, str) and s]
        for k, v in out["codeSenders"].items()
        if isinstance(v, list)
    }
    return out


def save(**changes):
    config = dict(load(), **changes)
    tmp = CONFIG.with_name(".tmp-config")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(config, indent=2) + "\n")
    os.replace(tmp, CONFIG)
