#!/usr/bin/env python3
"""Stand-in Bitwarden CLI for the tests only. It keeps its items in vault.json
beside itself and answers the few commands vault.py uses."""

import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl


def data_path():
    return Path(__file__).resolve().with_name("vault.json")


class Store:
    def __init__(self, path):
        self.path = path
        self.lock_path = path.with_suffix(".lock")
        self.fp = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fp = open(self.lock_path, "a+")
        if sys.platform == "win32":
            self.fp.seek(0)
            msvcrt.locking(self.fp.fileno(), msvcrt.LK_LOCK, 1)
        else:
            fcntl.flock(self.fp.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *_):
        try:
            if sys.platform == "win32":
                self.fp.seek(0)
                msvcrt.locking(self.fp.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(self.fp.fileno(), fcntl.LOCK_UN)
        finally:
            self.fp.close()

    def load(self):
        if not self.path.exists():
            return []
        return json.loads(self.path.read_text(encoding="utf-8"))

    def save(self, items):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(items, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)


def totp(seed):
    s = seed.strip()
    if s.lower().startswith("otpauth://"):
        s = parse_qs(urlsplit(s).query).get("secret", [""])[0]
    s = s.replace(" ", "").upper()
    s += "=" * (-len(s) % 8)
    key = base64.b32decode(s)
    counter = struct.pack(">Q", int(time.time() // 30))
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 15
    return "%06d" % ((struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000)


def host_of(raw):
    try:
        u = urlsplit(raw if "://" in raw else "https://" + raw)
        return (u.hostname or "").lower()
    except ValueError:
        return ""


def matches_url(item, url):
    want = host_of(url)
    if not want:
        return False
    for entry in (item.get("login") or {}).get("uris") or []:
        got = host_of(entry.get("uri") or "")
        if not got:
            continue
        if got == want or want.endswith("." + got) or got.endswith("." + want):
            return True
        if want.split(".")[-2:] == got.split(".")[-2:] and "." in want:
            return True
    return False


def matches_search(item, term):
    q = term.lower()
    hay = [item.get("name") or ""]
    login = item.get("login") or {}
    hay.append(login.get("username") or "")
    for u in login.get("uris") or []:
        hay.append(u.get("uri") or "")
    for pk in login.get("fido2Credentials") or []:
        hay.append(pk.get("rpId") or "")
        hay.append(pk.get("userName") or "")
    return any(q in str(x).lower() for x in hay)


def read_item():
    raw = sys.stdin.buffer.read().strip()
    return json.loads(base64.b64decode(raw).decode("utf-8"))


def main():
    args = [a for a in sys.argv[1:] if a != "--nointeraction"]
    if not args:
        return 1
    cmd = args[0]
    if cmd == "status":
        print(
            json.dumps(
                dict(
                    serverUrl="https://vault.example.com",
                    lastSync="2026-12-21T00:00:00.000Z",
                    userEmail="test@example.invalid",
                    userId="00000000-0000-4000-8000-000000000000",
                    status="unlocked",
                )
            )
        )
        return 0
    if cmd == "sync":
        return 0
    with Store(data_path()) as store:
        items = store.load()
        if cmd == "list" and len(args) >= 2 and args[1] == "items":
            out = [r for r in items if not r.get("deletedDate")]
            i = 2
            while i < len(args):
                if args[i] == "--url" and i + 1 < len(args):
                    out = [r for r in out if matches_url(r, args[i + 1])]
                    i += 2
                elif args[i] == "--search" and i + 1 < len(args):
                    out = [r for r in out if matches_search(r, args[i + 1])]
                    i += 2
                else:
                    i += 1
            print(json.dumps(out))
            return 0
        if cmd == "get" and len(args) >= 3 and args[1] == "item":
            hit = next((r for r in items if r.get("id") == args[2]), None)
            if not hit:
                sys.stderr.write("Not found.\n")
                return 1
            print(json.dumps(hit))
            return 0
        if cmd == "get" and len(args) >= 3 and args[1] == "totp":
            hit = next((r for r in items if r.get("id") == args[2]), None)
            seed = ((hit or {}).get("login") or {}).get("totp")
            if not seed:
                sys.stderr.write("No TOTP.\n")
                return 1
            print(totp(seed))
            return 0
        if cmd == "create" and len(args) >= 2 and args[1] == "item":
            item = read_item()
            item["id"] = str(uuid.uuid4())
            item.setdefault("deletedDate", None)
            items.append(item)
            store.save(items)
            print(json.dumps(item))
            return 0
        if cmd == "edit" and len(args) >= 3 and args[1] == "item":
            item = read_item()
            item["id"] = args[2]
            replaced = False
            for idx, existing in enumerate(items):
                if existing.get("id") == args[2]:
                    items[idx] = item
                    replaced = True
                    break
            if not replaced:
                sys.stderr.write("Not found.\n")
                return 1
            store.save(items)
            print(json.dumps(item))
            return 0
        if cmd == "delete" and len(args) >= 3 and args[1] == "item":
            target = args[2]
            permanent = "--permanent" in args[3:]
            if permanent:
                items = [r for r in items if r.get("id") != target]
            else:
                for r in items:
                    if r.get("id") == target:
                        r["deletedDate"] = "2026-12-21T00:00:00.000Z"
            store.save(items)
            return 0
    sys.stderr.write("Unsupported command.\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
