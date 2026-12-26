"""Offline: where passwords and one-time codes come from. The password
managers' own tools, the keychain and Messages are replaced; what they answer
is in the form the real ones use (checked against pass-cli 2.8.2,
keepassxc-cli 2.8.0, ente 0.4.9 and imsg 0.22.3)."""

import base64
import json
import re
import sys
import tempfile
import time
import unittest
from multiprocessing import Pipe
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import codes
import desktop
import host
import keep
import providers
import settings
import vault
import words

PEM = (
    "-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n"
    % base64.b64encode(b"\x30\x41" + providers.P256 + b"stand-in").decode()
)


def login(name="Example", user="someone", *urls, **more):
    return dict(
        id=name,
        type=1,
        name=name,
        login=dict(
            username=user, password="stand-in", totp="", uris=[dict(uri=u) for u in urls], **more
        ),
    )


class Base(unittest.TestCase):
    def setUp(self):
        self.config = dict(
            settings.DEFAULTS, tools={"keepassxc-cli": "/k", "pass-cli": "/p", "ente": "/e"}
        )
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.kept = {
            "keepassxc-password": "stand-in",
            "proton-pass-token": "a::b",
            "proton-pass-key": "k",
            "ente-key": "k",
        }
        self.trail = []
        for item in (
            patch.object(settings, "load", lambda: self.config),
            patch.object(keep, "get", lambda name: self.kept.get(name)),
            patch.object(providers, "tool", lambda name: name),
            patch.object(providers, "ROOT", self.root),
            patch.object(providers, "_made", {}),
            patch.object(vault, "audit", lambda *a: self.trail.append(a)),
            patch.object(vault, "kept", {}),
            patch.object(vault.threading, "Timer"),
        ):
            item.start()
            self.addCleanup(item.stop)

    def refused(self, code, job, *args, **more):
        with self.assertRaisesRegex(host.GuardError, "^" + code + "$"):
            job(*args, **more)


class Sites(Base):
    def test_a_login_is_offered_on_its_own_site_and_below_it_only(self):
        def offered(saved, page, **more):
            row = login("x", "y")
            row["login"]["uris"] = [dict(uri=saved, **more)]
            origin, name = vault.site(page)
            return providers.saved_for(row, origin, name)

        for saved, page in (
            ("https://example.org", "https://example.org"),
            ("example.org/login?x=1", "https://example.org"),
            ("https://www.example.org", "https://login.example.org"),
            ("https://example.org:443/", "https://a.b.example.org"),
            ("http://localhost:8080/x", "http://localhost:8080"),
        ):
            self.assertTrue(offered(saved, page), (saved, page))
        for saved, page in (
            ("https://example.org", "https://example.org.evil.com"),
            ("https://example.org", "https://evil-example.org"),
            ("https://alice.github.io", "https://bob.github.io"),
            ("https://login.example.org", "https://example.org"),
            ("http://example.org", "https://example.org"),
            ("https://example.org:8443", "https://example.org"),
            ("http://localhost:8080", "http://localhost:8081"),
            ("https://org", "https://example.org"),
            ("", "https://example.org"),
            ("androidapp://com.example", "https://com.example"),
        ):
            self.assertFalse(offered(saved, page), (saved, page))
        self.assertFalse(offered("https://example.org", "https://a.example.org", exact=True))


class KeePassXC(Base):
    XML = """<KeePassFile><Meta><RecycleBinUUID>YmluYmluYmluYmluYmluYg==</RecycleBinUUID></Meta><Root><Group>
      <UUID>cm9vdHJvb3Ryb290cm9vdA==</UUID><Entry><UUID>MDEyMzQ1Njc4OWFiY2RlZg==</UUID>%s<History><Entry>
      <UUID>MDEyMzQ1Njc4OWFiY2RlZg==</UUID><String><Key>URL</Key><Value>https://old.example</Value></String></Entry></History></Entry>
      <Group><UUID>YmluYmluYmluYmluYmluYg==</UUID><Entry><UUID>MDEyMzQ1Njc4OWFiY2RlZg==</UUID>
      <String><Key>URL</Key><Value>https://deleted.example</Value></String></Entry></Group></Group></Root></KeePassFile>"""

    def setUp(self):
        super().setUp()
        database = self.root / "a.kdbx"
        database.write_text("")
        self.config.update(passwords="keepassxc", keepassxcDatabase=str(database))
        self.fields = dict(
            Title="Example", UserName="someone", Password="stand-in", URL="https://example.org"
        )
        self.calls, self.why = [], ""

        def run(command, data=None, env=None, timeout=60):
            self.calls.append((command, data))
            strings = "".join(
                "<String><Key>%s</Key><Value>%s</Value></String>" % i for i in self.fields.items()
            )
            return (1, "", self.why) if self.why else (0, self.XML % strings, "")

        change = patch.object(providers, "run", run)
        change.start()
        self.addCleanup(change.stop)

    def test_a_sign_in_opens_the_database_once_and_its_password_stays_off_the_command_line(self):
        self.fields["otp"] = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"
        self.assertEqual(vault.credential("https://example.org", "username"), "someone")
        self.assertEqual(vault.credential("https://example.org", "password"), "stand-in")
        self.assertRegex(vault.credential("https://example.org", "totp"), r"^\d{6}$")
        self.assertEqual(len(self.calls), 1)
        command, data = self.calls[0]
        self.assertNotIn("stand-in", command)
        self.assertEqual(data, b"stand-in\n")

    def test_deleted_and_former_entries_and_hidden_ones_are_not_offered(self):
        for page in ("https://deleted.example", "https://old.example"):
            self.refused("no_matching_login", vault.credential, page, "password")
        self.fields["BrowserHideEntry"] = "true"
        self.refused("no_matching_login", vault.credential, "https://example.org", "password")

    def test_a_key_file_alone_opens_it_and_nothing_at_all_does_not(self):
        self.kept.clear()
        self.refused("vault_locked", vault.credential, "https://example.org", "password")
        self.config["keepassxcKeyFile"] = "/key"
        vault.credential("https://example.org", "password")
        self.assertIn("--no-password", self.calls[0][0])

    def test_what_goes_wrong_has_a_reason(self):
        self.why = "Invalid credentials were provided, please try again."
        self.refused("vault_locked", vault.credential, "https://example.org", "password")
        self.why = "something else"
        self.refused("vault_request_failed", vault.credential, "https://example.org", "password")
        Path(self.config["keepassxcDatabase"]).unlink()
        self.refused("vault_file_missing", vault.credential, "https://example.org", "password")

    def test_saved_passkeys_sign_in_but_none_is_made_that_would_be_lost(self):
        self.fields.update(
            KPEX_PASSKEY_PRIVATE_KEY_PEM=PEM,
            KPEX_PASSKEY_CREDENTIAL_ID="MDEyMw",
            KPEX_PASSKEY_RELYING_PARTY="example.org",
            KPEX_PASSKEY_USERNAME="someone",
            KPEX_PASSKEY_USER_HANDLE="dXNlcg",
        )
        found, names = vault.passkeys("https://login.example.org")
        self.assertEqual((len(found), names, found[0]["signCount"]), (1, ["someone"], 0))
        self.assertEqual(vault.passkeys("https://example.com")[0], [])
        self.assertFalse(vault.can_save_passkeys())
        self.refused("passkey_not_kept", vault.save_passkey, "https://example.org", dict(found[0]))
        # A key of another kind is left alone.
        self.fields["KPEX_PASSKEY_PRIVATE_KEY_PEM"] = PEM.replace("hkjO", "hkjP")
        self.assertEqual(vault.passkeys("https://example.org")[0], [])


class ProtonPass(Base):
    def setUp(self):
        super().setUp()
        self.config["passwords"] = "proton-pass"
        self.session, self.agent, self.calls = True, False, []
        self.item = dict(
            id="abc==",
            share_id="s1",
            content=dict(
                title="Example",
                content=dict(
                    Login=dict(
                        email="me@example.org",
                        username="",
                        password="stand-in",
                        urls=["https://example.org"],
                        totp_uri="",
                        passkeys=[],
                        autofill_urls=[dict(url="https://other.example", mode="Never")],
                    )
                ),
            ),
        )

        def run(command, data=None, env=None, timeout=60):
            args = command[1:]
            self.calls.append((args, data, env))
            if args == ["login"]:
                self.session = env.get("PROTON_PASS_PERSONAL_ACCESS_TOKEN") == "a::b"
                return (0 if self.session else 1), "", ""
            if not self.session:
                return 1, "", "there is no session"
            if args[:2] == ["vault", "list"]:
                return (
                    0,
                    json.dumps(
                        dict(
                            vaults=[
                                dict(name="Main", vault_id="v", share_id="s1"),
                                dict(name="Agents", vault_id="w", share_id="s2"),
                            ]
                        )
                    ),
                    "",
                )
            if args[:2] == ["item", "list"]:
                if "--show-secrets" in args and self.agent:
                    return 1, "", "Error: --show-secrets is not allowed with an agent session"
                items = [self.item] if "s1" in args else []
                return (
                    0,
                    json.dumps(
                        dict(
                            items=items
                            if "--show-secrets" in args
                            else [dict(id=i["id"]) for i in items]
                        )
                    ),
                    "",
                )
            if args[:2] == ["item", "view"]:
                return 0, json.dumps(dict(item=self.item, attachments=[])), ""
            return 0, "new-id==\n", ""

        change = patch.object(providers, "run", run)
        change.start()
        self.addCleanup(change.stop)

    def test_a_login_with_only_an_email_and_a_site_switched_off(self):
        self.assertEqual(vault.credential("https://example.org", "username"), "me@example.org")
        self.assertEqual(vault.credential("https://example.org", "password"), "stand-in")
        self.refused("no_matching_login", vault.credential, "https://other.example", "password")

    def test_a_session_that_ended_is_renewed_once(self):
        self.session = False
        self.assertEqual(vault.credential("https://example.org", "password"), "stand-in")
        self.assertEqual(sum(a == ["login"] for a, _, _ in self.calls), 1)
        self.session, self.kept["proton-pass-token"] = False, "old::b"
        vault.kept.clear()
        self.refused("vault_locked", vault.credential, "https://example.org", "password")

    def test_a_token_that_may_only_open_items_one_by_one(self):
        self.agent = True
        self.assertEqual(vault.credential("https://example.org", "password"), "stand-in")
        self.assertIn("view", [a[1] for a, _, _ in self.calls if len(a) > 1])
        self.assertTrue(self.calls[0][2]["PROTON_PASS_AGENT_REASON"])

    def test_a_new_login_goes_to_the_chosen_vault_and_not_through_the_command_line(self):
        self.config["protonVault"] = "Agents"
        self.assertEqual(vault.register("https://new.example", "me@new.example"), "new-id==")
        args, data, _ = self.calls[-1]
        made = json.loads(data)
        self.assertIn("s2", args)
        self.assertNotIn(made["password"], " ".join(args))
        self.assertEqual(
            (made["email"], made["urls"], len(made["password"])),
            ("me@new.example", ["https://new.example"], 24),
        )
        self.config["protonVault"] = "Gone"
        self.refused("vault_request_failed", vault.register, "https://new.example", "you")

    def test_no_secret_is_part_of_any_command_line(self):
        self.session = False
        vault.credential("https://example.org", "password")
        said = " ".join(" ".join(a) for a, _, _ in self.calls)
        for secret in ("a::b", "stand-in"):
            self.assertNotIn(secret, said)

    def test_its_passkeys_are_not_available(self):
        self.refused("no_passkeys_here", vault.passkeys, "https://example.org")


class Ente(Base):
    def setUp(self):
        super().setUp()
        self.config["codes"] = ["ente"]
        self.saved = [dict(id="1", name="Example", accountName="someone", type="totp")]
        self.offline = False
        self.calls = []

        def run(command, data=None, env=None, timeout=60):
            self.calls.append(command)
            if self.offline and "--offline" not in command:
                return 1, "", "no connection"
            if command[3] == "list":
                self.assertEqual(command[4:6], ["--website", "login.example.org"])
                return 0, json.dumps(self.saved), ""
            return (
                0,
                json.dumps(dict(self.saved[0], otp="123456", validUntil="2100-01-01T00:00:00Z")),
                "",
            )

        for item in (
            patch.object(providers, "run", run),
            patch.object(
                vault, "logins", lambda *_: [login("Example", "someone", "https://example.org")]
            ),
            patch.object(vault, "sync", lambda *_a, **_k: None),
        ):
            item.start()
            self.addCleanup(item.stop)
        self.config["passwords"] = "keepassxc"

    def code(self):
        return vault.credential("https://login.example.org", "totp")

    def test_it_is_asked_when_the_password_manager_has_no_code(self):
        self.assertEqual(self.code(), "123456")
        self.config["codes"] = []
        self.refused("unsupported_otp", self.code)

    def test_the_account_decides_between_several_and_none_is_guessed(self):
        self.saved.append(dict(id="2", name="Example", accountName="somebody else", type="totp"))
        self.assertEqual(self.code(), "123456")
        self.saved[1]["accountName"] = "someone"
        self.refused("ambiguous_code", self.code)
        self.saved.clear()
        self.refused("unsupported_otp", self.code)

    def test_without_a_connection_the_last_synced_codes_are_used(self):
        self.offline = True
        self.assertEqual(self.code(), "123456")


class ReadingTexts(Base):
    def test_the_code_in_a_message(self):
        for text, code in (
            ("Your code is 4821", "4821"),
            ("رمز التحقق: ٦١٧١ لا تشاركه مع أحد", "6171"),
            ("كلمة المرور لمرة واحدة 5521 صالحة لمدة 5 دقائق", "5521"),
            ("G-123456 is your Google verification code.", "123456"),
            ("Your verification code is 123 456. Expires in 10 min", "123456"),
            ("OTP 9921 for purchase SAR 1500 at X card ending 4433", "9921"),
            ("Your 2026 code is 8811", "8811"),
            ("Code 1234 at 10:45 on 23/12/2026", "1234"),
            ("7788 is your code\n\n@login.example.org #7788", "7788"),
            ("@example.org #AB12CD", "AB12CD"),
            # No code, or no telling which.
            ("Meet me at 1430 tomorrow", None),
            ("Call 0501234567 about your code", None),
            ("Use 5566 or 7788 as code", None),
            ("Password 1111 code 2222", None),
            ("Your code is on its way: https://example.org/123456", None),
        ):
            self.assertEqual(codes.read_code(text), code, text)

    def test_a_message_belongs_to_a_site_only_by_the_name_its_owner_has(self):
        for name, sender, text, answer in (
            ("login.zatca.gov.sa", "ZATCA", "رمز 1234", True),
            ("accounts.google.com", "Google", "code 1", True),
            ("app.stcpay.com.sa", "STC Pay", "code 1", True),
            ("login.example.org", "+15550100", "code\n@example.org #1234", True),
            # Anybody can put a bank's name in front of their own.
            ("mybank.evil.com", "MyBank", "code 1", None),
            ("mybank.github.io", "MyBank", "code 1", None),
            ("evil.github.io", "GitHub", "code 1", None),
            ("mybank.evil.gov.sa", "MyBank", "code 1", None),
            ("code.com", "X", "your code is 1", None),
            ("example.org", "+15550100", "your code is 1", None),
            # It names another site itself.
            ("example.org", "Example", "code\n@mybank.com #1234", False),
        ):
            self.assertIs(codes.belongs(name, sender, text), answer, (name, sender))
        self.config["codeSenders"] = {"example.org": ["ACME"]}
        self.assertTrue(codes.belongs("login.example.org", "Acme", "code 1"))
        self.assertIsNone(codes.belongs("evil.com", "Acme", "code 1"))


class Texted(Base):
    def setUp(self):
        super().setUp()
        self.config["codes"] = ["messages"]
        self.began = time.time() - 60
        self.texts = []
        self.saved = [login("Example", "someone", "https://zatca.gov.sa")]

        def ask(_self, *args, timeout=15):
            if args[0] == "chats":
                return 0, "\n".join(
                    json.dumps(dict(id=i, last_message_at=self.at(t[2])))
                    for i, t in enumerate(self.texts)
                )
            i = int(args[args.index("--chat-id") + 1])
            sender, text, ago = self.texts[i][:3]
            return 0, json.dumps(
                dict(
                    guid=str(i), sender=sender, text=text, created_at=self.at(ago), is_from_me=False
                )
            )

        for item in (
            patch.object(codes.Messages, "ask", ask),
            patch.object(codes.Messages, "used", set()),
            patch.object(
                vault,
                "logins",
                lambda _o, name: self.saved if name.endswith("zatca.gov.sa") else [],
            ),
            patch.object(vault, "sync", lambda *_a, **_k: None),
            patch.object(codes.time, "sleep"),
        ):
            item.start()
            self.addCleanup(item.stop)

    @staticmethod
    def at(ago):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago))

    def code(self, page="https://login.zatca.gov.sa"):
        found, spend = vault.texted(page, self.began, wait=0)
        spend()
        return found

    def test_the_newest_one_since_the_sign_in_began_and_each_only_once(self):
        self.texts = [
            ("ZATCA", "code 1111", 300),
            ("ZATCA", "code 2222", 30),
            ("ZATCA", "code 3333", 5),
        ]
        self.assertEqual(self.code(), "3333")
        self.assertEqual(self.code(), "2222")
        # What was sent for an earlier attempt is never used.
        self.refused("no_text_yet", self.code)

    def test_a_code_of_another_site_is_never_typed(self):
        self.texts = [("MyBank", "OTP 9090 for SAR 500", 5)]
        self.refused("text_unsure", self.code)
        self.texts = [("ZATCA", "code 1234\n@mybank.com #1234", 5)]
        self.refused("no_text_yet", self.code)

    def test_only_a_site_the_owner_has_a_login_for_may_ask(self):
        self.texts = [("Evil", "code 1234", 5)]
        self.refused("no_matching_login", self.code, "https://evil.com")

    def test_not_set_up_is_said_plainly_and_nothing_is_written_down_but_the_site(self):
        self.texts = [("ZATCA", "code 3333", 5)]
        self.code()
        self.assertNotIn("3333", json.dumps(self.trail))
        self.config["codes"] = []
        self.refused("no_texts", self.code)


class Texts(Base):
    def test_every_reason_reaches_the_agent_in_words(self):
        here = Path(__file__).resolve().parents[1]
        source = "".join(
            (here / name).read_text()
            for name in ("vault.py", "providers.py", "codes.py", "proxy.py", "page.js")
        )
        found = set(re.findall(r"""(?:GuardError\(|require\([^\n]*, )"([a-z_]+)"\)""", source))
        found |= set(re.findall(r"error: '([a-z_]+)'", source))
        self.assertGreater(len(found), 25)
        # Only a mistake in this code could cause these.
        self.assertEqual(found - set(words.FAILURES) - {"bad_field"}, set())
        self.assertNotIn(
            "{vault}", json.dumps(words.named(words.TOOLS)) + words.failure("vault_locked")
        )


class Unlocking(Base):
    """A vault that got locked, with a stand-in for the CLI."""

    def setUp(self):
        super().setUp()
        self.valid, self.stored, self.calls = "S" * 44, "S" * 44, []
        self.right = "stand-in master"

        def run_bw(args, data=None, timeout=60, **env):
            self.calls.append((args[0], sorted(env)))
            say = lambda code, out=b"", err=b"": SimpleNamespace(returncode=code, stdout=out, stderr=err)  # noqa: E731
            if args[0] == "unlock":
                self.assertNotIn(self.right, " ".join(args))
                if env["BW_PASSWORD"] != self.right:
                    return say(1, err=b"Invalid master password.")
                self.valid = chr(ord(self.valid[0]) + 1) * 44
                return say(0, self.valid.encode())
            open_ = env["BW_SESSION"] == self.valid
            if args[0] == "status":
                return say(0, json.dumps({"status": "unlocked" if open_ else "locked"}).encode())
            return say(0, b"[]") if open_ else say(1, err=b"Vault is locked.")

        def session():
            host.require(self.stored, "vault_locked")
            return self.stored

        for item in (
            patch.object(vault, "run_bw", run_bw),
            patch.object(vault, "session", session),
            patch.object(vault, "keep_session", lambda value: setattr(self, "stored", value)),
            patch.object(keep, "drop", lambda name: self.kept.pop(name, None)),
            patch.object(host, "root", lambda: self.root),
        ):
            item.start()
            self.addCleanup(item.stop)

    def did(self):
        return [name for name, _ in self.calls]

    def test_it_stays_locked_without_a_password_left_for_it(self):
        self.valid = "X" * 44
        self.refused("vault_locked", vault.bw, "list", "items")
        self.stored = None
        self.refused("vault_locked", vault.bw, "list", "items")
        self.assertNotIn("unlock", self.did())

    def test_it_opens_again_once_and_goes_on(self):
        self.kept[vault.MASTER] = self.right
        self.valid = "X" * 44
        self.assertEqual(vault.bw("list", "items"), "[]")
        self.assertEqual(self.did(), ["list", "unlock", "list"])
        self.valid = "X" * 44
        vault.ready()
        self.stored = None
        self.assertEqual(vault.bw("list", "items"), "[]")
        self.assertEqual(self.did().count("unlock"), 3)
        self.assertIn(("unlock", "bitwarden", "ok"), self.trail)

    def test_a_session_another_program_made_is_used(self):
        self.kept[vault.MASTER] = self.right
        self.assertEqual(vault.unlock("old"), self.stored)
        self.assertEqual(self.calls, [])

    def test_a_changed_password_is_tried_once_and_forgotten(self):
        self.kept[vault.MASTER] = "former"
        self.valid = "X" * 44
        self.refused("vault_locked", vault.bw, "list", "items")
        self.refused("vault_locked", vault.bw, "list", "items")
        self.assertEqual(self.did().count("unlock"), 1)
        self.assertNotIn(vault.MASTER, self.kept)


class Asking(Unlocking):
    """The owner's other programs, through the helper on the desktop."""

    def test_only_reading_is_answered(self):
        self.assertEqual(desktop.look(["list", "items"]), dict(ok=True, out="[]"))
        for bad in (["delete", "item", "x"], ["list"], ["unlock", "--raw"], ["export"], "list items", [1], []):
            self.assertEqual(desktop.look(bad), dict(ok=False, error="bad_request"))
        self.assertEqual(set(self.did()), {"list"})

    def test_a_locked_vault_opens_for_them_too_or_they_hear_why(self):
        self.valid = "X" * 44
        self.assertEqual(desktop.look(["sync"]), dict(ok=False, error="vault_locked"))
        self.kept[vault.MASTER] = self.right
        self.assertTrue(desktop.look(["sync"])["ok"])

    def test_a_question_is_answered_on_the_agents_pipe(self):
        here, there = Pipe()
        here.send_bytes(desktop.QUESTION + b'["list", "items"]')
        desktop.attend(there, [])
        self.assertEqual(json.loads(here.recv_bytes()), dict(ok=True, out="[]"))


class Keeping(unittest.TestCase):
    @unittest.skipUnless(host.WINDOWS, "Windows")
    def test_windows_protects_and_opens(self):
        self.assertEqual(keep.dpapi(keep.dpapi(b"stand-in", True), False), b"stand-in")
        self.assertIsNone(keep.dpapi(b"not protected", False))

    @unittest.skipIf(host.WINDOWS, "a file mode")
    def test_without_a_keyring_a_file_only_this_user_can_read(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(keep, "ROOT", Path(folder)),
            patch.object(keep, "MAC", False),
            patch.object(keep.shutil, "which", lambda _: None),
        ):
            keep.put("self-test", 'a "b" é')
            self.assertEqual(keep.get("self-test"), 'a "b" é')
            self.assertEqual((Path(folder) / "kept-self-test").stat().st_mode & 0o777, 0o600)
            keep.drop("self-test")
            self.assertIsNone(keep.get("self-test"))

    def test_settings_take_only_what_is_known(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(settings, "CONFIG", Path(folder) / "c.json"),
        ):
            settings.CONFIG.write_text(
                json.dumps(
                    dict(
                        passwords="1password",
                        codes=["messages", "x"],
                        codeSenders={"A.org": ["B", 5], "c": "d"},
                    )
                )
            )
            found = settings.load()
            self.assertEqual((found["passwords"], found["codes"]), ("bitwarden", ["messages"]))
            self.assertEqual(found["codeSenders"], {"a.org": ["B"]})


if __name__ == "__main__":
    unittest.main(verbosity=1)
