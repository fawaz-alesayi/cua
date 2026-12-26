"""Passwords, one-time codes and passkeys for Cua Driver.

python3 <this folder> mcp [driver options]    the MCP server agents use
python3 <this folder> connect <source>        choose where secrets come from
python3 <this folder> disconnect <source>
python3 <this folder> doctor                  whether they answer
python3 <this folder> unlock                  open Bitwarden again (connect bitwarden --unattended)

Windows, for agents outside your desktop (services, SSH, WSL):
python <this folder> desktop-install [driver options]
python <this folder> desktop-remove
"""

import argparse
import sys

if sys.version_info < (3, 10):
    sys.exit("cua-passwords needs Python 3.10 or newer.")

import settings


def main():
    more = sys.argv[2:]
    if sys.argv[1:2] == ["mcp"]:
        import desktop

        if desktop.outside():
            return desktop.relay()
        import proxy

        return proxy.serve(more)
    if settings.WINDOWS and sys.argv[1:2] in (["desktop"], ["desktop-install"], ["desktop-remove"]):
        import desktop

        return {
            "desktop": lambda: desktop.serve(more),
            "desktop-install": lambda: desktop.install(more),
            "desktop-remove": desktop.remove,
        }[sys.argv[1]]()
    sources = [*settings.PASSWORDS, *settings.CODES]
    parser = argparse.ArgumentParser(prog="cua-passwords", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=settings.VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("mcp", help="the MCP server; everything after it goes to cua-driver mcp")
    use = commands.add_parser("connect", help="choose a password manager, or a source of codes")
    use.add_argument("what", choices=sources)
    use.add_argument("--database", help="keepassxc: the .kdbx file")
    use.add_argument("--key-file", help="keepassxc: its key file")
    use.add_argument("--vault", help="proton-pass: the vault for new logins")
    use.add_argument(
        "--unattended",
        action="store_true",
        help="bitwarden: keep the master password in the system's own store and unlock with it",
    )
    commands.add_parser("unlock", help="make sure that Bitwarden is open, for other programs of yours")
    commands.add_parser("disconnect", help="forget what is kept for one").add_argument(
        "what", choices=sources
    )
    commands.add_parser("doctor", help="ask each source whether it answers")
    args = parser.parse_args()
    import connect
    import vault
    import words

    if args.command == "connect":
        try:
            connect.connect(args)
        except connect.Stop as ex:
            return str(ex)
        print("Connected %s." % {**settings.PASSWORDS, **settings.CODES}[args.what])
        return 0
    if args.command == "disconnect":
        connect.disconnect(args.what)
        print("Disconnected.")
        return 0
    if args.command == "unlock":
        try:
            vault.ready()
        except Exception as ex:
            return words.failure(str(ex) if str(ex) in words.FAILURES else "vault_request_failed")
        return 0
    bad = 0
    for name, state in vault.check().items():
        label = words.vault() if name == "passwords" else settings.CODES[name]
        print("%s: %s" % (label, "ok" if state == "ok" else words.failure(state)))
        bad += state != "ok"
    return bad


if __name__ == "__main__":
    sys.exit(main())
