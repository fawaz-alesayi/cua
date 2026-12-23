"""Passwords, one-time codes and passkeys for Cua Driver.

python3 <this folder> mcp [driver options]    the MCP server agents use
python3 <this folder> connect <source>        choose where secrets come from
python3 <this folder> disconnect <source>
python3 <this folder> doctor                  whether they answer
"""

import argparse
import sys

if sys.version_info < (3, 10):
    sys.exit("cua-passwords needs Python 3.10 or newer.")

import settings


def main():
    if sys.argv[1:2] == ["mcp"]:
        import proxy

        return proxy.serve(sys.argv[2:])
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
    bad = 0
    for name, state in vault.check().items():
        label = words.vault() if name == "passwords" else settings.CODES[name]
        print("%s: %s" % (label, "ok" if state == "ok" else words.failure(state)))
        bad += state != "ok"
    return bad


if __name__ == "__main__":
    sys.exit(main())
