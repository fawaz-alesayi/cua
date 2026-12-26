# Passwords for Cua Driver

Lets an agent sign in to websites with the logins you already saved, without
ever seeing a password. It is an MCP server that starts `cua-driver mcp`,
passes all of the driver's own tools through, and adds three:

| Tool | What it does |
| --- | --- |
| `login` | Fills in the saved username, password or one-time code, whichever the page asks for, and presses Enter |
| `new_login` | Saves a new login with a strong random password before the agent submits a sign-up form |
| `passkey` | Signs in with a saved passkey, or saves a new one, without a prompt |

The driver itself needs no change for this. The browser must be reachable by
its `browser` tool.

## Set up

You need Python 3.10 or newer, Node.js (for passkeys and Bitwarden) and the
command line tool of your password manager.

```bash
python3 libs/cua-driver/plugins/passwords connect bitwarden
python3 libs/cua-driver/plugins/passwords doctor
```

Then give your agent this MCP server instead of `cua-driver mcp`:

```json
{
  "command": "python3",
  "args": ["/path/to/libs/cua-driver/plugins/passwords", "mcp", "--grant", "existing-profile"]
}
```

Everything after `mcp` goes to `cua-driver mcp`. Without anything it is
`--grant existing-profile`. `CUA_DRIVER` names another driver program.

Logins and codes can come from:

| Source | Command | Passwords | Codes | Passkeys |
| --- | --- | --- | --- | --- |
| Bitwarden | `connect bitwarden` | yes, and new ones | yes | use and save |
| Proton Pass | `connect proton-pass` | yes, and new ones | yes | no |
| KeePassXC | `connect keepassxc --database <file>` | yes, and new ones | yes | use |
| Ente Auth | `connect ente` | | yes | |
| Messages (Mac) | `connect messages` | | codes texted to your phone | |

When Bitwarden locks itself, only you can open it. If your agents have to go on
without you, `connect bitwarden --unattended` keeps the master password in the
login keychain (macOS), the keyring (Linux) or protected for your Windows user,
and opens the vault with it when needed. Whatever runs as you can then open the
vault too. `disconnect bitwarden` takes the password away again, and it is
forgotten as soon as Bitwarden no longer accepts it.

### Windows

Agents that run outside your desktop, such as in a service, over SSH or in
WSL, cannot reach your browser or your unlocked password manager. For those,
install a small helper once. It starts with your desktop:

```powershell
python libs\cua-driver\plugins\passwords desktop-install --direct --grant existing-profile
```

The agent's command stays the same. In WSL, use the Windows Python by its path,
`/mnt/c/.../python.exe`, and the Windows path of this folder.
`desktop-remove` takes the helper away.

Your own programs outside the desktop can read from Bitwarden through the same
helper: `desktop.ask(["list", "items"])` returns what `bw` prints. It only
answers questions; it changes nothing.

## What keeps a password safe

- It goes from your password manager's own tool into the page. It is not part
  of any answer to the agent, any command line or any log.
- It is only filled in on the site it was saved for, over https, and only into
  a password box. The check and the filling are one step in the page, so
  neither a redirect nor a page that moves the cursor can make it go elsewhere.
- From then on it is removed from everything the driver returns, and drawn as
  dots in the page and its pictures, also when the page repeats it.
- A texted code is only used if the message says it is for that site.
- `audit.jsonl` in `~/.config/cua-passwords` (Windows: `%LOCALAPPDATA%\cua-passwords`)
  records what was used, where and
  when, without values.

An agent that sets out to read a password from the page can do so: it may run
any script there. This guards against accidents, not against an agent you do
not trust.

## Limits

- A sign-in form inside another site's frame cannot be filled.
- CAPTCHAs and approvals on your phone stay with you. The agent asks, and shows
  you the tab when you agree.

## Tests

```bash
cd libs/cua-driver/plugins/passwords/tests
python3 test_sources.py
node authenticator.test.cjs
PLAYWRIGHT=/path/to/node_modules/playwright-core python3 test_plugin.py
```

They use stand-ins for the password managers and the driver, and a headless
browser with an empty profile.
