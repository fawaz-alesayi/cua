"""What agents read: the tools, and what went wrong. A failure is always one of
these texts, so no value and nothing from a page can be part of one."""

import settings
from host import MACHINE

SELECTOR = "A CSS selector as the browser view prints it"
TAB = {"type": "string", "description": "Tab id. Leave out for the tab you work in."}
ACCOUNT = {
    "type": "string",
    "description": "Exact saved username. Only if the site has several logins",
}
ITEM = {"type": "string", "description": "Exact id or name of the saved login, if needed"}


def field(text):
    return {
        "type": ["boolean", "string"],
        "description": text + " " + SELECTOR + " if it is not found by itself",
    }


TOOLS = [
    dict(
        name="login",
        description=(
            "Sign in to the site in your browser tab with the login the user saved in {vault}. You never see "
            "the password or code. Call it with {} on a sign-in page: it fills whatever the page asks for "
            "(username, password or one-time code), presses Enter and shows the page. Call it again on each "
            "further step. Name fields only to fill just those. A code that is texted to the user is fetched "
            "too, if they set that up. Never ask the user for a password and never type one. If signing in "
            "fails twice, stop and report it, so that the account is not locked. For a CAPTCHA or an approval "
            "on their phone, tell the user and use the browser step show once they agree."
        ),
        inputSchema=dict(
            type="object",
            additionalProperties=False,
            properties=dict(
                username=field("Fill the username."),
                password=field("Fill the password."),
                code=field("Fill the one-time code."),
                code_value={
                    "type": "string",
                    "description": "A one-time code the user gave you or you read in an email, to fill in as the code",
                },
                submit={"type": "boolean", "description": "Press Enter afterwards. Default true"},
                account=ACCOUNT,
                item=ITEM,
                tab=TAB,
            ),
        ),
    ),
    dict(
        name="new_login",
        description=(
            "Create an account: save a new login for the site in your tab in {vault}, with a strong random "
            "password, before you submit the sign-up form. Returns the item id only. Then call login with that "
            "item, password:true and submit:false: it fills the password and the confirm box. Type the username "
            "or email into the form yourself, it is not secret."
        ),
        inputSchema=dict(
            type="object",
            additionalProperties=False,
            required=["username"],
            properties=dict(
                username={
                    "type": "string",
                    "description": "The username or email being registered",
                },
                name={"type": "string", "description": "Name of the item. Default: the site"},
                length={
                    "type": "integer",
                    "minimum": 12,
                    "maximum": 64,
                    "description": "Default 24",
                },
                symbols={
                    "type": "boolean",
                    "description": "Default true. Turn off if the site rejects them",
                },
                tab=TAB,
            ),
        ),
    ),
    dict(
        name="passkey",
        description=(
            "Sign in with a passkey saved in {vault}, or save a new one there, without any prompt. Pass the "
            "page's passkey button as click: it is pressed and the site's request answered, also when it comes "
            "a page later. Leave click out if the page asks by itself."
        ),
        inputSchema=dict(
            type="object",
            additionalProperties=False,
            properties=dict(
                click={"type": "string", "description": "The passkey button. " + SELECTOR},
                account=ACCOUNT,
                item=ITEM,
                tab=TAB,
            ),
        ),
    ),
]
INSTRUCTIONS = (
    "Sign in with the login tool, never by asking for or typing a password. new_login creates an account's "
    "password, passkey uses or saves a passkey."
)
FAILURES = {
    "vault_locked": "{vault} is locked on "
    + MACHINE
    + ", so nothing was filled. Only the user can unlock it. "
    "Report this; do not ask for a password.",
    "vault_cli_missing": "The command line tool of {vault} is missing. Only the user can fix that. Report it.",
    "vault_request_failed": "{vault} did not answer. Retry once; if it fails again, report it.",
    "vault_file_missing": "The password database is not where it was. Only the user can fix that. Report it.",
    "vault_agent_session": "{vault} refused this request. Report it.",
    "private_permissions": "A file with the vault's session can be read by others, so it is not used. Report it.",
    "no_matching_login": "No login saved in {vault} belongs to this site. To create an account, use new_login.",
    "ambiguous_login": "Several logins in {vault} belong to this site. Call again with account (the exact username) "
    "or item.",
    "item_requires_confirmation": "The user protected that login with their master password, so it cannot be used "
    "without them.",
    "unsupported_otp": "No one-time code is saved for this login. If the site sent the user a code, ask them for it "
    "and pass it as code_value.",
    "ambiguous_code": "Several one-time codes are saved for this site. Call again with account.",
    "codes_locked": "The authenticator app is not connected any more. Ask the user for the code and pass it as "
    "code_value.",
    "no_texts": "Codes texted to the user cannot be read on "
    + MACHINE
    + ". Ask them for the code and pass it as "
    "code_value.",
    "no_text_yet": "No texted code for this site has arrived. Check on the page that one was sent, then call again to "
    "wait longer.",
    "text_unsure": "A texted code arrived, but the message does not say that it is for this site, so it was not used. "
    "Ask the user for it and pass it as code_value.",
    "bad_code": "code_value is the code itself: 3 to 12 letters or digits.",
    "empty_value": "That login has no value for this field.",
    "login_already_saved": "A login with this username is already saved for this site. Use login.",
    "login_already_has_passkey": "That login already holds a passkey. Leave item out, and a new one is created.",
    "bad_origin": "This is not an https page, so no saved login applies to it.",
    "bad_username": "Give the username or email being registered.",
    "bad_name": "The name is too long or empty.",
    "bad_length": "A password has 12 to 64 characters.",
    "no_fields": "There is no sign-in field on the page now. Nothing was filled. If the form is not open yet, open it "
    "first. If you see the field, name it with a selector. A form inside another site's frame cannot be filled.",
    "bad_selector": "That is not a valid CSS selector. Nothing was filled.",
    "target_missing": "That field is not on the page now. Nothing was filled into it. If the page asks for the "
    "username first, submit that and call again. A form inside another site's frame cannot be filled.",
    "target_many": "Several fields fit. Nothing was filled into them. Name the right one with a selector.",
    "target_type": "That is not a text field. Nothing was filled.",
    "target_not_password": "That is not a password box, and a password only goes into one. Nothing was filled.",
    "target_unusable": "That field is switched off or read-only now. Nothing was filled.",
    "target_changed": "That field belongs to another site. Nothing was filled.",
    "target_refused": "The page did not keep what was filled in, so it was not submitted. Reload the page and try once "
    "more, then report it.",
    "value_too_long": "The saved value is longer than the field allows, so nothing was filled. For a new account, "
    "create the login with a shorter length.",
    "stale_page": "The page changed just then, so nothing was filled. Look at it and call again.",
    "no_reply": "The page did not answer, so it is not certain what was filled. Look at the page.",
    "no_passkeys_here": "{vault} does not give its passkeys to other programs. Sign in with the password.",
    "no_saved_passkey": "No passkey for this site is saved in {vault}. Sign in another way.",
    "passkey_not_asked": "The page did not ask for a passkey. Check that click is its passkey button.",
    "passkey_failed": "The site's passkey request did not fit any saved passkey, so it was declined.",
    "passkey_not_kept": "{vault} cannot store a new passkey from here, so none was made. Use a password.",
    "passkey_site_mismatch": "The passkey does not belong to this site.",
    "unsupported_passkey": "The saved passkey is of a kind that cannot be used here.",
    "node_missing": "Passkeys need Node.js, which was not found on " + MACHINE + ". Report it.",
    "bad_request": "Unknown or wrong argument.",
}


def vault():
    return settings.PASSWORDS[settings.load()["passwords"]]


def named(value, name=None):
    """A text or a tool with the name of the password manager in it."""
    name = name or vault()
    if isinstance(value, dict):
        return {k: named(v, name) for k, v in value.items()}
    if isinstance(value, list):
        return [named(v, name) for v in value]
    return value.replace("{vault}", name) if isinstance(value, str) else value


def failure(code):
    return named(
        FAILURES.get(code, "That did not work, and nothing more is known. Look at the page.")
    )
