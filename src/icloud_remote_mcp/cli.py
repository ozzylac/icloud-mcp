"""Command line: `icloud-remote-mcp serve | setup | revoke`."""

import argparse
import getpass
import json
import os
import subprocess
import sys

from . import __version__
from .config import env_file_path, read_env_file, state_dir


def _restart(service: str | None) -> None:
    if service:
        subprocess.run(["systemctl", "restart", service], check=False)
        print(f"Restarted {service}. Status: systemctl status {service}")


def _write_private(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _clear_sessions(directory: str) -> None:
    """Empty the session store in place, so the file keeps its owner and the server reloads it."""
    path = os.path.join(directory, "oauth.json")
    if os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump({}, f)


def _show_qr(uri: str) -> None:
    try:
        import qrcode

        qr = qrcode.QRCode(border=1)
        qr.add_data(uri)
        qr.print_ascii(invert=True)
    except Exception:
        print("(QR code unavailable in this terminal)")


def cmd_setup(args) -> None:
    import pyotp

    from .oauth_store import hash_password

    path = args.env_file or env_file_path()
    old = read_env_file(path) if os.path.exists(path) else {}

    def ask(label, key, secret=False):
        cur = old.get(key, "")
        hint = " (Enter = keep current)" if cur else ""
        value = (getpass.getpass if secret else input)(f"{label}{hint}: ").strip()
        return value or cur

    print(f"=== iCloud MCP server setup ({path}) ===")
    apple_id = ask("Apple ID (email)", "APPLE_ID")
    app_pw = ask("App-specific password (xxxx-xxxx-xxxx-xxxx)", "APPLE_APP_PASSWORD", secret=True)
    mail_from = ask("Sender address for outgoing mail (e.g. you@icloud.com)", "MAIL_FROM") or apple_id
    mail_name = ask("Display name for outgoing mail (optional)", "MAIL_NAME")
    base_url = ""
    while not base_url.startswith("https://"):
        base_url = ask("Public server URL, https (e.g. https://mcp.example.com)", "BASE_URL").rstrip("/")

    from .clients import PRESETS, parse_names

    print("\nApps allowed to connect (comma list, or `all`):")
    for name, preset in PRESETS.items():
        print(f"  {name:<11} {preset['about']}")
    while True:
        allowed = ask("Allowed apps", "ALLOWED_CLIENTS") or "claude"
        known, unknown = parse_names(allowed)
        if known and not unknown:
            break
        print(f"Unknown: {', '.join(unknown) or allowed}")
    allowed = ",".join(known)

    pw_hash = old.get("LOGIN_PASSWORD_HASH", "")
    if not pw_hash or input("Change the sign-in password? (y/N): ").lower() == "y":
        while True:
            p1 = getpass.getpass("New sign-in password (12 characters min): ")
            if len(p1) < 12:
                print("Too short.")
                continue
            if p1 != getpass.getpass("Confirm: "):
                print("They differ, try again.")
                continue
            pw_hash = hash_password(p1)
            break

    totp = old.get("TOTP_SECRET", "")
    new_totp = not totp or input("Regenerate the two-factor secret? (y/N): ").lower() == "y"
    if new_totp:
        totp = pyotp.random_base32()

    values = {
        "APPLE_ID": apple_id,
        "APPLE_APP_PASSWORD": app_pw,
        "MAIL_FROM": mail_from,
        "MAIL_NAME": mail_name,
        "LOGIN_PASSWORD_HASH": pw_hash,
        "TOTP_SECRET": totp,
        "BASE_URL": base_url,
        "ALLOWED_CLIENTS": allowed,
        "STATE_DIR": old.get("STATE_DIR") or state_dir(),
        "TZ_NAME": old.get("TZ_NAME") or os.environ.get("TZ_NAME", "Europe/Paris"),
    }
    for key, value in old.items():  # keep settings added by hand (REDIRECT_HOSTS, ALLOWED_ORIGINS, PORT…)
        values.setdefault(key, value)
    if new_totp:
        uri = pyotp.TOTP(totp).provisioning_uri(name="icloud-mcp", issuer_name="iCloud MCP")
        print("\nScan this QR code with your authenticator app (Google Authenticator, Authy, Apple Passwords…):\n")
        _show_qr(uri)
        print(f"Or enter the key by hand: {totp}\n")
        while True:
            code = input("Enter the 6-digit code shown by the app to check: ").strip()
            if pyotp.TOTP(totp).verify(code, valid_window=1):
                print("Code is correct.")
                break
            print("Wrong code, try again.")

    _write_private(path, "".join(f"{k}={v}\n" for k, v in values.items()))
    if new_totp:
        _clear_sessions(values["STATE_DIR"])
    print(f"Saved {path}.")
    _restart(args.restart)


def cmd_revoke(args) -> None:
    directory = args.state_dir or state_dir()
    _clear_sessions(directory)
    tokens = os.path.join(directory, "tokens.json")
    if os.path.exists(tokens):
        with open(tokens, "w", encoding="utf-8") as f:
            json.dump({}, f)
    print("Every session and static token is revoked. Sign in again from your app.")


def _tokens_path(args) -> str:
    return os.path.join(args.state_dir or state_dir(), "tokens.json")


def _load_tokens(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def _save_tokens(path: str, tokens: dict) -> None:
    if os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:  # in place: keeps the file's owner
            json.dump(tokens, f)
    else:
        _write_private(path, json.dumps(tokens))


def cmd_token(args) -> None:
    import hashlib
    import secrets
    import time

    path = _tokens_path(args)
    tokens = _load_tokens(path)
    if args.action == "list":
        if not tokens:
            print("No static tokens.")
        for t in tokens.values():
            print(f"{t['name']}\tcreated {time.strftime('%Y-%m-%d %H:%M', time.localtime(t['created']))}")
        return
    if not args.name:
        sys.exit("A token name is required.")
    if args.action == "add":
        if any(t["name"] == args.name for t in tokens.values()):
            sys.exit(f"A token named {args.name!r} already exists.")
        value = "icm_" + secrets.token_urlsafe(32)
        tokens[hashlib.sha256(value.encode()).hexdigest()] = {"name": args.name, "created": int(time.time())}
        _save_tokens(path, tokens)
        print(f"Token {args.name!r} created. It is shown only once; keep it like a password:\n\n  {value}\n")
        print("Send it as the header:  Authorization: Bearer <token>")
    elif args.action == "remove":
        kept = {h: t for h, t in tokens.items() if t["name"] != args.name}
        if len(kept) == len(tokens):
            sys.exit(f"No token named {args.name!r}.")
        _save_tokens(path, kept)
        print(f"Token {args.name!r} removed.")


def cmd_serve(args) -> None:
    from .server import main

    main()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="icloud-remote-mcp", description="Self-hosted iCloud MCP server.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="run the server (default)").set_defaults(func=cmd_serve)

    p = sub.add_parser("setup", help="interactive configuration: credentials, sign-in password, TOTP")
    p.add_argument("--env-file", help="where to write the settings (default: $ENV_FILE or $STATE_DIR/env)")
    p.add_argument("--restart", metavar="SERVICE", help="systemd service to restart afterwards")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("revoke", aliases=["revoquer"], help="sign out every client, immediately")
    p.add_argument("--state-dir", help="state directory (default: $STATE_DIR)")
    p.set_defaults(func=cmd_revoke)

    p = sub.add_parser("token", help="static bearer tokens for MCP clients without OAuth")
    p.add_argument("action", choices=["add", "list", "remove"])
    p.add_argument("name", nargs="?", help="a label such as lm-studio")
    p.add_argument("--state-dir", help="state directory (default: $STATE_DIR)")
    p.set_defaults(func=cmd_token)

    args = parser.parse_args(argv)
    (getattr(args, "func", None) or cmd_serve)(args)


if __name__ == "__main__":
    sys.exit(main())
