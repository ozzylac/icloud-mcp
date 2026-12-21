# iCloud MCP

<!-- mcp-name: io.github.ozzylac/icloud-mcp -->

[![PyPI](https://img.shields.io/pypi/v/icloud-remote-mcp)](https://pypi.org/project/icloud-remote-mcp/) [![Docker](https://img.shields.io/badge/docker-ghcr.io%2Fozzylac%2Ficloud--mcp-blue)](https://github.com/ozzylac/icloud-mcp/pkgs/container/icloud-mcp)

A remote [MCP](https://modelcontextprotocol.io) server that gives any MCP client (Claude, ChatGPT, Cursor, VS Code, Gemini CLI, LM Studio…) access to your **iCloud calendar, mail and contacts** using a single Apple [app-specific password](https://support.apple.com/en-us/102654).

It runs on your own server behind nginx over HTTPS and protects itself with its own OAuth login (password + 6-digit code).

## Tools

| Area | Tools |
|---|---|
| Calendar (CalDAV) | `list_calendars`, `list_events`, `create_event`, `update_event`, `delete_event` |
| Reminders (CalDAV) | `list_reminders`, `create_reminder`, `complete_reminder` |
| Mail (IMAP/SMTP) | `list_mailboxes`, `search_mail`, `read_mail`, `flag_mail`, `move_mail`, `send_mail` |
| Contacts (CardDAV) | `search_contacts` |

Times default to `Europe/Paris`; set `TZ_NAME` to change it. Non-ASCII mailbox names are handled.

**Known limitation:** Reminders upgraded to Apple's new format (iOS 13 and later) are no longer served over CalDAV, and no app-specific password can reach them. The tool says so instead of failing.

## Performance

Talking to iCloud is the slow part, so the server avoids repeating work:

- **Persistent IMAP connections**: a small pool of logged-in connections is kept alive (NOOP every 4 minutes) instead of logging in on every call, and remembers which mailbox is already selected.
- **Cached calendar list** (refreshed in the background every 10 minutes) and **parallel queries** across calendars and address books.
- **uid index**: events seen in a listing are updated or deleted in a single request, without scanning every calendar.
- **Contacts preloaded** at startup and refreshed in the background (stale-while-revalidate).
- **Stateless JSON transport** (`stateless_http`, `json_response`): no session to lose when the server restarts.
- **Clear errors**: expected failures (bad date, unknown mailbox, unknown uid) reach the model with their message, so it can correct itself.

Typical latencies measured from a small cloud VM: listing six weeks of events ≈ 0.4 s (was 3 s), mail search ≈ 0.4 s (was 1.7 s), updating an event found by uid ≈ 0.3 s (was 4.8 s), contact search < 1 ms.

## Security

An app-specific password opens your whole iCloud, so the server is locked down:

- **Two-factor login** on the OAuth authorization page: a password (stored as a scrypt hash) and a TOTP code (a code that was already used is refused). Logins lock for 15 minutes after 5 failures, on top of nginx rate limiting.
- **You choose which apps may connect** (`ALLOWED_CLIENTS`: Claude only, Gemini only, both, or a custom list, see [Choosing which apps may connect](#choosing-which-apps-may-connect)); authorization codes are only sent there, and the sign-in page shows the destination.
- **Short-lived, hashed tokens**: access tokens last 1 hour, refresh tokens 30 days and rotate on each use. Optional static tokens for clients without OAuth are revocable. Only SHA-256 hashes are stored on disk.
- **Sandboxed systemd service**: dedicated user, `ProtectSystem=strict`, system call filtering, no capabilities (`systemd-analyze security` score: 1.2). It listens on `127.0.0.1` only. The Docker image runs as a non-root user.
- **Secrets kept out of the code**: they live in an env file with mode 600 (`/etc/icloud-mcp/env` with systemd, `/data/env` with Docker) and are entered through an interactive `setup` command.
- **MCP annotations**: sending, moving and deleting are marked destructive, so the client asks for confirmation.
- **Mail content flagged as untrusted** to Claude, against prompt injection.
- **Audit log** of every login and every write in `journalctl -u icloud-mcp`.
- **Input validation against injection**: email uids must be numeric (no IMAP command injection, even from a tool call steered by email content), event/reminder uids reject path separators and control characters, mailbox names are IMAP-UTF-7 encoded, and recipient addresses reject newlines (no header injection).
- **Open registration is bounded**: duplicate client registrations are collapsed and the client table is capped, so a flood of registrations cannot crowd out a real client. Failed sign-ins are rate-limited per source IP.

Tip: in your client, keep `send_mail`, `move_mail`, `update_event` and `delete_event` on "ask before running" (claude.ai: "Ask every time").

## Installation

Every option needs a public **HTTPS** URL in front of the server (a reverse proxy such as nginx or Caddy, or a tunnel), because Claude connects to it from the internet. The server itself listens on plain HTTP.

### Docker

```bash
# 1. Interactive setup: Apple ID, app-specific password, sign-in password, TOTP QR code
docker run -it --rm -v icloud-mcp:/data ghcr.io/ozzylac/icloud-mcp setup

# 2. Run it (only reachable from this machine; put your HTTPS reverse proxy in front)
docker run -d --name icloud-mcp --restart unless-stopped \
  -v icloud-mcp:/data -p 127.0.0.1:8765:8765 ghcr.io/ozzylac/icloud-mcp
```

Settings and sessions live in the `icloud-mcp` volume (`/data/env`, `/data/oauth.json`).

### pip / uvx

```bash
pipx install icloud-remote-mcp          # or: uv tool install icloud-remote-mcp
export STATE_DIR=~/.local/share/icloud-mcp
icloud-remote-mcp setup                 # writes $STATE_DIR/env
icloud-remote-mcp serve                 # listens on 127.0.0.1:8765
```

### Hardened systemd service (Ubuntu + nginx + Let's Encrypt)

```bash
# 1. Dedicated user and virtualenv
sudo useradd --system --home /opt/icloud-mcp --shell /usr/sbin/nologin icloudmcp
sudo mkdir -p /etc/icloud-mcp && sudo chmod 700 /etc/icloud-mcp
sudo apt install -y python3-venv
sudo python3 -m venv /opt/icloud-mcp/.venv
sudo /opt/icloud-mcp/.venv/bin/pip install icloud-remote-mcp

# 2. systemd service
sudo install -m 644 deploy/icloud-mcp.service /etc/systemd/system/
sudo systemctl daemon-reload

# 3. nginx
sudo install -m 644 deploy/nginx-limits.conf /etc/nginx/conf.d/icloud-mcp-limits.conf
sudo install -m 644 deploy/nginx-icloud-mcp.conf /etc/nginx/snippets/icloud-mcp.conf
#    then add "include snippets/icloud-mcp.conf;" to your 443 server block
sudo nginx -t && sudo systemctl reload nginx

# 4. Interactive setup, then start
sudo /opt/icloud-mcp/.venv/bin/icloud-remote-mcp setup --env-file /etc/icloud-mcp/env --restart icloud-mcp
sudo systemctl enable --now icloud-mcp
```

Run `setup` in your own terminal, so the secrets never pass through any tool or chat.

### Settings

`setup` writes them for you. They can also be passed as environment variables.

| Variable | Meaning |
|---|---|
| `APPLE_ID`, `APPLE_APP_PASSWORD` | iCloud account and app-specific password |
| `BASE_URL` | Public HTTPS URL of the server, e.g. `https://mcp.example.com` |
| `LOGIN_PASSWORD_HASH`, `TOTP_SECRET` | Sign-in password hash and TOTP secret |
| `MAIL_FROM`, `MAIL_NAME` | Sender address and display name for outgoing mail |
| `STATE_DIR` | Where the env file and the session store live (default `/var/lib/icloud-mcp`) |
| `ENV_FILE` | Env file to read (default `$STATE_DIR/env`) |
| `HOST`, `PORT` | Listen address (default `127.0.0.1:8765`) |
| `ALLOWED_CLIENTS` | Apps allowed to sign in, e.g. `claude` or `claude,chatgpt` (default `all`) |
| `TZ_NAME` | Time zone (default `Europe/Paris`) |

## Connecting

The server speaks standard MCP over Streamable HTTP at `https://your-domain/mcp`. Clients that support MCP OAuth find the sign-in page on their own through dynamic client registration; the others use a static token.

| Client | How to connect |
|---|---|
| **claude.ai / Claude apps** | Settings → Connectors → Add custom connector → `https://your-domain/mcp` |
| **Claude Code** | `claude mcp add --transport http -s user icloud https://your-domain/mcp`, then `/mcp` → Authenticate |
| **ChatGPT** | Settings → Apps & Connectors → developer mode → Create → URL `https://your-domain/mcp`, authentication OAuth |
| **Cursor** | `~/.cursor/mcp.json`: `{"mcpServers": {"icloud": {"url": "https://your-domain/mcp"}}}` |
| **VS Code (Copilot)** | `.vscode/mcp.json`: `{"servers": {"icloud": {"type": "http", "url": "https://your-domain/mcp"}}}` |
| **Gemini CLI** | `~/.gemini/settings.json`: `{"mcpServers": {"icloud": {"httpUrl": "https://your-domain/mcp"}}}` |
| **Clients without OAuth** (LM Studio, n8n, scripts, custom agents) | create a token and send it as `Authorization: Bearer <token>` (see below) |
| **stdio-only clients** | bridge with [mcp-remote](https://www.npmjs.com/package/mcp-remote): `npx mcp-remote https://your-domain/mcp` |

### Static tokens (clients without OAuth)

```bash
icloud-remote-mcp token add lm-studio     # prints the token once
icloud-remote-mcp token list
icloud-remote-mcp token remove lm-studio
```

Then configure the client with the header `Authorization: Bearer icm_…`, for example:

```json
{"mcpServers": {"icloud": {"url": "https://your-domain/mcp", "headers": {"Authorization": "Bearer icm_..."}}}}
```

A static token does not expire and skips the password + TOTP sign-in, so treat it like a password: one per client, and remove it when you stop using that client. Only its SHA-256 hash is stored (`$STATE_DIR/tokens.json`). With Docker, run the same commands through `docker exec icloud-mcp icloud-remote-mcp token …`.

### Choosing which apps may connect

`setup` asks which apps may sign in and stores the answer as `ALLOWED_CLIENTS`, a comma list of presets:

| Preset | Allows |
|---|---|
| `claude` | claude.ai, Claude apps and Claude Code |
| `claude-web` | claude.ai and Claude apps only, without local apps |
| `chatgpt` | ChatGPT connectors |
| `gemini` | Gemini CLI |
| `mistral` | Mistral Le Chat |
| `cursor` | Cursor |
| `vscode` | VS Code / GitHub Copilot (desktop and vscode.dev) |
| `windsurf` | Windsurf |
| `local` | any app on a computer: Claude Code, Gemini CLI, Codex, LM Studio, MCP Inspector… |
| `all` | every preset above (the default when `ALLOWED_CLIENTS` is not set) |

Examples: `ALLOWED_CLIENTS=claude` (Claude only), `ALLOWED_CLIENTS=gemini`, `ALLOWED_CLIENTS=claude,chatgpt`.

Apps running on your own computer all receive the sign-in result on a loopback address (`http://localhost:<port>`), so the server cannot tell them apart: `claude`, `gemini`, `vscode`, `windsurf` and `local` all let local apps in. Use `claude-web` to keep only the hosted Claude apps.

The setting is checked on every sign-in, token refresh and request: removing an app from the list cuts its access at once, even if it was already connected. Restart the server after changing it.

For an app with no preset, add where its sign-in should be sent (the log says `registration refused for redirect_uri …` when it tries):

| Variable | Example |
|---|---|
| `REDIRECT_HOSTS` | `app.example.com,*.example.org` (`*` allows any HTTPS host) |
| `REDIRECT_SCHEMES` | `zed,myapp` |
| `ALLOWED_ORIGINS` | `https://app.example.com` for browser-based clients (`*` allows any origin) |

Static tokens (`icloud-remote-mcp token add`) are not limited by these settings: you create each one yourself, for a client you choose.

The sign-in page always shows where access will be sent, so check it before you type your password and code.

## Management

```bash
icloud-remote-mcp setup     # change credentials, sign-in password or TOTP
icloud-remote-mcp revoke    # sign out every client and delete static tokens, immediately (no restart needed)
journalctl -u icloud-mcp    # audit log (systemd); docker logs icloud-mcp with Docker
```

With Docker: `docker run -it --rm -v icloud-mcp:/data ghcr.io/ozzylac/icloud-mcp revoke`.

If in doubt, also revoke the app-specific password at [appleid.apple.com](https://appleid.apple.com).

## License

MIT
