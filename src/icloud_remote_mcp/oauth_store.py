import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import threading
import time
from urllib.parse import urlencode

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from urllib.parse import urlparse

import pyotp

from mcp.server.auth.provider import (
    AuthorizeError,
    RegistrationError,
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from .clients import policy

ACCESS_TTL = 3600
REFRESH_TTL = 30 * 24 * 3600

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
FORBIDDEN_SCHEMES = {"javascript", "data", "file", "vbscript", "about", "blob"}


def redirect_allowed(uri: str) -> bool:
    """Is this redirect_uri allowed by ALLOWED_CLIENTS (+ REDIRECT_HOSTS / REDIRECT_SCHEMES)?"""
    pol = policy()
    u = urlparse(uri)
    scheme, host = (u.scheme or "").lower(), (u.hostname or "").lower()
    if not scheme or scheme in FORBIDDEN_SCHEMES:
        return False
    if scheme == "http":
        return pol.local and host in LOCAL_HOSTS
    if scheme == "https":
        if not host:
            return False
        if "*" in pol.hosts or host in pol.hosts:
            return True
        return any(h.startswith("*.") and host.endswith(h[1:]) for h in pol.hosts)
    return scheme in pol.schemes


def client_allowed(client: dict | OAuthClientInformationFull | None) -> bool:
    if client is None:
        return False
    uris = client.get("redirect_uris") if isinstance(client, dict) else client.redirect_uris
    return bool(uris) and all(redirect_allowed(str(u)) for u in uris)


def redirect_label(uri: str) -> str:
    u = urlparse(uri)
    if u.scheme in ("http", "https"):
        return "this computer (local app)" if (u.hostname or "") in LOCAL_HOSTS else (u.hostname or uri)
    return f"{u.scheme}:// app"


def _form_action_source(uri: str) -> str:
    u = urlparse(uri)
    if u.scheme in ("http", "https"):
        return f"{u.scheme}://{u.netloc}"
    return f"{u.scheme}:"
MAX_FAILURES = 5
LOCKOUT = 900
MAX_CLIENTS = 100
MAX_PENDING = 200
CODE_TTL = 300
PENDING_TTL = 600


log = logging.getLogger("icloud-mcp.auth")


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    d = hashlib.scrypt(pw.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return f"scrypt${salt.hex()}${d.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, salt, d = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(got.hex(), d)
    except Exception:
        return False


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class FileOAuthProvider:
    """Single-user OAuth server: sign-in with a password and a TOTP code."""

    def __init__(self, path: str, password_hash: str, totp_secret: str, base_url: str, resource_url: str):
        self.path = path
        self.password_hash = password_hash
        self.totp = pyotp.TOTP(totp_secret)
        self.last_totp = ""
        self.base_url = base_url.rstrip("/")
        self.resource_url = resource_url
        self.lock = threading.Lock()
        self.pending: dict[str, tuple[float, str, AuthorizationParams]] = {}
        self.data = self._empty()
        self._mtime = None
        self._reload_if_changed()

    @staticmethod
    def _empty():
        return {"clients": {}, "codes": {}, "access": {}, "refresh": {}, "failures": []}

    def _failures(self) -> list:
        out = []
        for f in self.data.get("failures", []):
            out.append(tuple(f) if isinstance(f, (list, tuple)) else (f, "?"))
        return out

    def _static_tokens(self) -> dict:
        """Long-lived tokens made with `icloud-remote-mcp token add`, for clients without OAuth."""
        path = os.path.join(os.path.dirname(self.path), "tokens.json")
        try:
            mtime = os.stat(path).st_mtime_ns
        except FileNotFoundError:
            self._static = ({}, None)
            return {}
        cached = getattr(self, "_static", ({}, None))
        if cached[1] != mtime:
            try:
                with open(path) as f:
                    cached = (json.load(f), mtime)
            except (OSError, ValueError):
                cached = ({}, mtime)
            self._static = cached
        return cached[0]

    def _reload_if_changed(self):
        """Pick up changes made outside the server, such as `revoke`, without a restart."""
        try:
            mtime = os.stat(self.path).st_mtime_ns
        except FileNotFoundError:
            mtime = None
        if mtime == self._mtime:
            return
        data = self._empty()
        if mtime is not None:
            try:
                with open(self.path) as f:
                    data.update(json.load(f))
            except (OSError, ValueError):
                log.warning("could not read %s, starting with no sessions", self.path)
        self.data, self._mtime = data, mtime

    def _save(self):
        now = time.time()
        for kind in ("codes", "access", "refresh"):
            self.data[kind] = {
                k: v for k, v in self.data[kind].items() if (v.get("expires_at") or now + 1) > now
            }
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)
        self._mtime = os.stat(self.path).st_mtime_ns

    def _active_client_ids(self) -> set[str]:
        ids = set()
        for store in ("access", "refresh"):
            for v in self.data[store].values():
                ids.add(v.get("client_id"))
        return ids

    def _evict_client(self) -> None:
        """Make room when the client table is full: drop the first client with no live token."""
        active = self._active_client_ids()
        for cid in list(self.data["clients"]):
            if cid not in active:
                self.data["clients"].pop(cid, None)
                return
        # Everyone has a token: drop the oldest entry.
        self.data["clients"].pop(next(iter(self.data["clients"])), None)

    # --- clients (dynamic registration) ---
    async def get_client(self, client_id: str):
        with self.lock:
            self._reload_if_changed()
        c = self.data["clients"].get(client_id)
        return OAuthClientInformationFull.model_validate(c) if c else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        for uri in client_info.redirect_uris or []:
            if not redirect_allowed(str(uri)):
                log.warning("registration refused for redirect_uri %s", uri)
                raise RegistrationError(
                    "invalid_redirect_uri",
                    "this app is not allowed on this server; its owner can allow it with ALLOWED_CLIENTS "
                    "(or REDIRECT_HOSTS / REDIRECT_SCHEMES)",
                )
        with self.lock:
            self._reload_if_changed()
            new = client_info.model_dump(mode="json")
            # Drop an existing identical registration (same name + redirect URIs) to avoid pile-up.
            same = [cid for cid, c in self.data["clients"].items()
                    if c.get("client_name") == new.get("client_name")
                    and c.get("redirect_uris") == new.get("redirect_uris")]
            for cid in same:
                self.data["clients"].pop(cid, None)
            if len(self.data["clients"]) >= MAX_CLIENTS:
                self._evict_client()
            self.data["clients"][client_info.client_id] = new
            self._save()

    # --- authorization: sign-in page ---
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if not redirect_allowed(str(params.redirect_uri)):
            log.warning("authorization refused for %s: app no longer allowed", params.redirect_uri)
            raise AuthorizeError("unauthorized_client", "this app is not allowed on this server")
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v[0] > now}
        if len(self.pending) >= MAX_PENDING:
            for k in list(self.pending)[: len(self.pending) - MAX_PENDING + 1]:
                self.pending.pop(k, None)
        req = secrets.token_urlsafe(24)
        self.pending[req] = (now + PENDING_TTL, client.client_id, params)
        return f"{self.base_url}/login?{urlencode({'req': req})}"

    def _login_page(self, req: str, client_name: str, redirect_uri: str, error: str = "") -> HTMLResponse:
        err = f'<p class="err">{html.escape(error)}</p>' if error else ""
        dest = html.escape(redirect_label(redirect_uri))
        body = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>iCloud MCP sign-in</title>
<style>body{{font-family:system-ui,sans-serif;background:#f4f4f5;display:grid;place-items:center;min-height:100vh;margin:0}}
form{{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 2px 12px #0001;width:min(340px,90vw)}}
h1{{font-size:1.2rem;margin:0 0 .5rem}}p{{color:#555;font-size:.9rem}}input,button{{width:100%;box-sizing:border-box;padding:.7rem;font-size:1rem;margin-top:.6rem;border-radius:8px}}
input{{border:1px solid #ccc}}button{{background:#111;color:#fff;border:0;cursor:pointer}}.err{{color:#b91c1c}}
.dest{{background:#f4f4f5;padding:.5rem .7rem;border-radius:8px;word-break:break-all}}</style></head>
<body><form method="post" action="/login"><h1>Access to your iCloud</h1>
<p><b>{html.escape(client_name)}</b> wants to access your calendar, mail, contacts and reminders.</p>
<p class="dest">Access will be sent to: <b>{dest}</b></p>{err}
<input type="hidden" name="req" value="{html.escape(req)}">
<input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required>
<input name="otp" placeholder="6-digit code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{6}}" required>
<button type="submit">Allow</button></form></body></html>"""
        return HTMLResponse(body, headers={
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
            f"form-action 'self' {_form_action_source(redirect_uri)}; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
        })

    async def login_route(self, request: Request) -> Response:
        if request.method == "GET":
            req = request.query_params.get("req", "")
            p = self.pending.get(req)
            if not p:
                return HTMLResponse("Request expired, start the sign-in again from your app.", 400)
            client = self.data["clients"].get(p[1], {})
            return self._login_page(req, client.get("client_name") or "An MCP client", str(p[2].redirect_uri))

        form = await request.form()
        req = str(form.get("req", ""))
        p = self.pending.get(req)
        if not p or p[0] < time.time():
            return HTMLResponse("Request expired, start the sign-in again from your app.", 400)
        now = time.time()
        ip = (request.headers.get("x-real-ip") or request.client.host if request.client else "?") or "?"
        with self.lock:
            self.data["failures"] = [(t, a) for (t, a) in self._failures() if t > now - LOCKOUT]
            if sum(1 for t, a in self.data["failures"] if a == ip) >= MAX_FAILURES:
                return HTMLResponse("Too many failed attempts, try again in 15 minutes.", 429)
        client = self.data["clients"].get(p[1], {})
        otp = str(form.get("otp", "")).strip()
        pw_ok = check_password(str(form.get("password", "")), self.password_hash)
        otp_ok = otp != self.last_totp and self.totp.verify(otp, valid_window=1)
        if not (pw_ok and otp_ok):
            with self.lock:
                self.data["failures"].append([now, ip])
                self._save()
            log.warning("login refused from %s", request.headers.get("x-real-ip"))
            return self._login_page(
                req, client.get("client_name") or "An MCP client", str(p[2].redirect_uri), "Wrong password or code."
            )
        self.last_totp = otp
        log.warning("login accepted for client %s from %s", p[1], request.headers.get("x-real-ip"))
        del self.pending[req]
        params = p[2]
        code = secrets.token_urlsafe(32)
        with self.lock:
            self.data["codes"][_h(code)] = AuthorizationCode(
                code=code,
                scopes=params.scopes or [],
                expires_at=now + CODE_TTL,
                client_id=p[1],
                code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=params.resource,
                subject="owner",
            ).model_dump(mode="json")
            self._save()
        q = {"code": code}
        if params.state:
            q["state"] = params.state
        sep = "&" if "?" in str(params.redirect_uri) else "?"
        return RedirectResponse(f"{params.redirect_uri}{sep}{urlencode(q)}", status_code=302)

    # --- codes and tokens ---
    async def load_authorization_code(self, client, authorization_code: str):
        with self.lock:
            self._reload_if_changed()
        c = self.data["codes"].get(_h(authorization_code))
        if not c or c["client_id"] != client.client_id or c["expires_at"] < time.time():
            return None
        return AuthorizationCode.model_validate(c)

    def _issue(self, client_id: str, scopes: list[str], resource, subject) -> OAuthToken:
        now = int(time.time())
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        base = {"client_id": client_id, "scopes": scopes, "resource": resource, "subject": subject}
        self.data["access"][_h(access)] = {**base, "token": "", "expires_at": now + ACCESS_TTL, "refresh": _h(refresh)}
        self.data["refresh"][_h(refresh)] = {**base, "token": "", "expires_at": now + REFRESH_TTL}
        self._save()
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TTL,
            refresh_token=refresh,
            scope=" ".join(scopes) or None,
        )

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode) -> OAuthToken:
        with self.lock:
            if self.data["codes"].pop(_h(authorization_code.code), None) is None:
                raise TokenError("invalid_grant", "code already used")
            return self._issue(client.client_id, authorization_code.scopes, authorization_code.resource, "owner")

    async def load_refresh_token(self, client, refresh_token: str):
        with self.lock:
            self._reload_if_changed()
        r = self.data["refresh"].get(_h(refresh_token))
        if not r or r["client_id"] != client.client_id or r["expires_at"] < time.time():
            return None
        if not client_allowed(client):
            log.warning("refresh refused for client %s: app no longer allowed", client.client_id)
            return None
        return RefreshToken.model_validate({**r, "token": refresh_token})

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        with self.lock:
            if self.data["refresh"].pop(_h(refresh_token.token), None) is None:
                raise TokenError("invalid_grant", "invalid refresh token")
            self.data["access"] = {
                k: v for k, v in self.data["access"].items() if v.get("refresh") != _h(refresh_token.token)
            }
            return self._issue(client.client_id, scopes or refresh_token.scopes, refresh_token.resource, "owner")

    async def load_access_token(self, token: str):
        with self.lock:
            self._reload_if_changed()
        h = _h(token)
        st = self._static_tokens().get(h)
        if st:
            return AccessToken(token=token, client_id=f"token:{st.get('name', '?')}", scopes=[], subject="owner")
        a = self.data["access"].get(h)
        if not a or a["expires_at"] < time.time():
            return None
        if not client_allowed(self.data["clients"].get(a["client_id"])):
            return None
        return AccessToken(
            token=token,
            client_id=a["client_id"],
            scopes=a["scopes"],
            expires_at=a["expires_at"],
            resource=a.get("resource"),
            subject=a.get("subject"),
        )

    async def revoke_token(self, token) -> None:
        with self.lock:
            h = _h(token.token)
            a = self.data["access"].pop(h, None)
            if a:
                self.data["refresh"].pop(a.get("refresh"), None)
            if self.data["refresh"].pop(h, None) is not None:
                self.data["access"] = {k: v for k, v in self.data["access"].items() if v.get("refresh") != h}
            self._save()

    async def exchange_identity_assertion(self, client, params) -> OAuthToken:
        raise TokenError("unsupported_grant_type", "not supported")
