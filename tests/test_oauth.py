"""Password hashing, token hashing and the redirect allowlist."""

import pytest

from icloud_remote_mcp import clients, oauth_store


def test_password_hash_roundtrip():
    h = oauth_store.hash_password("a-strong-password")
    assert h.startswith("scrypt$")
    assert oauth_store.check_password("a-strong-password", h)
    assert not oauth_store.check_password("wrong", h)


def test_password_hash_is_salted():
    assert oauth_store.hash_password("x") != oauth_store.hash_password("x")


def test_token_hash_is_sha256_hex():
    h = oauth_store._h("token")
    assert len(h) == 64 and all(c in "0123456789abcdef" for c in h)
    assert oauth_store._h("token") == h  # deterministic


def _allow(uri, allowed_clients, **env):
    for k in ("ALLOWED_CLIENTS", "REDIRECT_HOSTS", "REDIRECT_SCHEMES", "ALLOWED_ORIGINS"):
        import os
        os.environ.pop(k, None)
    import os
    os.environ["ALLOWED_CLIENTS"] = allowed_clients
    for k, v in env.items():
        os.environ[k.upper()] = v
    clients.policy.cache_clear()
    return oauth_store.redirect_allowed(uri)


class TestRedirectAllowlist:
    def test_claude_preset(self):
        assert _allow("https://claude.ai/api/mcp/auth_callback", "claude")
        assert _allow("http://127.0.0.1:40000/callback", "claude")  # local app
        assert not _allow("https://chatgpt.com/cb", "claude")
        assert not _allow("https://evil.example/cb", "claude")

    def test_claude_web_blocks_local(self):
        assert not _allow("http://127.0.0.1:40000/callback", "claude-web")
        assert _allow("https://claude.ai/cb", "claude-web")

    def test_schemes_and_forbidden(self):
        assert _allow("cursor://anysphere/callback", "cursor")
        assert not _allow("javascript:alert(1)", "all")
        assert not _allow("file:///etc/passwd", "all")

    def test_custom_host(self):
        assert _allow("https://app.example.com/cb", "claude", redirect_hosts="app.example.com")
        assert not _allow("https://app.example.com/cb", "claude")


class TestParseNames:
    def test_splits_known_and_unknown(self):
        known, unknown = clients.parse_names("claude, chatgpt, bogus")
        assert known == ["claude", "chatgpt"]
        assert unknown == ["bogus"]

    def test_all_is_known(self):
        known, _ = clients.parse_names("all")
        assert known == ["all"]
