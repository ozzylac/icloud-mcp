"""Shared test setup: the server module needs these environment variables at import time.
None of them reach a real iCloud account; the tests exercise pure functions only."""

import os
import tempfile

os.environ.setdefault("APPLE_ID", "test@example.com")
os.environ.setdefault("APPLE_APP_PASSWORD", "app-pw")
os.environ.setdefault("BASE_URL", "https://mcp.example.com")
os.environ.setdefault("LOGIN_PASSWORD_HASH", "scrypt$00$00")
os.environ.setdefault("TOTP_SECRET", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
os.environ.setdefault("STATE_DIR", tempfile.mkdtemp(prefix="icloud-mcp-test-"))
