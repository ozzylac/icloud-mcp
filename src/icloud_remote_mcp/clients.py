"""Which MCP clients may sign in: presets chosen with ALLOWED_CLIENTS, plus custom additions.

A client is recognised by where the OAuth sign-in sends the authorization code (its redirect URI)
and, for browser-based clients, by the Origin of its requests. Apps running on the user's own
computer all redirect to a loopback address (http://localhost:<port>), so they cannot be told
apart from one another: they share the `local` preset.
"""

import logging
import os
from dataclasses import dataclass, field
from functools import lru_cache

log = logging.getLogger("icloud-mcp.clients")

LOCAL_ORIGINS = {"http://localhost:*", "http://127.0.0.1:*"}

PRESETS: dict[str, dict] = {
    "claude": {
        "about": "claude.ai, Claude apps and Claude Code (local)",
        "hosts": {"claude.ai", "claude.com"},
        "origins": {"https://claude.ai", "https://claude.com"},
        "local": True,
    },
    "claude-web": {
        "about": "claude.ai and Claude apps only, without local apps",
        "hosts": {"claude.ai", "claude.com"},
        "origins": {"https://claude.ai", "https://claude.com"},
    },
    "chatgpt": {
        "about": "ChatGPT connectors",
        "hosts": {"chatgpt.com", "chat.openai.com"},
        "origins": {"https://chatgpt.com", "https://chat.openai.com"},
    },
    "gemini": {
        "about": "Gemini CLI (local)",
        "local": True,
    },
    "mistral": {
        "about": "Mistral Le Chat",
        "hosts": {"chat.mistral.ai"},
        "origins": {"https://chat.mistral.ai"},
    },
    "cursor": {
        "about": "Cursor",
        "schemes": {"cursor"},
    },
    "vscode": {
        "about": "VS Code / GitHub Copilot (desktop and vscode.dev)",
        "hosts": {"vscode.dev", "insiders.vscode.dev"},
        "schemes": {"vscode", "vscode-insiders"},
        "origins": {"https://vscode.dev", "https://insiders.vscode.dev"},
        "local": True,
    },
    "windsurf": {
        "about": "Windsurf",
        "schemes": {"windsurf"},
        "local": True,
    },
    "local": {
        "about": "any app on a computer: Claude Code, Gemini CLI, Codex, LM Studio, MCP Inspector…",
        "local": True,
    },
}
ALL = "all"


@dataclass
class Policy:
    names: list[str] = field(default_factory=list)
    hosts: set[str] = field(default_factory=set)
    schemes: set[str] = field(default_factory=set)
    origins: set[str] = field(default_factory=set)
    local: bool = False


def _env_list(name: str) -> list[str]:
    return [v.strip().lower() for v in os.environ.get(name, "").split(",") if v.strip()]


def parse_names(value: str) -> tuple[list[str], list[str]]:
    """Split a comma list into known preset names and unknown ones."""
    names = [v.strip().lower() for v in value.split(",") if v.strip()]
    known = [n for n in names if n in PRESETS or n == ALL]
    return known, [n for n in names if n not in known]


@lru_cache(maxsize=1)
def policy() -> Policy:
    known, unknown = parse_names(os.environ.get("ALLOWED_CLIENTS", "") or ALL)
    if unknown:
        log.warning("ALLOWED_CLIENTS: unknown presets ignored: %s", ", ".join(unknown))
    names = list(PRESETS) if ALL in known else known
    p = Policy(names=names)
    for n in names:
        preset = PRESETS[n]
        p.hosts |= preset.get("hosts", set())
        p.schemes |= preset.get("schemes", set())
        p.origins |= preset.get("origins", set())
        p.local = p.local or preset.get("local", False)
    if p.local:
        p.origins |= LOCAL_ORIGINS
    p.hosts |= set(_env_list("REDIRECT_HOSTS"))
    p.schemes |= set(_env_list("REDIRECT_SCHEMES"))
    p.origins |= {o.rstrip("/") for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()}
    log.info("clients allowed: %s", ", ".join(names) or "(custom only)")
    return p
