"""Settings come from environment variables, or from an env file written by `icloud-remote-mcp setup`."""

import os
import sys

DEFAULT_STATE_DIR = "/var/lib/icloud-mcp"


def state_dir() -> str:
    return os.environ.get("STATE_DIR", DEFAULT_STATE_DIR)


def env_file_path() -> str:
    return os.environ.get("ENV_FILE") or os.path.join(state_dir(), "env")


def read_env_file(path: str) -> dict[str, str]:
    values = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values


def load_env() -> None:
    """Fill in settings missing from the environment from the env file, if there is one."""
    path = env_file_path()
    if os.path.isfile(path):
        for key, value in read_env_file(path).items():
            os.environ.setdefault(key, value)


def require(*names: str) -> list[str]:
    missing = [n for n in names if not os.environ.get(n)]
    if missing:
        sys.exit(
            f"Missing settings: {', '.join(missing)}. "
            f"Run `icloud-remote-mcp setup` first (it writes {env_file_path()})."
        )
    return [os.environ[n] for n in names]
