"""Configuration, read from environment variables only.

Nothing in here has a default that points at a real network. Credentials are
never logged and never returned by any tool.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .safety import DEFAULT_BLOCKED_COMMANDS


class ConfigError(ValueError):
    """Raised when the environment does not describe a usable setup."""


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    v = value.strip().lower()
    if v in {"1", "true", "yes", "on"}:
        return True
    if v in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"not a boolean: {value!r}")


def _csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [p.strip() for p in value.split(",") if p.strip()]


def read_secret_file(path: str) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


def _read_secret(direct: str | None, file_path: str | None, what: str) -> str | None:
    """Value of the secret at start-up. With both set, the file wins and the
    direct value is only a fallback for when the file cannot be read."""
    if file_path:
        try:
            return read_secret_file(file_path) or direct or None
        except OSError as exc:
            if direct:
                return direct
            raise ConfigError(f"cannot read {what}_FILE: {exc.strerror}") from None
    return direct or None


@dataclass(frozen=True)
class KeaServer:
    """One Kea control endpoint (a DHCP daemon's HTTP(S) control socket)."""

    name: str
    url: str

    def public(self) -> dict[str, str]:
        return {"name": self.name, "url": self.url}


@dataclass(frozen=True)
class Settings:
    servers: tuple[KeaServer, ...]
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    # Read again while running (rotation without restart); `password` is the
    # value at start-up and the fallback when the file cannot be read.
    password_file: str | None = None
    # KEA_PASSWORD, kept only as the fallback when KEA_PASSWORD_FILE is unreadable.
    password_env: str | None = field(default=None, repr=False)
    # TLS: path to a CA bundle or a pinned self-signed certificate.
    ca_file: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    verify_tls: bool = True
    # false: accept CA certificates that fail Python's strict X.509 checks
    # (VERIFY_X509_STRICT), e.g. a missing keyUsage extension.
    tls_strict: bool = True
    # Only needed for the legacy Kea Control Agent (Kea < 3.1.8):
    # e.g. "dhcp4". Leave empty when talking to a daemon directly.
    service: str | None = None
    timeout: float = 15.0
    allow_write: bool = False
    blocked_commands: frozenset[str] = DEFAULT_BLOCKED_COMMANDS
    max_items: int = 500

    @property
    def default_server(self) -> KeaServer:
        return self.servers[0]

    def server(self, name: str | None) -> KeaServer:
        if not name:
            return self.default_server
        for s in self.servers:
            if s.name == name:
                return s
        known = ", ".join(s.name for s in self.servers)
        raise ConfigError(f"unknown server {name!r}; configured: {known}")


def parse_servers(value: str) -> tuple[KeaServer, ...]:
    """Parse ``KEA_URL``.

    Accepted forms (comma separated):
      ``https://kea1:8000``                  -> name ``kea1``
      ``primary=https://kea1:8000,standby=https://kea2:8000``
    """
    servers: list[KeaServer] = []
    for idx, item in enumerate(_csv(value)):
        if "=" in item and not item.split("=", 1)[0].startswith("http"):
            name, url = item.split("=", 1)
            name, url = name.strip(), url.strip()
        else:
            url = item
            host = url.split("://", 1)[-1].split("/", 1)[0]
            name = host.rsplit(":", 1)[0] if not host.startswith("[") else host
            name = name or f"server{idx + 1}"
        if not url.startswith(("http://", "https://")):
            raise ConfigError(f"KEA_URL entry must start with http:// or https://: {item!r}")
        if any(s.name == name for s in servers):
            raise ConfigError(f"duplicate server name in KEA_URL: {name!r}")
        servers.append(KeaServer(name=name, url=url.rstrip("/") + "/"))
    if not servers:
        raise ConfigError("KEA_URL is not set (example: KEA_URL=https://kea.example.org:8000)")
    return tuple(servers)


def load_settings(env: dict[str, str] | None = None) -> Settings:
    e = dict(os.environ if env is None else env)
    servers = parse_servers(e.get("KEA_URL", ""))
    password = _read_secret(e.get("KEA_PASSWORD"), e.get("KEA_PASSWORD_FILE"), "KEA_PASSWORD")
    username = e.get("KEA_USERNAME") or e.get("KEA_USER") or None
    if password and not username:
        raise ConfigError("KEA_PASSWORD is set but KEA_USERNAME is missing")

    blocked = set(DEFAULT_BLOCKED_COMMANDS)
    blocked |= set(_csv(e.get("KEA_BLOCK_COMMANDS")))
    blocked -= set(_csv(e.get("KEA_UNBLOCK_COMMANDS")))

    try:
        timeout = float(e.get("KEA_TIMEOUT", "15"))
        max_items = int(e.get("KEA_MAX_ITEMS", "500"))
    except ValueError as exc:
        raise ConfigError(str(exc)) from None

    return Settings(
        servers=servers,
        username=username,
        password=password,
        password_file=e.get("KEA_PASSWORD_FILE") or None,
        password_env=e.get("KEA_PASSWORD") or None,
        ca_file=e.get("KEA_CA_FILE") or None,
        client_cert=e.get("KEA_CLIENT_CERT") or None,
        client_key=e.get("KEA_CLIENT_KEY") or None,
        verify_tls=_bool(e.get("KEA_TLS_VERIFY"), True),
        tls_strict=_bool(e.get("KEA_TLS_STRICT"), True),
        service=e.get("KEA_SERVICE") or None,
        timeout=timeout,
        allow_write=_bool(e.get("KEA_ALLOW_WRITE"), False),
        blocked_commands=frozenset(blocked),
        max_items=max_items,
    )
