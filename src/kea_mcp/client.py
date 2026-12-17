"""Minimal async client for the Kea management API over HTTP(S).

Request:  POST / with {"command": ..., "arguments": {...}} (plus "service"
          only for the legacy Control Agent).
Response: over HTTP Kea always wraps the answer in a list of one element
          (backward compatibility with the removed Control Agent). An
          authentication/authorization failure is a bare map with result 403.
"""

from __future__ import annotations

import base64
import logging
import os
import ssl
import threading
from collections.abc import Generator
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

import httpx

from .config import KeaServer, Settings, read_secret_file
from .safety import check_write_allowed

log = logging.getLogger("kea_mcp")


class Result(IntEnum):
    SUCCESS = 0
    ERROR = 1
    UNSUPPORTED = 2
    EMPTY = 3
    CONFLICT = 4
    PARTIAL = 5  # failed and the configuration was only partially rolled back
    UNAUTHORIZED = 401  # basic auth: missing or wrong credentials
    FORBIDDEN = 403  # authorization (e.g. RBAC) refused the command


RESULT_TEXT = {
    0: "success",
    1: "error",
    2: "command not supported (hook library not loaded?)",
    3: "empty: nothing found or nothing affected",
    4: "conflict with server state or configuration",
    5: "failed, configuration partially altered and not rolled back",
    401: "unauthorized: missing or wrong credentials (KEA_USERNAME / KEA_PASSWORD[_FILE])",
    403: "forbidden: the credentials are not allowed to run this command",
}


class KeaTransportError(RuntimeError):
    """The server could not be reached or did not answer with valid JSON."""


@dataclass
class KeaResponse:
    server: str
    command: str
    result: int
    text: str = ""
    arguments: Any = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.result == Result.SUCCESS

    @property
    def empty(self) -> bool:
        return self.result == Result.EMPTY

    def as_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "server": self.server,
            "command": self.command,
            "result": self.result,
            "result_meaning": RESULT_TEXT.get(self.result, "hook-specific result code"),
            "text": self.text,
        }
        if self.arguments is not None:
            d["arguments"] = self.arguments
        if self.extra:
            d.update(self.extra)
        return d


def build_request(command: str, arguments: dict[str, Any] | None, service: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"command": command}
    if service:
        body["service"] = [service]
    if arguments:
        body["arguments"] = arguments
    return body


def parse_response(server: str, command: str, payload: Any) -> KeaResponse:
    if isinstance(payload, list):
        if not payload:
            raise KeaTransportError(f"{server}: empty response list for '{command}'")
        if len(payload) > 1:
            log.warning("%s: %d responses for '%s', using the first", server, len(payload), command)
        payload = payload[0]
    if not isinstance(payload, dict) or "result" not in payload:
        raise KeaTransportError(f"{server}: unexpected response for '{command}': {str(payload)[:200]}")
    extra = {k: v for k, v in payload.items() if k not in {"result", "text", "arguments"}}
    return KeaResponse(
        server=server,
        command=command,
        result=int(payload["result"]),
        text=str(payload.get("text", "")),
        arguments=payload.get("arguments"),
        extra=extra,
    )


def make_ssl_context(settings: Settings) -> ssl.SSLContext:
    """TLS context that verifies chain and hostname.

    Python 3.13+ enables VERIFY_X509_STRICT by default, which rejects many
    self-made CAs (e.g. a CA certificate without a keyUsage extension).
    KEA_TLS_STRICT=false clears only that flag; chain and hostname are still verified."""
    ctx = ssl.create_default_context(cafile=settings.ca_file)
    strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if not settings.tls_strict and strict:
        ctx.verify_flags &= ~strict
    if settings.client_cert:
        ctx.load_cert_chain(settings.client_cert, settings.client_key)
    return ctx


class PasswordSource:
    """Current basic-auth password.

    With KEA_PASSWORD_FILE the file is checked (stat) before every request and
    read again when it changed, so a rotated password is picked up without a
    restart. If the file cannot be read, the last good value is kept, then
    KEA_PASSWORD. The password is never logged."""

    def __init__(self, path: str | None, initial: str | None, fallback: str | None):
        self.path = path
        self._value = initial
        self._fallback = fallback
        self._key: tuple[int, int, int] | None = None
        self._lock = threading.Lock()
        if path:
            self._key = self._stat()

    def _stat(self) -> tuple[int, int, int] | None:
        try:
            st = os.stat(self.path)  # type: ignore[arg-type]
        except OSError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def get(self, *, force: bool = False) -> str | None:
        if not self.path:
            return self._value
        with self._lock:
            key = self._stat()
            if key is not None and (force or key != self._key):
                try:
                    value = read_secret_file(self.path)
                except OSError as exc:
                    log.warning("cannot read KEA_PASSWORD_FILE (%s), keeping the previous password", exc.strerror)
                else:
                    if value:
                        if self._value is not None and value != self._value:
                            log.info("KEA_PASSWORD_FILE changed, using the new password")
                        self._value = value
                    self._key = key
            elif key is None and self._key is not None:
                log.warning("KEA_PASSWORD_FILE is not readable, keeping the previous password")
                self._key = None
            return self._value if self._value is not None else self._fallback


class ReloadingBasicAuth(httpx.Auth):
    """Basic auth that takes the password from a PasswordSource for every
    request. On 401 the password is read again (bypassing the stat cache);
    if it differs from the one just sent, the request is repeated once."""

    def __init__(self, username: str, source: PasswordSource):
        self.username = username
        self.source = source

    def _header(self, password: str | None) -> str:
        raw = f"{self.username}:{password or ''}".encode()
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        used = self.source.get()
        request.headers["Authorization"] = self._header(used)
        response = yield request
        if response.status_code == 401 and self.source.path:
            fresh = self.source.get(force=True)
            if fresh != used:
                log.info("HTTP 401 with the previous password, retrying once with the new one")
                request.headers["Authorization"] = self._header(fresh)
                yield request


class KeaClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        auth = None
        if settings.username:
            source = PasswordSource(settings.password_file, settings.password, settings.password_env)
            auth = ReloadingBasicAuth(settings.username, source)
        verify: bool | ssl.SSLContext = settings.verify_tls
        if settings.verify_tls:
            verify = make_ssl_context(settings)
        self._http = httpx.AsyncClient(
            auth=auth,
            verify=verify,
            timeout=settings.timeout,
            headers={"Content-Type": "application/json", "User-Agent": "kea-mcp"},
            transport=transport,
            follow_redirects=False,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def send(
        self,
        command: str,
        arguments: dict[str, Any] | None = None,
        *,
        server: str | KeaServer | None = None,
    ) -> KeaResponse:
        """Send a command. Writes are checked against the safety policy here,
        so no code path can bypass it."""
        check_write_allowed(
            command,
            allow_write=self.settings.allow_write,
            blocked=self.settings.blocked_commands,
        )
        target = server if isinstance(server, KeaServer) else self.settings.server(server)
        body = build_request(command, arguments, self.settings.service)
        try:
            resp = await self._http.post(target.url, json=body)
        except httpx.HTTPError as exc:
            raise KeaTransportError(f"{target.name}: {type(exc).__name__}: {exc}") from None
        try:
            payload = resp.json()
        except ValueError:
            if resp.status_code in (401, 403):
                return KeaResponse(target.name, command, resp.status_code, resp.reason_phrase)
            raise KeaTransportError(f"{target.name}: HTTP {resp.status_code}, body is not JSON: {resp.text[:200]!r}") from None
        parsed = parse_response(target.name, command, payload)
        if resp.status_code in (401, 403) and parsed.result == Result.SUCCESS:
            parsed.result = resp.status_code
        return parsed
