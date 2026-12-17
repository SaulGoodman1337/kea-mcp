"""Entry point: ``kea-mcp`` (stdio) or ``kea-mcp --http`` (streamable HTTP)."""

from __future__ import annotations

import argparse
import logging
import sys

from . import __version__
from .config import ConfigError, load_settings
from .server import build_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kea-mcp", description="MCP server for ISC Kea DHCP")
    parser.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="HTTP port (default 8765)")
    parser.add_argument("--check", action="store_true", help="validate the configuration and exit")
    parser.add_argument("--version", action="version", version=f"kea-mcp {__version__}")
    args = parser.parse_args(argv)

    # stdout belongs to the MCP protocol on stdio; log to stderr.
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        settings = load_settings()
    except ConfigError as exc:
        print(f"kea-mcp: configuration error: {exc}", file=sys.stderr)
        return 2
    if args.check:
        names = ", ".join(f"{s.name}={s.url}" for s in settings.servers)
        print(f"servers: {names}; write enabled: {settings.allow_write}", file=sys.stderr)
        return 0
    server = build_server(settings)
    if args.http:
        server.run("streamable-http", host=args.host, port=args.port)
    else:
        server.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
