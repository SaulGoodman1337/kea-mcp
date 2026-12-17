# Changelog

## 0.1.1

- `KEA_PASSWORD_FILE` is no longer read only at start-up: the file is checked before every request and re-read when it changed; after an HTTP 401 it is re-read once more and, if the password differs, the request is repeated once. A password rotation no longer needs a restart of the MCP server.
- `KEA_PASSWORD` may now be set together with `KEA_PASSWORD_FILE` as a fallback for when the file cannot be read.

## 0.1.0

- First release: 18 read-only tools, 10 tools that change state (dry run by default) and the generic `kea_command`.
- Kea 2.7.2+ HTTP control sockets and the legacy Control Agent (`KEA_SERVICE`).
- `config-test` validation for subnet, class, in-memory reservation and configuration changes; rollback snapshots for `config-set`.
- `KEA_TLS_STRICT=false` for self-made CAs without keyUsage (Python 3.13 strict X.509 verification).
- Tested against Kea 3.0.5, 3.2.1 and 2.6.5 (Control Agent).
