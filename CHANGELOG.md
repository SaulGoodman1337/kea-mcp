# Changelog

## 0.1.0

- First release: 18 read-only tools, 10 tools that change state (dry run by default) and the generic `kea_command`.
- Kea 2.7.2+ HTTP control sockets and the legacy Control Agent (`KEA_SERVICE`).
- `config-test` validation for subnet, class, in-memory reservation and configuration changes; rollback snapshots for `config-set`.
- `KEA_TLS_STRICT=false` for self-made CAs without keyUsage (Python 3.13 strict X.509 verification).
- Tested against Kea 3.0.5, 3.2.1 and 2.6.5 (Control Agent).
