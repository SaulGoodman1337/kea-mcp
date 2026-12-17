# Security

- The server never returns credentials: `config-get` output is redacted (keys containing password, secret, token, ...). It cannot redact secrets stored under unusual key names.
- Real changes require `KEA_ALLOW_WRITE=true` *and* `dry_run=false` in the tool call. The policy is enforced in the HTTP client, below every tool.
- Commands that stop the service, wipe leases, write files on the Kea host or change HA state are blocked by default (see `kea_servers`).
- Configuration rollback snapshots are kept in process memory only and contain the full configuration including secrets. They are never returned to the client.
- Use HTTPS and a dedicated Kea user. Pin a self-signed server certificate with `KEA_CA_FILE`.
- `--http` mode has no authentication; bind it to localhost or put it behind an authenticating proxy.

Please report vulnerabilities privately through GitHub security advisories of this repository.
