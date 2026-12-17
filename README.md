# kea-mcp

An [MCP](https://modelcontextprotocol.io) server for the [ISC Kea](https://www.isc.org/kea/) DHCP server.

It lets an AI assistant read leases, subnets, reservations, client classes, statistics and HA state from Kea, and change them **safely**: every tool that changes something runs as a **dry run by default**, and real writes are off unless the operator turns them on.

It talks to Kea only through the official [management API](https://kea.readthedocs.io/en/stable/arm/ctrl-channel.html) over HTTP(S). No database access, no file access, no agent on the Kea host.

## Highlights

- **Read first.** Status, version, configuration (with passwords and secrets redacted), leases (paged), reservations (paged), subnets, shared networks, client classes, statistics, pool utilization, HA state.
- **Dry run by default.** Write tools return a plan: the exact request, pre-checks, the current state and a diff. Nothing is sent until you call again with `dry_run=false`.
- **Kea validates the change before it happens.** Where a change maps onto the configuration (subnets, delta changes, client classes, reservations kept in memory, global settings), the dry run applies it to a copy of the running configuration and sends that copy to Kea's own [`config-test`](https://kea.readthedocs.io/en/stable/api.html#ref-config-test). Errors such as an invalid class expression, a lifetime outside its bounds or a duplicate reservation are found before anything changes.
- **Client-side pre-checks** where Kea has no dry run: address inside the subnet, overlapping prefixes, pools outside the prefix, existing leases and reservations, the address already leased to another client, missing hook libraries.
- **Writes are opt-in.** `KEA_ALLOW_WRITE=true` is required for any real change. Dangerous commands (`shutdown`, `lease*-wipe`, `config-write`, `config-reload`, `dhcp-disable`, HA state changes, statistic resets, ...) are blocked unless explicitly unblocked.
- **Safe config changes.** `kea_config_change` takes a JSON merge patch, shows the diff, runs `config-test`, refuses if the configuration changed since the dry run (hash check), refuses to touch the control sockets, and keeps an in-memory snapshot for `kea_config_rollback`.
- **HA aware.** Several servers can be configured; status and HA tools can query all of them. Responses remind you that configuration changes apply to one server only (Kea HA replicates leases, not configuration).

## Requirements

- Python 3.11+
- Kea **2.7.2 or newer** with an HTTP/HTTPS control socket on the DHCP daemon (`control-sockets` with `socket-type` `http` or `https`). Tested with Kea **3.0** and **3.2**.
- Older Kea (2.6 and earlier) through the Kea Control Agent: set `KEA_SERVICE=dhcp4` (or `dhcp6`). Tested with Kea 2.6.
- Hook libraries for the respective tools: `libdhcp_lease_cmds` (leases), `libdhcp_host_cmds` (reservations), `libdhcp_subnet_cmds` (subnets, shared networks), `libdhcp_class_cmds` (classes), `libdhcp_stat_cmds` (optional), `libdhcp_ha` (HA). All are open source since Kea 2.7.7. Tools detect missing hooks and say so.

## Install

```sh
pipx install git+https://github.com/SaulGoodman1337/kea-mcp
# or, from a checkout
pip install .
```

## Configure

Everything is configured with environment variables. Nothing is stored by the server.

| Variable | Default | Meaning |
|---|---|---|
| `KEA_URL` | (required) | Control socket URL(s). `https://kea1.example.org:8000` or `primary=https://kea1.example.org:8000,standby=https://kea2.example.org:8000` |
| `KEA_USERNAME` | | Basic auth user |
| `KEA_PASSWORD` / `KEA_PASSWORD_FILE` | | Basic auth password, or a file containing it (preferred). The file is re-read when it changes and once after a 401, so a rotated password works without restarting the server. With both set, the file wins and `KEA_PASSWORD` is only the fallback when the file cannot be read. |
| `KEA_CA_FILE` | system CAs | CA bundle or the pinned self-signed certificate of the Kea server |
| `KEA_CLIENT_CERT`, `KEA_CLIENT_KEY` | | Client certificate for `cert-required` HTTPS sockets |
| `KEA_TLS_VERIFY` | `true` | Set to `false` only for testing |
| `KEA_TLS_STRICT` | `true` | `false` accepts CA certificates that fail Python 3.13's strict X.509 checks (e.g. no keyUsage extension). Chain and hostname are still verified |
| `KEA_SERVICE` | | Only for the legacy Control Agent: `dhcp4` or `dhcp6` |
| `KEA_ALLOW_WRITE` | `false` | Allow real changes (`dry_run=false`) |
| `KEA_BLOCK_COMMANDS` | | Extra commands to block (comma separated) |
| `KEA_UNBLOCK_COMMANDS` | | Commands to remove from the default block list, e.g. `config-write` |
| `KEA_TIMEOUT` | `15` | HTTP timeout in seconds (Kea itself times out after 10 s) |
| `KEA_MAX_ITEMS` | `500` | Upper limit for list results returned to the assistant |

Recommended: give the MCP server its own Kea user. Start read-only (`KEA_ALLOW_WRITE` unset); enable writes only where you need them. Kea's HTTP authentication is basic auth, so use HTTPS for anything that is not on localhost.

### Claude Code

```sh
claude mcp add kea \
  -e KEA_URL=https://kea.example.org:8000 \
  -e KEA_USERNAME=mcp \
  -e KEA_PASSWORD_FILE=/etc/kea-mcp/password \
  -e KEA_CA_FILE=/etc/kea-mcp/kea.pem \
  -- kea-mcp
```

### Claude Desktop and other clients

```json
{
  "mcpServers": {
    "kea": {
      "command": "kea-mcp",
      "env": {
        "KEA_URL": "https://kea.example.org:8000",
        "KEA_USERNAME": "mcp",
        "KEA_PASSWORD_FILE": "/etc/kea-mcp/password",
        "KEA_CA_FILE": "/etc/kea-mcp/kea.pem"
      }
    }
  }
}
```

`kea-mcp --http --host 127.0.0.1 --port 8765` serves streamable HTTP instead of stdio. It has no authentication of its own: keep it on localhost or behind an authenticating proxy.

`kea-mcp --check` validates the configuration and exits.

## Tools

Read only:

| Tool | Kea commands |
|---|---|
| `kea_servers` | configured servers, write mode, blocked commands |
| `kea_status` | `status-get`, `version-get` |
| `kea_list_commands` | `list-commands` |
| `kea_config_get` | `config-get` (redacted, optional sub-path) |
| `kea_lease_get` | `lease4-get`, `lease6-get` |
| `kea_lease_search` | `lease*-get-by-hw-address`, `-client-id`, `-duid`, `-hostname`, `-state` |
| `kea_lease_list` | `lease*-get-page` (paging), `lease*-get-all` for given subnets |
| `kea_subnet_list`, `kea_subnet_get` | `subnet*-list`, `subnet*-get` (falls back to the configuration without `subnet_cmds`) |
| `kea_shared_networks` | `network*-list`, `network*-get` |
| `kea_reservation_list` | `reservation-get-page` |
| `kea_reservation_get`, `kea_reservation_search` | `reservation-get`, `reservation-get-by-hostname`, `-by-address`, `-by-id` |
| `kea_client_classes` | `class-list`, `class-get` |
| `kea_statistics` | `statistic-get`, `statistic-get-all` |
| `kea_pool_utilization` | per-subnet total/assigned/declined and percent, from the statistics |
| `kea_ha_status` | `ha-heartbeat`, HA part of `status-get` |
| `kea_config_snapshots` | rollback snapshots taken by this server |

Changing state (all `dry_run=true` by default):

| Tool | Kea commands | Validation in the dry run |
|---|---|---|
| `kea_lease_add` | `lease*-add` | subnet, pool, existing lease, reservation for another client |
| `kea_lease_update` | `lease*-update` | merges onto the current lease (Kea replaces the whole entry), keeps the expiry, shows a diff |
| `kea_lease_delete` | `lease*-del` | lease exists, shows it |
| `kea_reservation_add` / `_update` / `_delete` | `reservation-add` / `-update` / `-del` | duplicates, address conflicts, active leases, hosts database vs. `operation_target`; `config-test` for `memory` targets |
| `kea_subnet_change` | `subnet*-add`, `-update`, `-del`, `-delta-add`, `-delta-del` | id and prefix conflicts, pools inside the prefix, leases in a subnet to delete; `config-test` on the result |
| `kea_class_change` | `class-add`, `-update`, `-del` | existence; `config-test` (catches invalid expressions) |
| `kea_config_change` | `config-test`, `config-set` | JSON merge patch, diff, `config-test`, hash check, control sockets protected, rollback snapshot |
| `kea_config_rollback` | `config-test`, `config-set` | snapshot still matches the running configuration |
| `kea_command` | any | read-only commands run directly, everything else follows the dry-run and write policy |

A typical write looks like this:

1. The assistant calls `kea_reservation_add(..., operation_target="memory")` and gets the plan: request, checks, `config_test` result.
2. You review the plan.
3. The assistant calls the same tool with `dry_run=false`. The server checks the policy again and only then sends the command.

Changes made through `config-set`, subnet, class or in-memory reservation commands live in the running configuration. They are lost when Kea restarts unless `config-write` runs, which is blocked by default (unblock it with `KEA_UNBLOCK_COMMANDS=config-write` if you want the assistant to persist changes).

## Development

```sh
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
pytest -m "not integration"
```

Integration tests run every tool against a real, disposable Kea. They write to that server, so never point them at production:

```sh
sudo mkdir -p /etc/kea
printf 'kea-mcp-test' | sudo tee /etc/kea/kea-mcp-test.user
printf 'test-only-password' | sudo tee /etc/kea/kea-mcp-test.password
sudo kea-dhcp4 -c tests/integration/kea-dhcp4.json &
KEA_TEST_URL=http://127.0.0.1:8000 KEA_TEST_USERNAME=kea-mcp-test KEA_TEST_PASSWORD=test-only-password pytest -m integration
```

The test configuration has no DHCP interfaces, so the server never answers DHCP traffic. CI runs the integration tests against Kea 3.0 and 3.2 from the ISC package repository.

## License

[MPL-2.0](LICENSE), the same license as Kea. This project is not affiliated with ISC.
