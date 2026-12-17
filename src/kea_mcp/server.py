"""MCP tool definitions for ISC Kea DHCP."""

from __future__ import annotations

import functools
import logging
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Literal, ParamSpec

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__
from .client import KeaClient, KeaTransportError
from .config import ConfigError, Settings
from .ops import KeaOps, OperationError
from .safety import WriteRefused

log = logging.getLogger("kea_mcp")

INSTRUCTIONS = """\
Tools for an ISC Kea DHCP server (kea-dhcp4 / kea-dhcp6) through its HTTP(S)
management API.

- Read tools never change anything.
- Every tool that changes state has dry_run=true by default. A dry run reads the
  current state, runs pre-checks and, where possible, has Kea validate the change
  with config-test. Show the plan to the user and only call again with
  dry_run=false after they agree.
- Real writes only happen when the operator started the server with
  KEA_ALLOW_WRITE=true. Dangerous commands (shutdown, lease wipe, config-write,
  HA state changes, ...) are blocked.
- Configuration changes (subnets, classes, reservations in memory, config-set)
  are not persistent until config-write, and are not replicated to HA peers.
- One server per daemon: for DHCPv6 tools, point `server` at the kea-dhcp6 endpoint.
"""

READ = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False)

P = ParamSpec("P")

Server = Annotated[str | None, Field(description="Server name from kea_servers; default is the first configured server")]
IpV = Annotated[Literal[4, 6], Field(description="4 for kea-dhcp4, 6 for kea-dhcp6")]
DryRun = Annotated[bool, Field(description="true (default): only show what would happen. false: execute (needs KEA_ALLOW_WRITE=true)")]
OpTarget = Annotated[
    Literal["memory", "database", "all", "default"] | None,
    Field(description="host_cmds operation-target. Use 'memory' when reservations live in the JSON configuration (no hosts database)"),
]


def _guard(fn: Callable[P, Awaitable[dict[str, Any]]]) -> Callable[P, Awaitable[dict[str, Any]]]:
    @functools.wraps(fn)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> dict[str, Any]:
        try:
            return await fn(*args, **kwargs)
        except (OperationError, ConfigError, KeaTransportError, WriteRefused) as exc:
            raise ToolError(str(exc)) from None
        except httpx.HTTPError as exc:  # pragma: no cover - defensive
            raise ToolError(f"HTTP error: {exc}") from None

    return wrapper


def build_server(settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> MCPServer:
    client = KeaClient(settings, transport=transport)
    ops = KeaOps(settings, client)
    mcp = MCPServer(name="kea-mcp", version=__version__, instructions=INSTRUCTIONS)

    # ------------------------------------------------------------- read tools
    @mcp.tool(annotations=READ)
    @_guard
    async def kea_servers() -> dict[str, Any]:
        """List the configured Kea servers, whether writes are enabled, and which commands are blocked."""
        return ops.servers()

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_status(server: Server = None, all_servers: bool = False) -> dict[str, Any]:
        """Daemon status (pid, uptime, last reload, HA, multi-threading) and version (status-get, version-get)."""
        return await ops.status(server, all_servers)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_list_commands(server: Server = None) -> dict[str, Any]:
        """Commands the server supports. Shows which hook libraries (lease_cmds, host_cmds, subnet_cmds, ...) are loaded."""
        return await ops.list_commands(server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_config_get(
        server: Server = None,
        path: Annotated[
            str | None, Field(description="Optional path into the config, e.g. 'Dhcp4/subnet4/0' or 'Dhcp4/client-classes'")
        ] = None,
    ) -> dict[str, Any]:
        """Running configuration (config-get) with passwords and secrets redacted, plus its hash."""
        return await ops.config_get(server, path)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_lease_get(
        ip_address: str | None = None,
        identifier_type: Annotated[
            Literal["hw-address", "client-id", "duid"] | None, Field(description="Use with identifier and subnet_id")
        ] = None,
        identifier: str | None = None,
        subnet_id: int | None = None,
        iaid: Annotated[int | None, Field(description="IPv6 only, required for identifier lookups")] = None,
        lease_type: Annotated[Literal["IA_NA", "IA_PD"] | None, Field(description="IPv6 only")] = None,
        ip_version: IpV = 4,
        server: Server = None,
    ) -> dict[str, Any]:
        """Get one lease by address, or by identifier within a subnet (lease4-get / lease6-get)."""
        return await ops.lease_get(ip_address, identifier_type, identifier, subnet_id, iaid, lease_type, ip_version, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_lease_search(
        by: Annotated[
            Literal["hw-address", "client-id", "duid", "hostname", "state"],
            Field(description="What to search by ('state' needs Kea >= 3.1.5)"),
        ],
        value: Annotated[str, Field(description="MAC, client-id, DUID, hostname, or state (0-4 or name)")],
        ip_version: IpV = 4,
        subnet_id: Annotated[int | None, Field(description="Only for by='state'")] = None,
        limit: int | None = None,
        server: Server = None,
    ) -> dict[str, Any]:
        """Find all leases for a MAC address, client-id, DUID, hostname or state (lease*-get-by-*)."""
        return await ops.lease_search(by, value, ip_version, subnet_id, limit, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_lease_list(
        subnet_ids: Annotated[list[int] | None, Field(description="Only leases of these subnets (lease*-get-all, can be large)")] = None,
        from_address: Annotated[str, Field(description="Paging cursor: 'start' or the next_from value of the previous page")] = "start",
        limit: int = 100,
        ip_version: IpV = 4,
        server: Server = None,
    ) -> dict[str, Any]:
        """List leases page by page (lease*-get-page) or for given subnets. Returns next_from for the following page."""
        return await ops.lease_list(subnet_ids, from_address, limit, ip_version, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_subnet_list(ip_version: IpV = 4, server: Server = None) -> dict[str, Any]:
        """List subnets with id, prefix and shared network (subnet*-list, falls back to the configuration)."""
        return await ops.subnet_list(ip_version, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_subnet_get(
        subnet_id: int | None = None, prefix: str | None = None, ip_version: IpV = 4, server: Server = None
    ) -> dict[str, Any]:
        """Full definition of one subnet: pools, options, timers (subnet*-get)."""
        return await ops.subnet_get(subnet_id, prefix, ip_version, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_shared_networks(name: str | None = None, ip_version: IpV = 4, server: Server = None) -> dict[str, Any]:
        """List shared networks, or get one by name (network*-list / network*-get)."""
        return await ops.shared_networks(name, ip_version, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_reservation_list(
        subnet_id: Annotated[int | None, Field(description="Subnet id; 0 for global reservations; omit for all")] = None,
        limit: int = 100,
        source_index: Annotated[int | None, Field(description="Paging: copy from the previous response's next")] = None,
        from_id: Annotated[int | None, Field(description="Paging: copy 'from' from the previous response's next")] = None,
        server: Server = None,
    ) -> dict[str, Any]:
        """List host reservations page by page (reservation-get-page)."""
        return await ops.reservation_list(subnet_id, limit, source_index, from_id, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_reservation_get(
        subnet_id: Annotated[int, Field(description="Subnet id; 0 for global")],
        ip_address: str | None = None,
        identifier_type: Literal["hw-address", "client-id", "duid", "circuit-id", "flex-id"] | None = None,
        identifier: str | None = None,
        operation_target: OpTarget = None,
        server: Server = None,
    ) -> dict[str, Any]:
        """Get one reservation in a subnet by address or identifier (reservation-get)."""
        return await ops.reservation_get(subnet_id, ip_address, identifier_type, identifier, operation_target, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_reservation_search(
        hostname: str | None = None,
        ip_address: str | None = None,
        identifier_type: Literal["hw-address", "client-id", "duid", "circuit-id", "flex-id"] | None = None,
        identifier: str | None = None,
        subnet_id: int | None = None,
        server: Server = None,
    ) -> dict[str, Any]:
        """Find reservations by hostname, address or identifier across subnets (reservation-get-by-*)."""
        return await ops.reservation_search(hostname, ip_address, identifier_type, identifier, subnet_id, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_client_classes(name: str | None = None, server: Server = None) -> dict[str, Any]:
        """List client classes, or get one class definition (class-list / class-get)."""
        return await ops.client_classes(name, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_statistics(
        name: Annotated[str | None, Field(description="Exact statistic, e.g. 'pkt4-received' or 'subnet[1].assigned-addresses'")] = None,
        contains: Annotated[str | None, Field(description="Filter names containing this text, e.g. 'subnet[2]' or 'pkt4'")] = None,
        latest_only: Annotated[bool, Field(description="Only the newest sample of each statistic")] = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Server statistics (statistic-get / statistic-get-all)."""
        return await ops.statistics(name, contains, latest_only, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_pool_utilization(ip_version: IpV = 4, server: Server = None) -> dict[str, Any]:
        """Address usage per subnet: total, assigned, declined and percent used, from the statistics."""
        return await ops.pool_utilization(ip_version, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_ha_status(server: Server = None, all_servers: bool = True) -> dict[str, Any]:
        """High-availability state of each server (ha-heartbeat and the HA part of status-get)."""
        return await ops.ha_status(server, all_servers)

    # ------------------------------------------------------------- write tools
    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_lease_add(
        lease: Annotated[
            dict[str, Any],
            Field(
                description="Lease as in the Kea docs, e.g. {'ip-address': '192.0.2.10', 'hw-address': '1a:1b:1c:1d:1e:1f', 'subnet-id': 1}"
            ),
        ],
        ip_version: IpV = 4,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Add a lease (lease4-add / lease6-add). Checks subnet, pools, existing lease and reservations first."""
        return await ops.lease_add(lease, ip_version, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_lease_update(
        ip_address: str,
        changes: Annotated[dict[str, Any], Field(description="Fields to change, e.g. {'hostname': 'printer'}; null removes a field")],
        ip_version: IpV = 4,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Change fields of an existing lease. The current lease is read and merged, because lease*-update replaces the whole entry."""
        return await ops.lease_update(ip_address, changes, ip_version, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_lease_delete(
        ip_address: str,
        ip_version: IpV = 4,
        lease_type: Literal["IA_NA", "IA_PD"] | None = None,
        update_ddns: Annotated[bool, Field(description="Ask Kea to remove the DNS entries too")] = False,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Delete one lease (lease4-del / lease6-del). The dry run shows the lease that would be removed."""
        return await ops.lease_delete(ip_address, ip_version, lease_type, update_ddns, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_reservation_add(
        reservation: Annotated[
            dict[str, Any],
            Field(description="e.g. {'subnet-id': 1, 'hw-address': 'aa:bb:cc:dd:ee:ff', 'ip-address': '192.0.2.50', 'hostname': 'nas'}"),
        ],
        operation_target: OpTarget = None,
        ip_version: IpV = 4,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Add a host reservation (reservation-add). Checks duplicates, address conflicts and active leases; validates with config-test for memory targets."""
        return await ops.reservation_add(reservation, operation_target, ip_version, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_reservation_update(
        reservation: Annotated[
            dict[str, Any], Field(description="Complete new reservation; subnet-id and identifier select the existing one")
        ],
        operation_target: OpTarget = None,
        ip_version: IpV = 4,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Replace an existing host reservation (reservation-update) and show the difference."""
        return await ops.reservation_update(reservation, operation_target, ip_version, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_reservation_delete(
        subnet_id: int,
        ip_address: str | None = None,
        identifier_type: Literal["hw-address", "client-id", "duid", "circuit-id", "flex-id"] | None = None,
        identifier: str | None = None,
        operation_target: OpTarget = None,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Delete a host reservation (reservation-del). The dry run shows the reservation that would be removed."""
        return await ops.reservation_delete(subnet_id, ip_address, identifier_type, identifier, operation_target, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_subnet_change(
        action: Annotated[
            Literal["add", "update", "delete", "delta-add", "delta-del"],
            Field(description="update replaces the whole subnet; delta-add/delta-del change parts"),
        ],
        subnet: Annotated[dict[str, Any] | None, Field(description="Subnet as in the Kea config, with 'id' (and 'subnet' for add)")] = None,
        subnet_id: Annotated[int | None, Field(description="For delete")] = None,
        ip_version: IpV = 4,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Add, replace, change or delete a subnet (subnet_cmds). Checks id, overlaps and pools; add/update/delete are validated with config-test."""
        return await ops.subnet_change(action, subnet, subnet_id, ip_version, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_class_change(
        action: Literal["add", "update", "delete"],
        client_class: Annotated[dict[str, Any] | None, Field(description="Class definition with 'name' (for add/update)")] = None,
        name: Annotated[str | None, Field(description="For delete")] = None,
        ip_version: IpV = 4,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Add, replace or delete a client class (class_cmds), validated with config-test first."""
        return await ops.class_change(action, client_class, name, ip_version, dry_run, server)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_config_change(
        patch: Annotated[
            dict[str, Any],
            Field(
                description="JSON merge patch (RFC 7386) on the Dhcp4/Dhcp6 section, e.g. {'valid-lifetime': 7200}. null deletes a key; lists are replaced"
            ),
        ],
        expected_hash: Annotated[
            str | None, Field(description="current_hash from the dry run; the change is refused if the config changed since")
        ] = None,
        ip_version: IpV = 4,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Change the running configuration: diff + config-test in the dry run; config-test then config-set when executed. Returns a rollback snapshot id."""
        return await ops.config_change(patch, ip_version, expected_hash, dry_run, server)

    @mcp.tool(annotations=READ)
    @_guard
    async def kea_config_snapshots() -> dict[str, Any]:
        """Rollback snapshots taken before config changes made through this MCP server (in memory only)."""
        return ops.snapshots()

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_config_rollback(snapshot_id: str, dry_run: DryRun = True) -> dict[str, Any]:
        """Restore the configuration saved in a snapshot (config-test, then config-set)."""
        return await ops.config_rollback(snapshot_id, dry_run)

    @mcp.tool(annotations=WRITE)
    @_guard
    async def kea_command(
        command: Annotated[str, Field(description="Any Kea command, e.g. 'stat-lease4-get'")],
        arguments: dict[str, Any] | None = None,
        dry_run: DryRun = True,
        server: Server = None,
    ) -> dict[str, Any]:
        """Send any Kea command. Read-only commands run directly; anything else follows the dry-run and write policy. Prefer the specific tools."""
        return await ops.raw_command(command, arguments, dry_run, server)

    mcp._kea_ops = ops  # type: ignore[attr-defined]  # for tests
    return mcp
