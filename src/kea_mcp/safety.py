"""Command classification: what is read-only, what changes state, what is blocked.

The lists follow the Kea ARM (Management API chapter and the hook library
chapters for lease_cmds, host_cmds, subnet_cmds, class_cmds, stat_cmds and ha).
Anything not on the read-only list is treated as a write.
"""

from __future__ import annotations

READ_ONLY_COMMANDS: frozenset[str] = frozenset(
    {
        # core / ctrl-channel
        "build-report",
        "config-get",
        "config-hash-get",
        "config-test",  # validates only, never applies
        "list-commands",
        "status-get",
        "version-get",
        "server-tag-get",
        "statistic-get",
        "statistic-get-all",
        "statistic-global-get-all",
        # lease_cmds
        "lease4-get",
        "lease6-get",
        "lease4-get-all",
        "lease6-get-all",
        "lease4-get-page",
        "lease6-get-page",
        "lease4-get-by-hw-address",
        "lease6-get-by-hw-address",
        "lease4-get-by-client-id",
        "lease6-get-by-duid",
        "lease4-get-by-hostname",
        "lease6-get-by-hostname",
        "lease4-get-by-state",
        "lease6-get-by-state",
        # host_cmds
        "reservation-get",
        "reservation-get-all",
        "reservation-get-page",
        "reservation-get-by-address",
        "reservation-get-by-hostname",
        "reservation-get-by-id",
        # subnet_cmds
        "subnet4-list",
        "subnet6-list",
        "subnet4-get",
        "subnet6-get",
        "network4-list",
        "network6-list",
        "network4-get",
        "network6-get",
        # class_cmds
        "class-list",
        "class-get",
        # stat_cmds
        "stat-lease4-get",
        "stat-lease6-get",
        # ha
        "ha-heartbeat",
    }
)

# Never sent unless the operator removes them from the list via
# KEA_UNBLOCK_COMMANDS. They either stop service, destroy data in bulk,
# change HA state, or write files on the server.
DEFAULT_BLOCKED_COMMANDS: frozenset[str] = frozenset(
    {
        "shutdown",
        "lease4-wipe",
        "lease6-wipe",
        "lease4-write",
        "lease6-write",
        "config-reload",
        "config-write",
        "dhcp-disable",
        "dhcp-enable",
        "libreload",
        "ha-maintenance-start",
        "ha-maintenance-cancel",
        "ha-maintenance-notify",
        "ha-reset",
        "ha-scopes",
        "ha-sync",
        "ha-sync-complete-notify",
        "ha-continue",
        "statistic-reset",
        "statistic-reset-all",
        "statistic-remove",
        "statistic-remove-all",
        "statistic-sample-age-set",
        "statistic-sample-age-set-all",
        "statistic-sample-count-set",
        "statistic-sample-count-set-all",
    }
)


def is_read_only(command: str) -> bool:
    return command in READ_ONLY_COMMANDS


class WriteRefused(PermissionError):
    """Raised when a write is attempted that the configuration does not allow."""


def check_write_allowed(command: str, *, allow_write: bool, blocked: frozenset[str]) -> None:
    """Raise WriteRefused unless ``command`` may really be sent."""
    if command in blocked:
        raise WriteRefused(f"'{command}' is blocked by this MCP server. An operator can allow it with KEA_UNBLOCK_COMMANDS.")
    if not is_read_only(command) and not allow_write:
        raise WriteRefused(
            f"'{command}' changes server state and writes are disabled (KEA_ALLOW_WRITE is not true). Use dry_run=true to preview it."
        )
