"""Operations behind the MCP tools.

Kept free of MCP specifics so it can be unit tested directly. Every method
returns plain JSON-serialisable data.

Write operations follow one pattern:
  1. read the current state (never changes anything),
  2. run client-side checks and, where the change maps onto the
     configuration, let Kea itself validate it with ``config-test`` on a copy
     of the running configuration,
  3. return the plan when ``dry_run`` is true (the default),
  4. otherwise refuse if a check failed, else send the command.
"""

from __future__ import annotations

import copy
import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any, Literal

from .client import KeaClient, KeaResponse, build_request
from .config import KeaServer, Settings
from .safety import WriteRefused, check_write_allowed, is_read_only
from .util import (
    apply_delta,
    ip_in_pools,
    ip_in_prefix,
    json_diff,
    merge_patch,
    normalize_mac,
    overlapping,
    parse_pool,
    redact,
)

log = logging.getLogger("kea_mcp")

IpVersion = Literal[4, 6]
IDENTIFIER_TYPES = ("hw-address", "client-id", "duid", "circuit-id", "flex-id")


class OperationError(RuntimeError):
    """A problem the caller should see as a tool error."""


def _root_key(v: IpVersion) -> str:
    return "Dhcp4" if v == 4 else "Dhcp6"


def _check(level: str, message: str) -> dict[str, str]:
    return {"level": level, "message": message}


@dataclass
class Snapshot:
    id: str
    server: str
    created: float
    config: dict[str, Any]  # full, unredacted. Kept in memory only.
    hash_before: str | None
    hash_after: str | None = None


class KeaOps:
    def __init__(self, settings: Settings, client: KeaClient):
        self.s = settings
        self.c = client
        self._snapshots: dict[str, Snapshot] = {}
        self._commands: dict[str, set[str]] = {}

    # ------------------------------------------------------------------ basics
    def _server(self, name: str | None) -> KeaServer:
        return self.s.server(name)

    async def _read(self, command: str, arguments: dict[str, Any] | None = None, server: str | None = None) -> KeaResponse:
        return await self.c.send(command, arguments, server=self._server(server))

    def _truncate(self, items: list[Any], limit: int | None = None) -> tuple[list[Any], bool]:
        cap = min(limit or self.s.max_items, self.s.max_items)
        return items[:cap], len(items) > cap

    def _out(self, resp: KeaResponse, list_key: str | None = None, limit: int | None = None) -> dict[str, Any]:
        d = resp.as_dict()
        if list_key and isinstance(resp.arguments, dict) and isinstance(resp.arguments.get(list_key), list):
            items, cut = self._truncate(resp.arguments[list_key], limit)
            args = dict(resp.arguments)
            args[list_key] = items
            if cut:
                args["truncated"] = True
                args["total"] = len(resp.arguments[list_key])
            d["arguments"] = args
        return d

    def servers(self) -> dict[str, Any]:
        return {
            "servers": [s.public() for s in self.s.servers],
            "default": self.s.default_server.name,
            "write_enabled": self.s.allow_write,
            "blocked_commands": sorted(self.s.blocked_commands),
            "legacy_control_agent_service": self.s.service,
        }

    async def _targets(self, server: str | None, all_servers: bool) -> list[KeaServer]:
        return list(self.s.servers) if all_servers else [self._server(server)]

    async def status(self, server: str | None = None, all_servers: bool = False) -> dict[str, Any]:
        out = []
        for t in await self._targets(server, all_servers):
            entry: dict[str, Any] = {"server": t.name}
            try:
                st = await self.c.send("status-get", server=t)
                ver = await self.c.send("version-get", server=t)
                entry["status"] = st.arguments if st.ok else st.as_dict()
                entry["version"] = ver.text if ver.ok else ver.as_dict()
                if ver.ok and isinstance(ver.arguments, dict):
                    entry["version_extended"] = ver.arguments.get("extended")
            except Exception as exc:  # report per server, keep going
                entry["error"] = str(exc)
            out.append(entry)
        return {"servers": out}

    async def list_commands(self, server: str | None = None) -> dict[str, Any]:
        r = await self._read("list-commands", server=server)
        d = r.as_dict()
        if r.ok and isinstance(r.arguments, list):
            d["arguments"] = sorted(r.arguments)
        return d

    # ------------------------------------------------------------------ config
    async def _config(self, server: str | KeaServer | None) -> tuple[dict[str, Any], str | None]:
        """Full, unredacted running config (internal use only) and its hash."""
        t = server if isinstance(server, KeaServer) else self._server(server)
        r = await self.c.send("config-get", server=t)
        if not r.ok or not isinstance(r.arguments, dict):
            raise OperationError(f"config-get failed on {t.name}: {r.text}")
        cfg = dict(r.arguments)
        h = cfg.pop("hash", None)
        return cfg, h

    async def config_get(self, server: str | None = None, path: str | None = None) -> dict[str, Any]:
        cfg, h = await self._config(server)
        node: Any = cfg
        if path:
            for part in [p for p in path.strip("/").split("/") if p]:
                if isinstance(node, dict) and part in node:
                    node = node[part]
                elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                    node = node[int(part)]
                else:
                    raise OperationError(f"path not found in configuration: {path}")
        return {"server": self._server(server).name, "hash": h, "path": path or "/", "config": redact(node)}

    async def config_hash(self, server: str | None = None) -> dict[str, Any]:
        return (await self._read("config-hash-get", server=server)).as_dict()

    def _daemon_root(self, cfg: dict[str, Any], v: IpVersion) -> dict[str, Any]:
        key = _root_key(v)
        if key not in cfg:
            raise OperationError(f"server configuration has no '{key}' section; is this the DHCPv{v} daemon?")
        return cfg[key]

    @staticmethod
    def _all_subnets(root: dict[str, Any], v: IpVersion) -> list[dict[str, Any]]:
        key = f"subnet{v}"
        subs = list(root.get(key, []))
        for net in root.get("shared-networks", []):
            for s in net.get(key, []):
                s = dict(s)
                s["_shared-network"] = net.get("name")
                subs.append(s)
        return subs

    async def _config_test(self, server: KeaServer, cfg: dict[str, Any]) -> dict[str, Any]:
        r = await self.c.send("config-test", cfg, server=server)
        return {"result": r.result, "ok": r.ok, "text": r.text}

    # ------------------------------------------------------------------ leases
    async def lease_get(
        self,
        ip_address: str | None,
        identifier_type: str | None,
        identifier: str | None,
        subnet_id: int | None,
        iaid: int | None,
        lease_type: str | None,
        ip_version: IpVersion,
        server: str | None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {}
        if ip_address:
            args["ip-address"] = ip_address
        elif identifier_type and identifier and subnet_id is not None:
            args.update({"identifier-type": identifier_type, "identifier": identifier, "subnet-id": subnet_id})
            if ip_version == 6:
                if iaid is None:
                    raise OperationError("iaid is required for an IPv6 lookup by identifier")
                args["iaid"] = iaid
        else:
            raise OperationError("give ip_address, or identifier_type + identifier + subnet_id")
        if ip_version == 6 and lease_type:
            args["type"] = lease_type
        return (await self._read(f"lease{ip_version}-get", args, server)).as_dict()

    async def lease_search(
        self,
        by: Literal["hw-address", "client-id", "duid", "hostname", "state"],
        value: str,
        ip_version: IpVersion,
        subnet_id: int | None,
        limit: int | None,
        server: str | None,
    ) -> dict[str, Any]:
        if ip_version == 4 and by == "duid":
            raise OperationError("duid lookups are IPv6 only")
        if ip_version == 6 and by == "client-id":
            raise OperationError("client-id lookups are IPv4 only")
        args: dict[str, Any] = {by: normalize_mac(value) if by == "hw-address" else value}
        if by == "state":
            args = {"state": int(value) if value.isdigit() else value}
            if subnet_id:
                args["subnet-id"] = subnet_id
        r = await self._read(f"lease{ip_version}-get-by-{by}", args, server)
        return self._out(r, "leases", limit)

    async def lease_list(
        self,
        subnet_ids: list[int] | None,
        from_address: str,
        limit: int,
        ip_version: IpVersion,
        server: str | None,
    ) -> dict[str, Any]:
        limit = max(1, min(limit, self.s.max_items))
        if subnet_ids:
            r = await self._read(f"lease{ip_version}-get-all", {"subnets": subnet_ids}, server)
            return self._out(r, "leases", limit)
        r = await self._read(f"lease{ip_version}-get-page", {"from": from_address or "start", "limit": limit}, server)
        d = r.as_dict()
        if r.ok and isinstance(r.arguments, dict):
            leases = r.arguments.get("leases", [])
            count = r.arguments.get("count", len(leases))
            if count >= limit and leases:
                d["next_from"] = leases[-1].get("ip-address")
            else:
                d["next_from"] = None
        return d

    # ------------------------------------------------------------------ subnets / networks / classes
    async def subnet_list(self, ip_version: IpVersion, server: str | None) -> dict[str, Any]:
        r = await self._read(f"subnet{ip_version}-list", None, server)
        if r.result == 2:  # subnet_cmds not loaded: fall back to the configuration
            cfg, _ = await self._config(server)
            root = self._daemon_root(cfg, ip_version)
            subs = [
                {"id": s.get("id"), "subnet": s.get("subnet"), "shared-network-name": s.get("_shared-network")}
                for s in self._all_subnets(root, ip_version)
            ]
            return {"server": self._server(server).name, "source": "config-get (subnet_cmds not loaded)", "subnets": subs}
        return self._out(r, "subnets")

    async def subnet_get(self, subnet_id: int | None, prefix: str | None, ip_version: IpVersion, server: str | None) -> dict[str, Any]:
        if subnet_id is None and not prefix:
            raise OperationError("give subnet_id or prefix")
        args = {"id": subnet_id} if subnet_id is not None else {"subnet": prefix}
        r = await self._read(f"subnet{ip_version}-get", args, server)
        if r.result == 2:
            cfg, _ = await self._config(server)
            for s in self._all_subnets(self._daemon_root(cfg, ip_version), ip_version):
                if (subnet_id is not None and s.get("id") == subnet_id) or (prefix and s.get("subnet") == prefix):
                    return {"server": self._server(server).name, "source": "config-get", "subnet": redact(s)}
            return {"server": self._server(server).name, "source": "config-get", "result": 3, "text": "subnet not found"}
        return r.as_dict()

    async def shared_networks(self, name: str | None, ip_version: IpVersion, server: str | None) -> dict[str, Any]:
        if name:
            return (await self._read(f"network{ip_version}-get", {"name": name}, server)).as_dict()
        return self._out(await self._read(f"network{ip_version}-list", None, server), "shared-networks")

    async def client_classes(self, name: str | None, server: str | None) -> dict[str, Any]:
        if name:
            return (await self._read("class-get", {"name": name}, server)).as_dict()
        return self._out(await self._read("class-list", None, server), "client-classes")

    # ------------------------------------------------------------------ reservations
    async def reservation_list(
        self, subnet_id: int | None, limit: int, source_index: int | None, from_id: int | None, server: str | None
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"limit": max(1, min(limit, self.s.max_items))}
        if subnet_id is not None:
            args["subnet-id"] = subnet_id
        if source_index is not None:
            args["source-index"] = source_index
        if from_id is not None:
            args["from"] = from_id
        r = await self._read("reservation-get-page", args, server)
        return r.as_dict()

    async def reservation_get(
        self,
        subnet_id: int,
        ip_address: str | None,
        identifier_type: str | None,
        identifier: str | None,
        operation_target: str | None,
        server: str | None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"subnet-id": subnet_id}
        if ip_address:
            args["ip-address"] = ip_address
        elif identifier_type and identifier:
            args.update({"identifier-type": identifier_type, "identifier": identifier})
        else:
            raise OperationError("give ip_address, or identifier_type + identifier")
        if operation_target:
            args["operation-target"] = operation_target
        return (await self._read("reservation-get", args, server)).as_dict()

    async def reservation_search(
        self,
        hostname: str | None,
        ip_address: str | None,
        identifier_type: str | None,
        identifier: str | None,
        subnet_id: int | None,
        server: str | None,
    ) -> dict[str, Any]:
        if hostname:
            cmd, args = "reservation-get-by-hostname", {"hostname": hostname}
        elif ip_address:
            cmd, args = "reservation-get-by-address", {"ip-address": ip_address}
        elif identifier_type and identifier:
            cmd, args = "reservation-get-by-id", {"identifier-type": identifier_type, "identifier": identifier}
            subnet_id = None  # forbidden for get-by-id
        else:
            raise OperationError("give hostname, ip_address, or identifier_type + identifier")
        if subnet_id is not None:
            args["subnet-id"] = subnet_id
        return self._out(await self._read(cmd, args, server), "hosts")

    # ------------------------------------------------------------------ statistics / HA
    async def statistics(self, name: str | None, contains: str | None, latest_only: bool, server: str | None) -> dict[str, Any]:
        if name:
            r = await self._read("statistic-get", {"name": name}, server)
        else:
            r = await self._read("statistic-get-all", {}, server)
        d = r.as_dict()
        if r.ok and isinstance(r.arguments, dict):
            stats = r.arguments
            if contains:
                stats = {k: v for k, v in stats.items() if contains in k}
            if latest_only:
                stats = {k: (v[0][0] if isinstance(v, list) and v and isinstance(v[0], list) else v) for k, v in stats.items()}
            keys = sorted(stats)
            kept, cut = self._truncate(keys)
            d["arguments"] = {k: stats[k] for k in kept}
            if cut:
                d["truncated"] = True
                d["total"] = len(keys)
        return d

    async def pool_utilization(self, ip_version: IpVersion, server: str | None) -> dict[str, Any]:
        r = await self._read("statistic-get-all", {}, server)
        if not r.ok or not isinstance(r.arguments, dict):
            return r.as_dict()
        latest = {k: (v[0][0] if isinstance(v, list) and v and isinstance(v[0], list) else v) for k, v in r.arguments.items()}
        prefixes: dict[int, str] = {}
        try:
            cfg, _ = await self._config(server)
            for s in self._all_subnets(self._daemon_root(cfg, ip_version), ip_version):
                prefixes[int(s.get("id"))] = s.get("subnet")
        except Exception as exc:  # prefixes are a nice-to-have
            log.debug("no subnet prefixes for utilization: %s", exc)
        total_key, assigned_key = ("total-addresses", "assigned-addresses") if ip_version == 4 else ("total-nas", "assigned-nas")
        rows: dict[int, dict[str, Any]] = {}
        for key, val in latest.items():
            if not key.startswith("subnet[") or ".pool[" in key or ".pd-pool[" in key:
                continue
            sid_txt, _, metric = key[len("subnet[") :].partition("].")
            if not sid_txt.isdigit():
                continue
            sid = int(sid_txt)
            row = rows.setdefault(sid, {"subnet-id": sid, "subnet": prefixes.get(sid)})
            if metric in (total_key, assigned_key, "declined-addresses", "total-pds", "assigned-pds"):
                row[metric] = val
        if prefixes:  # Kea keeps statistics of deleted subnets; show configured subnets only
            rows = {sid: row for sid, row in rows.items() if sid in prefixes}
        for row in rows.values():
            tot, used = row.get(total_key), row.get(assigned_key)
            if isinstance(tot, (int, float)) and tot > 0 and isinstance(used, (int, float)):
                row["utilization_percent"] = round(100.0 * used / tot, 1)
        return {
            "server": self._server(server).name,
            "note": "Per-server in-memory statistics; in HA each server counts its own view.",
            "subnets": sorted(rows.values(), key=lambda x: x["subnet-id"]),
        }

    async def ha_status(self, server: str | None, all_servers: bool) -> dict[str, Any]:
        out = []
        for t in await self._targets(server, all_servers):
            entry: dict[str, Any] = {"server": t.name}
            try:
                hb = await self.c.send("ha-heartbeat", server=t)
                entry["heartbeat"] = hb.arguments if hb.ok else hb.as_dict()
                st = await self.c.send("status-get", server=t)
                if st.ok and isinstance(st.arguments, dict):
                    entry["high-availability"] = st.arguments.get("high-availability")
            except Exception as exc:
                entry["error"] = str(exc)
            out.append(entry)
        return {"servers": out}

    # ------------------------------------------------------------------ write core
    def _plan(
        self,
        server: KeaServer,
        command: str,
        arguments: dict[str, Any] | None,
        checks: list[dict[str, str]],
        dry_run: bool,
        **extra: Any,
    ) -> dict[str, Any]:
        errors = [c for c in checks if c["level"] == "error"]
        try:
            check_write_allowed(command, allow_write=self.s.allow_write, blocked=self.s.blocked_commands)
            policy = None
        except WriteRefused as exc:
            policy = str(exc)
        plan: dict[str, Any] = {
            "dry_run": dry_run,
            "server": server.name,
            "request": redact(build_request(command, arguments, self.s.service)),
            "checks": checks,
            "checks_passed": not errors,
            "write_enabled": self.s.allow_write,
            "would_execute": not errors and policy is None,
        }
        if policy:
            plan["policy"] = policy
        if len(self.s.servers) > 1 and not command.startswith("lease"):
            plan["ha_note"] = (
                "Configuration changes apply to this server only; Kea HA replicates leases, "
                "not configuration. Repeat on the peers if needed."
            )
        plan.update(extra)
        return plan

    async def _execute(self, plan: dict[str, Any], server: KeaServer, command: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        if plan["dry_run"]:
            if plan.get("policy"):
                plan["message"] = "Dry run: nothing was sent. Executing would be refused: " + plan["policy"]
            elif not plan["checks_passed"]:
                plan["message"] = "Dry run: nothing was sent. Executing would be refused because a pre-check failed."
            else:
                plan["message"] = "Dry run: nothing was sent. Call again with dry_run=false to execute."
            return plan
        if not plan["checks_passed"]:
            plan["message"] = "Refused: a pre-check failed. Nothing was sent."
            plan["executed"] = False
            return plan
        if plan.get("policy"):
            plan["message"] = "Refused: " + plan["policy"]
            plan["executed"] = False
            return plan
        check_write_allowed(command, allow_write=self.s.allow_write, blocked=self.s.blocked_commands)
        resp = await self.c.send(command, arguments, server=server)
        plan["executed"] = True
        plan["response"] = resp.as_dict()
        plan["message"] = "Executed." if resp.ok else f"Sent, but Kea answered result {resp.result}: {resp.text}"
        return plan

    async def _supported(self, server: KeaServer, command: str) -> bool | None:
        """True/False if list-commands answers, None if it cannot be asked."""
        if server.name not in self._commands:
            r = await self.c.send("list-commands", server=server)
            if not r.ok or not isinstance(r.arguments, list):
                return None
            self._commands[server.name] = set(r.arguments)
        return command in self._commands[server.name]

    async def _finish(
        self,
        server: KeaServer,
        command: str,
        arguments: dict[str, Any] | None,
        checks: list[dict[str, str]],
        dry_run: bool,
        **extra: Any,
    ) -> dict[str, Any]:
        if await self._supported(server, command) is False:
            checks.append(_check("error", f"the server does not support '{command}' (hook library not loaded?)"))
        plan = self._plan(server, command, arguments, checks, dry_run, **extra)
        return await self._execute(plan, server, command, arguments)

    # ------------------------------------------------------------------ lease writes
    async def _subnet_for(self, root: dict[str, Any], v: IpVersion, ip: str, subnet_id: int | None) -> dict[str, Any] | None:
        for s in self._all_subnets(root, v):
            if subnet_id and s.get("id") == subnet_id:
                return s
            if not subnet_id and ip_in_prefix(ip, str(s.get("subnet", ""))):
                return s
        return None

    async def _lease_checks(
        self, server: KeaServer, v: IpVersion, ip: str, subnet_id: int | None, ident: str | None
    ) -> list[dict[str, str]]:
        checks: list[dict[str, str]] = []
        cfg, _ = await self._config(server)
        root = self._daemon_root(cfg, v)
        sub = await self._subnet_for(root, v, ip, subnet_id)
        if sub is None:
            checks.append(_check("error", f"no configured subnet {'with id ' + str(subnet_id) if subnet_id else 'contains ' + ip}"))
            return checks
        if not ip_in_prefix(ip, str(sub.get("subnet"))):
            checks.append(_check("error", f"{ip} is not inside subnet {sub.get('subnet')} (id {sub.get('id')})"))
        else:
            checks.append(_check("info", f"subnet {sub.get('subnet')} (id {sub.get('id')})"))
            if not ip_in_pools(ip, sub.get("pools", [])):
                checks.append(_check("warning", f"{ip} is outside the dynamic pools of subnet {sub.get('id')}"))
        res = await self.c.send("reservation-get-by-address", {"ip-address": ip, "subnet-id": sub.get("id")}, server=server)
        if res.ok and isinstance(res.arguments, dict):
            for h in res.arguments.get("hosts", []):
                hid = h.get("hw-address") or h.get("client-id") or h.get("duid")
                if ident and hid and normalize_mac(str(hid)) != normalize_mac(ident):
                    checks.append(_check("warning", f"{ip} is reserved for another client ({hid})"))
        return checks

    async def lease_add(self, lease: dict[str, Any], ip_version: IpVersion, dry_run: bool, server: str | None) -> dict[str, Any]:
        t = self._server(server)
        lease = dict(lease)
        ip = lease.get("ip-address")
        if not ip:
            raise OperationError("lease needs 'ip-address'")
        if ip_version == 4 and not lease.get("hw-address"):
            raise OperationError("IPv4 lease needs 'hw-address'")
        if ip_version == 6 and not (lease.get("duid") and lease.get("iaid") is not None):
            raise OperationError("IPv6 lease needs 'duid' and 'iaid'")
        ident = lease.get("hw-address") or lease.get("duid")
        checks = await self._lease_checks(t, ip_version, ip, lease.get("subnet-id"), ident)
        existing = await self.c.send(
            f"lease{ip_version}-get", {"ip-address": ip} | ({"type": lease["type"]} if "type" in lease else {}), server=t
        )
        if existing.ok:
            checks.append(_check("error", f"a lease for {ip} already exists; use the update tool"))
        cmd = f"lease{ip_version}-add"
        return await self._finish(t, cmd, lease, checks, dry_run, before=None)

    async def lease_update(
        self, ip_address: str, changes: dict[str, Any], ip_version: IpVersion, dry_run: bool, server: str | None
    ) -> dict[str, Any]:
        t = self._server(server)
        if "ip-address" in changes and changes["ip-address"] != ip_address:
            raise OperationError("the address of a lease cannot be changed; delete and add instead")
        cur = await self.c.send(f"lease{ip_version}-get", {"ip-address": ip_address}, server=t)
        if not cur.ok or not isinstance(cur.arguments, dict):
            raise OperationError(f"no lease for {ip_address}: {cur.text}")
        before = cur.arguments
        # lease*-update replaces the whole entry, so merge onto the current lease.
        keep = {k: v for k, v in before.items() if k not in {"cltt", "expire"}}
        after = merge_patch(keep, changes)
        after["ip-address"] = ip_address
        checks = [_check("info", "update replaces the whole lease; unchanged fields were copied from the current lease")]
        # Without 'expire' Kea would restart the lease (now + valid-lft). Keep the current expiry.
        if "expire" not in changes and "valid-lft" not in changes and isinstance(before.get("cltt"), int):
            vlft = before.get("valid-lft")
            if isinstance(vlft, int) and vlft < 0xFFFFFFFF:
                after["expire"] = before["cltt"] + vlft
        cmd = f"lease{ip_version}-update"
        return await self._finish(t, cmd, after, checks, dry_run, before=before, diff=json_diff(keep, after))

    async def lease_delete(
        self, ip_address: str, ip_version: IpVersion, lease_type: str | None, update_ddns: bool, dry_run: bool, server: str | None
    ) -> dict[str, Any]:
        t = self._server(server)
        args: dict[str, Any] = {"ip-address": ip_address}
        if ip_version == 6 and lease_type:
            args["type"] = lease_type
        if update_ddns:
            args["update-ddns"] = True
        cur = await self.c.send(f"lease{ip_version}-get", {k: v for k, v in args.items() if k != "update-ddns"}, server=t)
        checks = []
        if not cur.ok:
            checks.append(_check("error", f"no lease for {ip_address} ({cur.text})"))
        cmd = f"lease{ip_version}-del"
        return await self._finish(t, cmd, args, checks, dry_run, before=cur.arguments if cur.ok else None)

    # ------------------------------------------------------------------ reservation writes
    @staticmethod
    def _identifier(res: dict[str, Any]) -> tuple[str, str] | None:
        for k in IDENTIFIER_TYPES:
            if res.get(k):
                return k, str(res[k])
        return None

    async def _reservation_checks(
        self, t: KeaServer, res: dict[str, Any], operation_target: str | None, ip_version: IpVersion, updating: bool
    ) -> tuple[list[dict[str, str]], dict[str, Any] | None, dict[str, Any], str | None]:
        checks: list[dict[str, str]] = []
        cfg, _ = await self._config(t)
        root = self._daemon_root(cfg, ip_version)
        sid = res.get("subnet-id", 0)
        ident = self._identifier(res)
        if not ident:
            checks.append(_check("error", f"reservation needs one identifier: {', '.join(IDENTIFIER_TYPES)}"))
        has_db = bool(root.get("hosts-database") or root.get("hosts-databases"))
        target = operation_target
        if not has_db and target in (None, "default", "database"):
            checks.append(
                _check("error", "no hosts database is configured; Kea writes to the database by default. Use operation_target='memory'.")
            )
        sub = None
        if sid:
            sub = next((s for s in self._all_subnets(root, ip_version) if s.get("id") == sid), None)
            if sub is None:
                checks.append(_check("error", f"subnet-id {sid} does not exist"))
        addrs = [res["ip-address"]] if res.get("ip-address") else list(res.get("ip-addresses", []))
        for ip in addrs:
            if sub is not None and not ip_in_prefix(ip, str(sub.get("subnet"))):
                checks.append(_check("error", f"{ip} is not inside subnet {sub.get('subnet')}"))
            elif sub is not None and ip_in_pools(ip, sub.get("pools", [])):
                checks.append(_check("warning", f"{ip} is inside a dynamic pool (allowed, but out-of-pool reservations are safer)"))
            by_addr = await self.c.send("reservation-get-by-address", {"ip-address": ip, "subnet-id": sid}, server=t)
            if by_addr.ok and isinstance(by_addr.arguments, dict):
                for h in by_addr.arguments.get("hosts", []):
                    if ident and normalize_mac(str(h.get(ident[0], ""))) == normalize_mac(ident[1]):
                        continue
                    if root.get("ip-reservations-unique", True):
                        checks.append(_check("error", f"{ip} is already reserved in subnet {sid} for another client"))
            lease = await self.c.send(f"lease{ip_version}-get", {"ip-address": ip}, server=t)
            if lease.ok and isinstance(lease.arguments, dict) and ident:
                holder = lease.arguments.get(ident[0])
                if holder and normalize_mac(str(holder)) != normalize_mac(ident[1]):
                    checks.append(_check("warning", f"{ip} is currently leased to another client ({holder})"))
        before = None
        if ident:
            cur = await self.c.send("reservation-get", {"subnet-id": sid, "identifier-type": ident[0], "identifier": ident[1]}, server=t)
            if cur.ok and isinstance(cur.arguments, dict) and cur.arguments:
                before = cur.arguments
        if updating and before is None and ident:
            checks.append(_check("error", "no existing reservation for this identifier in this subnet"))
        if not updating and before is not None:
            checks.append(_check("error", "a reservation for this identifier already exists in this subnet; use update"))
        return checks, before, cfg, target

    async def _simulate_reservation(
        self, t: KeaServer, cfg: dict[str, Any], res: dict[str, Any], ip_version: IpVersion, remove_ident: tuple[str, str] | None
    ) -> dict[str, Any]:
        """Apply the reservation to a copy of the running config and let Kea validate it."""
        new = copy.deepcopy(cfg)
        root = self._daemon_root(new, ip_version)
        sid = res.get("subnet-id", 0)
        body = {k: v for k, v in res.items() if k != "subnet-id"}
        if sid:
            target = next((s for s in self._all_subnets_ref(root, ip_version) if s.get("id") == sid), None)
            if target is None:
                return {"performed": False, "reason": "subnet not in configuration"}
            lst = target.setdefault("reservations", [])
        else:
            lst = root.setdefault("reservations", [])
        if remove_ident:
            lst[:] = [h for h in lst if normalize_mac(str(h.get(remove_ident[0], ""))) != normalize_mac(remove_ident[1])]
        if body:
            lst.append(body)
        test = await self._config_test(t, new)
        return {"performed": True, **test}

    @staticmethod
    def _all_subnets_ref(root: dict[str, Any], v: IpVersion) -> list[dict[str, Any]]:
        key = f"subnet{v}"
        subs = list(root.get(key, []))
        for net in root.get("shared-networks", []):
            subs.extend(net.get(key, []))
        return subs

    async def reservation_add(
        self, reservation: dict[str, Any], operation_target: str | None, ip_version: IpVersion, dry_run: bool, server: str | None
    ) -> dict[str, Any]:
        t = self._server(server)
        res = dict(reservation)
        res.setdefault("subnet-id", 0)
        checks, before, cfg, target = await self._reservation_checks(t, res, operation_target, ip_version, updating=False)
        sim = None
        if target in ("memory", "all"):
            sim = await self._simulate_reservation(t, cfg, res, ip_version, None)
            if sim.get("performed") and not sim.get("ok"):
                checks.append(_check("error", f"config-test rejected the change: {sim.get('text')}"))
        args: dict[str, Any] = {"reservation": res}
        if operation_target:
            args["operation-target"] = operation_target
        return await self._finish(t, "reservation-add", args, checks, dry_run, before=before, config_test=sim)

    async def reservation_update(
        self, reservation: dict[str, Any], operation_target: str | None, ip_version: IpVersion, dry_run: bool, server: str | None
    ) -> dict[str, Any]:
        t = self._server(server)
        res = dict(reservation)
        res.setdefault("subnet-id", 0)
        checks, before, cfg, target = await self._reservation_checks(t, res, operation_target, ip_version, updating=True)
        sim = None
        ident = self._identifier(res)
        if target in ("memory", "all") and ident:
            sim = await self._simulate_reservation(t, cfg, res, ip_version, ident)
            if sim.get("performed") and not sim.get("ok"):
                checks.append(_check("error", f"config-test rejected the change: {sim.get('text')}"))
        args: dict[str, Any] = {"reservation": res}
        if operation_target:
            args["operation-target"] = operation_target
        diff = json_diff({k: v for k, v in (before or {}).items()}, res) if before else None
        return await self._finish(t, "reservation-update", args, checks, dry_run, before=before, diff=diff, config_test=sim)

    async def reservation_delete(
        self,
        subnet_id: int,
        ip_address: str | None,
        identifier_type: str | None,
        identifier: str | None,
        operation_target: str | None,
        dry_run: bool,
        server: str | None,
    ) -> dict[str, Any]:
        t = self._server(server)
        args: dict[str, Any] = {"subnet-id": subnet_id}
        if ip_address:
            args["ip-address"] = ip_address
        elif identifier_type and identifier:
            args.update({"identifier-type": identifier_type, "identifier": identifier})
        else:
            raise OperationError("give ip_address, or identifier_type + identifier")
        cur = await self.c.send(
            "reservation-get", dict(args) | ({"operation-target": operation_target} if operation_target else {}), server=t
        )
        checks = []
        found = cur.ok and isinstance(cur.arguments, dict) and bool(cur.arguments)
        if not found:
            checks.append(_check("error", f"reservation not found ({cur.text})"))
        cfg, _ = await self._config(t)
        root = cfg.get("Dhcp4") or cfg.get("Dhcp6") or {}
        if not (root.get("hosts-database") or root.get("hosts-databases")) and operation_target in (None, "default", "database"):
            checks.append(_check("error", "no hosts database is configured; use operation_target='memory'"))
        if operation_target:
            args["operation-target"] = operation_target
        return await self._finish(t, "reservation-del", args, checks, dry_run, before=cur.arguments if found else None)

    # ------------------------------------------------------------------ subnet writes
    async def subnet_change(
        self,
        action: Literal["add", "update", "delete", "delta-add", "delta-del"],
        subnet: dict[str, Any] | None,
        subnet_id: int | None,
        ip_version: IpVersion,
        dry_run: bool,
        server: str | None,
    ) -> dict[str, Any]:
        t = self._server(server)
        cfg, _ = await self._config(t)
        root = self._daemon_root(cfg, ip_version)
        subs = self._all_subnets(root, ip_version)
        key = f"subnet{ip_version}"
        checks: list[dict[str, str]] = []
        before = None
        if action == "delete":
            sid = subnet_id if subnet_id is not None else (subnet or {}).get("id")
            if sid is None:
                raise OperationError("delete needs subnet_id")
            before = next((s for s in subs if s.get("id") == sid), None)
            if before is None:
                checks.append(_check("error", f"subnet id {sid} does not exist"))
            else:
                leases = await self.c.send(f"lease{ip_version}-get-all", {"subnets": [sid]}, server=t)
                n = len((leases.arguments or {}).get("leases", [])) if leases.ok else 0
                if n:
                    checks.append(_check("warning", f"{n} lease(s) exist in this subnet; Kea keeps them, but they become orphaned"))
                if before.get("reservations"):
                    checks.append(_check("warning", f"{len(before['reservations'])} reservation(s) are defined in this subnet"))
            args: dict[str, Any] = {"id": sid}
        else:
            if not subnet or "id" not in subnet:
                raise OperationError("subnet definition with 'id' is required")
            sid = subnet["id"]
            before = next((s for s in subs if s.get("id") == sid), None)
            if action == "add":
                if before is not None:
                    checks.append(_check("error", f"subnet id {sid} already exists"))
                if "subnet" not in subnet:
                    checks.append(_check("error", "new subnet needs 'subnet' (prefix)"))
                else:
                    others = [s.get("subnet") for s in subs if s.get("id") != sid]
                    hits = overlapping(subnet["subnet"], [o for o in others if o])
                    if hits:
                        checks.append(_check("error", f"prefix overlaps existing subnet(s): {', '.join(hits)}"))
            else:
                if before is None:
                    checks.append(_check("error", f"subnet id {sid} does not exist"))
                elif subnet.get("subnet") and subnet["subnet"] != before.get("subnet"):
                    checks.append(_check("error", "the prefix of an existing subnet must not be changed"))
            if "reservations" in subnet:
                checks.append(_check("error", "reservations cannot be set through subnet commands; use the reservation tools"))
            prefix = subnet.get("subnet") or (before or {}).get("subnet")
            for p in subnet.get("pools", []) if action != "delta-del" else []:
                pool = str(p.get("pool", ""))
                try:
                    lo, hi = parse_pool(pool)
                    if prefix and not (ip_in_prefix(str(lo), prefix) and ip_in_prefix(str(hi), prefix)):
                        checks.append(_check("error", f"pool {pool} is outside {prefix}"))
                except ValueError:
                    checks.append(_check("error", f"cannot parse pool {pool!r}"))
            args = {key: [subnet]}
        cmd = f"subnet{ip_version}-{'del' if action == 'delete' else action}"
        sim = None
        if action in ("add", "update", "delete") and not [c for c in checks if c["level"] == "error"]:
            new = copy.deepcopy(cfg)
            nroot = self._daemon_root(new, ip_version)
            if action == "add":
                nroot.setdefault(key, []).append(subnet)
            else:
                for container in [nroot] + list(nroot.get("shared-networks", [])):
                    lst = container.get(key, [])
                    for i, s in enumerate(lst):
                        if s.get("id") == sid:
                            if action == "delete":
                                del lst[i]
                            else:
                                merged = dict(subnet)
                                if s.get("reservations"):
                                    merged["reservations"] = s["reservations"]
                                lst[i] = merged
                            break
            sim = {"performed": True, **(await self._config_test(t, new))}
            if not sim["ok"]:
                checks.append(_check("error", f"config-test rejected the change: {sim['text']}"))
        elif action.startswith("delta") and before is not None and not [c for c in checks if c["level"] == "error"]:
            new = copy.deepcopy(cfg)
            nroot = self._daemon_root(new, ip_version)
            for container in [nroot] + list(nroot.get("shared-networks", [])):
                lst = container.get(key, [])
                for i, s in enumerate(lst):
                    if s.get("id") == sid:
                        lst[i] = apply_delta(s, subnet, remove=(action == "delta-del"))
            sim = {"performed": True, **(await self._config_test(t, new))}
            if not sim["ok"]:
                checks.append(_check("error", f"config-test rejected the change: {sim['text']}"))
        if action == "update":
            checks.append(
                _check(
                    "warning",
                    "update replaces the whole subnet: fields not given fall back to inherited or default values. "
                    "Use delta-add to change single fields.",
                )
            )
        diff = json_diff(before, subnet) if (before and subnet and action == "update") else None
        return await self._finish(t, cmd, args, checks, dry_run, before=redact(before) if before else None, diff=diff, config_test=sim)

    # ------------------------------------------------------------------ class writes
    async def class_change(
        self,
        action: Literal["add", "update", "delete"],
        client_class: dict[str, Any] | None,
        name: str | None,
        ip_version: IpVersion,
        dry_run: bool,
        server: str | None,
    ) -> dict[str, Any]:
        t = self._server(server)
        cfg, _ = await self._config(t)
        root = self._daemon_root(cfg, ip_version)
        classes = list(root.get("client-classes", []))
        cname = name or (client_class or {}).get("name")
        if not cname:
            raise OperationError("class name is required")
        before = next((c for c in classes if c.get("name") == cname), None)
        checks: list[dict[str, str]] = []
        if action == "add" and before is not None:
            checks.append(_check("error", f"class {cname!r} already exists"))
        if action in ("update", "delete") and before is None:
            checks.append(_check("error", f"class {cname!r} does not exist"))
        if action != "delete" and not client_class:
            raise OperationError("client_class definition is required")
        new = copy.deepcopy(cfg)
        nroot = self._daemon_root(new, ip_version)
        lst = nroot.setdefault("client-classes", [])
        if action == "add":
            lst.append(client_class)
            args: dict[str, Any] = {"client-classes": [client_class]}
        elif action == "update":
            lst[:] = [client_class if c.get("name") == cname else c for c in lst]
            args = {"client-classes": [client_class]}
        else:
            lst[:] = [c for c in lst if c.get("name") != cname]
            args = {"name": cname}
        sim = None
        if not [c for c in checks if c["level"] == "error"]:
            sim = {"performed": True, **(await self._config_test(t, new))}
            if not sim["ok"]:
                checks.append(_check("error", f"config-test rejected the change: {sim['text']}"))
        cmd = f"class-{'del' if action == 'delete' else action}"
        diff = json_diff(before, client_class) if (before and client_class) else None
        return await self._finish(t, cmd, args, checks, dry_run, before=before, diff=diff, config_test=sim)

    # ------------------------------------------------------------------ whole-config writes
    PROTECTED_KEYS = ("control-socket", "control-sockets")

    async def config_change(
        self, patch: dict[str, Any], ip_version: IpVersion, expected_hash: str | None, dry_run: bool, server: str | None
    ) -> dict[str, Any]:
        t = self._server(server)
        cfg, h = await self._config(t)
        key = _root_key(ip_version)
        root = self._daemon_root(cfg, ip_version)
        if key in patch and len(patch) == 1:
            patch = patch[key]
        checks: list[dict[str, str]] = []
        for k in self.PROTECTED_KEYS:
            if k in patch:
                checks.append(_check("error", f"changing '{k}' could cut this MCP server off from Kea; refused"))
        if "hooks-libraries" in patch:
            checks.append(_check("warning", "hooks-libraries is a list and is replaced as a whole"))
        if expected_hash and h and expected_hash != h:
            checks.append(_check("error", "configuration changed since the dry run (hash mismatch); run the dry run again"))
        new_root = merge_patch(root, patch)
        new_cfg = dict(cfg)
        new_cfg[key] = new_root
        diff = json_diff(root, new_root)
        if not diff:
            checks.append(_check("error", "the patch changes nothing"))
        sim = None
        if not [c for c in checks if c["level"] == "error"]:
            sim = {"performed": True, **(await self._config_test(t, new_cfg))}
            if not sim["ok"]:
                checks.append(_check("error", f"config-test rejected the change: {sim['text']}"))
        plan = self._plan(
            t,
            "config-set",
            {key: "<running configuration with the diff applied>"},
            checks,
            dry_run,
            current_hash=h,
            diff=redact(diff),
            config_test=sim,
            note="config-set changes the running configuration only; it is lost on restart unless config-write is run "
            "(config-write is blocked by default).",
        )
        if dry_run or not plan["checks_passed"]:
            return await self._execute(plan, t, "config-set", new_cfg)
        # Re-check right before applying: nobody else may have changed it meanwhile.
        _, h_now = await self._config(t)
        if h and h_now != h:
            plan["checks"].append(_check("error", "configuration changed during the operation; nothing was sent"))
            plan["checks_passed"] = False
            plan["executed"] = False
            return plan
        snap = Snapshot(id=uuid.uuid4().hex[:12], server=t.name, created=time.time(), config=copy.deepcopy(cfg), hash_before=h)
        result = await self._execute(plan, t, "config-set", new_cfg)
        if result.get("executed") and result["response"]["result"] == 0:
            hr = await self.c.send("config-hash-get", server=t)
            snap.hash_after = (hr.arguments or {}).get("hash") if hr.ok else None
            self._snapshots[snap.id] = snap
            result["rollback_snapshot"] = snap.id
            result["rollback_hint"] = "Use the config rollback tool with this snapshot id to restore the previous configuration."
        return result

    def snapshots(self) -> dict[str, Any]:
        return {
            "snapshots": [
                {"id": s.id, "server": s.server, "created": s.created, "hash_before": s.hash_before, "hash_after": s.hash_after}
                for s in self._snapshots.values()
            ],
            "note": "Snapshots live in this process's memory only and are lost when the MCP server stops.",
        }

    async def config_rollback(self, snapshot_id: str, dry_run: bool) -> dict[str, Any]:
        snap = self._snapshots.get(snapshot_id)
        if not snap:
            raise OperationError(f"unknown snapshot {snapshot_id!r}")
        t = self._server(snap.server)
        _, h_now = await self._config(t)
        checks: list[dict[str, str]] = []
        if snap.hash_after and h_now != snap.hash_after:
            checks.append(
                _check("error", "the configuration changed again after this snapshot was taken; rollback would discard those changes")
            )
        sim = {"performed": True, **(await self._config_test(t, snap.config))}
        if not sim["ok"]:
            checks.append(_check("error", f"config-test rejected the snapshot: {sim['text']}"))
        plan = self._plan(
            t, "config-set", {"snapshot": snapshot_id}, checks, dry_run, current_hash=h_now, restores_hash=snap.hash_before, config_test=sim
        )
        return await self._execute(plan, t, "config-set", snap.config)

    # ------------------------------------------------------------------ generic
    async def raw_command(self, command: str, arguments: dict[str, Any] | None, dry_run: bool, server: str | None) -> dict[str, Any]:
        t = self._server(server)
        if is_read_only(command):
            r = await self.c.send(command, arguments, server=t)
            d = r.as_dict()
            if command == "config-get":
                d = redact(d)
            return d
        checks = [_check("warning", "generic command: no command-specific pre-checks ran")]
        return await self._finish(t, command, arguments, checks, dry_run)
