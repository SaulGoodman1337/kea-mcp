"""A tiny in-process stand-in for a Kea HTTP control socket (httpx.MockTransport)."""

from __future__ import annotations

import copy
import json
from typing import Any

import httpx

BASE_CONFIG: dict[str, Any] = {
    "Dhcp4": {
        "control-sockets": [
            {
                "socket-type": "http",
                "socket-port": 8000,
                "authentication": {"type": "basic", "clients": [{"user": "u", "password": "s3cret"}]},
            }
        ],
        "subnet4": [
            {
                "id": 1,
                "subnet": "192.0.2.0/24",
                "pools": [{"pool": "192.0.2.100-192.0.2.199"}],
                "reservations": [{"hw-address": "02:00:00:00:00:01", "ip-address": "192.0.2.10"}],
            }
        ],
        "client-classes": [{"name": "printers", "test": "member('ALL')"}],
    }
}


class FakeKea:
    def __init__(self, wrap_in_list: bool = True):
        self.config = copy.deepcopy(BASE_CONFIG)
        self.leases: dict[str, dict[str, Any]] = {}
        self.calls: list[dict[str, Any]] = []
        self.wrap = wrap_in_list
        self.reject_config_test: str | None = None
        self.supported: set[str] | None = None  # None: list-commands not answered

    # -- helpers
    def _ok(self, text: str = "", args: Any = None, result: int = 0) -> dict[str, Any]:
        d: dict[str, Any] = {"result": result, "text": text}
        if args is not None:
            d["arguments"] = args
        return d

    def handle(self, body: dict[str, Any]) -> dict[str, Any]:
        cmd = body["command"]
        a = body.get("arguments") or {}
        root = self.config["Dhcp4"]
        if cmd == "list-commands":
            return self._ok(args=sorted(self.supported)) if self.supported is not None else self._ok("unsupported", result=2)
        if cmd == "config-get":
            return self._ok(args={**copy.deepcopy(self.config), "hash": f"H{len(json.dumps(self.config))}"})
        if cmd == "config-hash-get":
            return self._ok(args={"hash": f"H{len(json.dumps(self.config))}"})
        if cmd == "config-test":
            if self.reject_config_test:
                return self._ok(self.reject_config_test, result=1)
            return self._ok("Configuration seems sane.")
        if cmd == "config-set":
            self.config = copy.deepcopy(a)
            return self._ok("Configuration successful.")
        if cmd == "status-get":
            return self._ok(args={"pid": 1, "uptime": 5})
        if cmd == "version-get":
            return self._ok("3.0.5", args={"extended": "3.0.5"})
        if cmd == "lease4-get":
            lease = self.leases.get(a.get("ip-address", ""))
            return self._ok("IPv4 lease found.", lease) if lease else self._ok("Lease not found.", result=3)
        if cmd == "lease4-add":
            self.leases[a["ip-address"]] = {**a, "cltt": 1000, "valid-lft": a.get("valid-lft", 3600), "subnet-id": a.get("subnet-id", 1)}
            return self._ok("Lease added.")
        if cmd == "lease4-update":
            self.leases[a["ip-address"]] = dict(a)
            return self._ok("IPv4 lease updated.")
        if cmd == "lease4-del":
            return self._ok("IPv4 lease deleted.") if self.leases.pop(a["ip-address"], None) else self._ok("not found", result=3)
        if cmd == "lease4-get-page":
            leases = sorted(self.leases.values(), key=lambda x: x["ip-address"])
            return self._ok(
                f"{len(leases)} found", {"leases": leases[: a["limit"]], "count": min(len(leases), a["limit"])}, 0 if leases else 3
            )
        if cmd == "reservation-get-by-address":
            hosts = [
                dict(h, **{"subnet-id": s["id"]})
                for s in root["subnet4"]
                for h in s.get("reservations", [])
                if h.get("ip-address") == a["ip-address"]
            ]
            return self._ok(f"{len(hosts)} found", {"hosts": hosts})
        if cmd == "reservation-get":
            for s in root["subnet4"]:
                for h in s.get("reservations", []):
                    if a.get("identifier") and h.get(a.get("identifier-type")) == a.get("identifier"):
                        return self._ok("Host found.", dict(h, **{"subnet-id": s["id"]}))
            return self._ok("Host not found.", result=3)
        if cmd == "subnet4-list":
            return self._ok("", {"subnets": [{"id": s["id"], "subnet": s["subnet"]} for s in root["subnet4"]]})
        if cmd == "statistic-get-all":
            return self._ok(
                "", {"subnet[1].total-addresses": [[100, "t"]], "subnet[1].assigned-addresses": [[25, "t"]], "pkt4-received": [[7, "t"]]}
            )
        return self._ok(f"'{cmd}' command not supported.", result=2)

    def transport(self) -> httpx.MockTransport:
        def _h(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            self.calls.append(body)
            out = self.handle(body)
            return httpx.Response(200, json=[out] if self.wrap else out)

        return httpx.MockTransport(_h)

    def commands(self) -> list[str]:
        return [c["command"] for c in self.calls]
