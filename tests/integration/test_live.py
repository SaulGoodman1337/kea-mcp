"""Integration tests against a real, disposable Kea DHCPv4 server.

Run only against a test instance: these tests DO write (leases, reservations,
subnets, classes, config-set) and roll their changes back afterwards.

    KEA_TEST_URL=http://127.0.0.1:8000 KEA_TEST_USERNAME=... KEA_TEST_PASSWORD=... pytest -m integration

tests/integration/kea-dhcp4.json is a matching server configuration.
"""

import os

import pytest

from kea_mcp.config import load_settings
from kea_mcp.server import build_server

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not os.environ.get("KEA_TEST_URL"), reason="KEA_TEST_URL not set"),
]


def server(write: bool):
    env = {
        "KEA_URL": "test=" + os.environ.get("KEA_TEST_URL", ""),
        "KEA_USERNAME": os.environ.get("KEA_TEST_USERNAME", ""),
        "KEA_PASSWORD": os.environ.get("KEA_TEST_PASSWORD", ""),
        "KEA_ALLOW_WRITE": "true" if write else "false",
    }
    return build_server(load_settings(env))


async def call(m, tool, **args):
    return (await m.call_tool(tool, args)).structured_content


async def config_hash(m):
    return (await call(m, "kea_config_get", path="Dhcp4/valid-lifetime"))["hash"]


async def test_reads():
    m = server(False)
    st = await call(m, "kea_status")
    assert st["servers"][0]["version"].startswith(("2.", "3."))
    cmds = (await call(m, "kea_list_commands"))["arguments"]
    for needed in ("lease4-get", "reservation-get", "subnet4-list", "class-list"):
        assert needed in cmds
    assert [s["id"] for s in (await call(m, "kea_subnet_list"))["arguments"]["subnets"]] == [1, 2]
    assert "password" in str(await call(m, "kea_config_get")) and "test-only-password" not in str(await call(m, "kea_config_get"))
    assert (await call(m, "kea_reservation_search", hostname="fixed-host"))["arguments"]["hosts"][0]["ip-address"] == "192.0.2.10"
    util = await call(m, "kea_pool_utilization")
    assert {s["subnet-id"] for s in util["subnets"]} == {1, 2}


async def test_dry_runs_change_nothing():
    m = server(True)
    before = await config_hash(m)
    await call(m, "kea_lease_add", lease={"ip-address": "192.0.2.170", "hw-address": "02:00:00:00:01:70"})
    await call(
        m,
        "kea_reservation_add",
        reservation={"subnet-id": 1, "hw-address": "02:00:00:00:01:71", "ip-address": "192.0.2.71"},
        operation_target="memory",
    )
    await call(m, "kea_subnet_change", action="add", subnet={"id": 9, "subnet": "203.0.113.0/24"})
    await call(m, "kea_class_change", action="add", client_class={"name": "itest", "test": "member('ALL')"})
    plan = await call(m, "kea_config_change", patch={"valid-lifetime": 7200})
    assert plan["config_test"]["ok"]
    assert await config_hash(m) == before
    assert (await call(m, "kea_lease_get", ip_address="192.0.2.170"))["result"] == 3


async def test_config_test_catches_invalid_changes():
    m = server(True)
    r = await call(m, "kea_class_change", action="add", client_class={"name": "bad", "test": "not an expression"})
    assert not r["checks_passed"] and r["config_test"]["ok"] is False
    r = await call(
        m, "kea_subnet_change", action="add", subnet={"id": 9, "subnet": "203.0.113.0/24", "valid-lifetime": 10, "max-valid-lifetime": 5}
    )
    assert not r["checks_passed"]
    r = await call(
        m,
        "kea_reservation_add",
        reservation={"subnet-id": 1, "hw-address": "02:00:00:00:01:72", "ip-address": "192.0.2.10"},
        operation_target="memory",
    )
    assert not r["checks_passed"]


async def test_write_cycle_and_rollback():
    m = server(True)
    start = await config_hash(m)
    r = await call(
        m, "kea_lease_add", lease={"ip-address": "192.0.2.171", "hw-address": "02:00:00:00:01:71", "hostname": "it"}, dry_run=False
    )
    assert r["response"]["result"] == 0
    r = await call(m, "kea_lease_update", ip_address="192.0.2.171", changes={"hostname": "it2"}, dry_run=False)
    assert r["response"]["result"] == 0
    assert (await call(m, "kea_lease_get", ip_address="192.0.2.171"))["arguments"]["hostname"] == "it2"
    assert (await call(m, "kea_lease_delete", ip_address="192.0.2.171", dry_run=False))["response"]["result"] == 0

    res = {"subnet-id": 1, "hw-address": "02:00:00:00:01:73", "ip-address": "192.0.2.73", "hostname": "it-res"}
    assert (await call(m, "kea_reservation_add", reservation=res, operation_target="memory", dry_run=False))["response"]["result"] == 0
    assert (await call(m, "kea_reservation_delete", subnet_id=1, ip_address="192.0.2.73", operation_target="memory", dry_run=False))[
        "response"
    ]["result"] == 0

    sub = {"id": 9, "subnet": "203.0.113.0/24", "pools": [{"pool": "203.0.113.10-203.0.113.20"}]}
    assert (await call(m, "kea_subnet_change", action="add", subnet=sub, dry_run=False))["response"]["result"] == 0
    d = await call(
        m,
        "kea_subnet_change",
        action="delta-add",
        subnet={"id": 9, "subnet": "203.0.113.0/24", "option-data": [{"name": "routers", "data": "203.0.113.1"}]},
        dry_run=False,
    )
    assert d["config_test"]["ok"] and d["response"]["result"] == 0
    assert (await call(m, "kea_subnet_change", action="delete", subnet_id=9, dry_run=False))["response"]["result"] == 0

    dry = await call(m, "kea_config_change", patch={"valid-lifetime": 7200})
    done = await call(m, "kea_config_change", patch={"valid-lifetime": 7200}, expected_hash=dry["current_hash"], dry_run=False)
    assert done["response"]["result"] == 0
    assert (await call(m, "kea_config_get", path="Dhcp4/valid-lifetime"))["config"] == 7200
    back = await call(m, "kea_config_rollback", snapshot_id=done["rollback_snapshot"], dry_run=False)
    assert back["response"]["result"] == 0
    assert await config_hash(m) == start


async def test_policy_without_write_flag():
    m = server(False)
    r = await call(m, "kea_lease_add", lease={"ip-address": "192.0.2.172", "hw-address": "02:00:00:00:01:72"}, dry_run=False)
    assert r["executed"] is False
    r = await call(m, "kea_command", command="shutdown", dry_run=False)
    assert r["executed"] is False
