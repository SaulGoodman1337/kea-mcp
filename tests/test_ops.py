"""Tool behaviour against the fake Kea: dry runs must never send a write."""

import pytest

from kea_mcp.config import load_settings
from kea_mcp.server import build_server

from .fakekea import FakeKea

WRITE_CMDS = {"lease4-add", "lease4-update", "lease4-del", "config-set", "reservation-add", "class-add", "subnet4-add"}


def make(fake: FakeKea, write: bool = False):
    env = {"KEA_URL": "primary=http://kea.example.org:8000,standby=http://kea2.example.org:8000"}
    if write:
        env["KEA_ALLOW_WRITE"] = "true"
    return build_server(load_settings(env), transport=fake.transport())


async def call(m, tool, **args):
    r = await m.call_tool(tool, args)
    return r.structured_content


@pytest.mark.parametrize("wrap", [True, False])
async def test_read_tools(wrap):
    fake = FakeKea(wrap_in_list=wrap)
    m = make(fake)
    st = await call(m, "kea_status", all_servers=True)
    assert [s["server"] for s in st["servers"]] == ["primary", "standby"]
    cfg = await call(m, "kea_config_get")
    assert "s3cret" not in str(cfg)
    util = await call(m, "kea_pool_utilization")
    assert util["subnets"][0]["utilization_percent"] == 25.0
    assert util["subnets"][0]["subnet"] == "192.0.2.0/24"
    stats = await call(m, "kea_statistics", contains="pkt4")
    assert stats["arguments"] == {"pkt4-received": 7}


async def test_dry_run_is_default_and_sends_nothing():
    fake = FakeKea()
    m = make(fake, write=True)
    plan = await call(m, "kea_lease_add", lease={"ip-address": "192.0.2.150", "hw-address": "aa:bb:cc:dd:ee:ff"})
    assert plan["dry_run"] is True and plan["would_execute"] is True
    plan = await call(m, "kea_config_change", patch={"valid-lifetime": 7200})
    assert plan["diff"] == [{"op": "add", "path": "/valid-lifetime", "value": 7200}]
    assert plan["config_test"]["ok"] is True
    assert not WRITE_CMDS & set(fake.commands())
    assert "config-test" in fake.commands()


async def test_write_disabled_refuses_execution():
    fake = FakeKea()
    m = make(fake, write=False)
    plan = await call(m, "kea_lease_add", lease={"ip-address": "192.0.2.150", "hw-address": "aa:bb:cc:dd:ee:ff"}, dry_run=False)
    assert plan["executed"] is False and "KEA_ALLOW_WRITE" in plan["message"]
    assert "lease4-add" not in fake.commands()


async def test_lease_add_update_delete_cycle():
    fake = FakeKea()
    m = make(fake, write=True)
    r = await call(m, "kea_lease_add", lease={"ip-address": "192.0.2.150", "hw-address": "aa:bb:cc:dd:ee:ff"}, dry_run=False)
    assert r["executed"] and r["response"]["result"] == 0
    dup = await call(m, "kea_lease_add", lease={"ip-address": "192.0.2.150", "hw-address": "aa:bb:cc:dd:ee:01"}, dry_run=False)
    assert dup["executed"] is False and not dup["checks_passed"]
    outside = await call(m, "kea_lease_add", lease={"ip-address": "203.0.113.77", "hw-address": "aa:bb:cc:dd:ee:01"})
    assert not outside["checks_passed"]
    upd = await call(m, "kea_lease_update", ip_address="192.0.2.150", changes={"hostname": "pc"}, dry_run=False)
    assert upd["request"]["arguments"]["hostname"] == "pc"
    assert upd["request"]["arguments"]["expire"] == 1000 + 3600  # expiry kept
    dele = await call(m, "kea_lease_delete", ip_address="192.0.2.150", dry_run=False)
    assert dele["executed"] and "192.0.2.150" not in fake.leases


async def test_reservation_conflicts_and_db_target():
    fake = FakeKea()
    m = make(fake, write=True)
    r = await call(m, "kea_reservation_add", reservation={"subnet-id": 1, "hw-address": "aa:aa:aa:aa:aa:aa", "ip-address": "192.0.2.20"})
    assert any("operation_target='memory'" in c["message"] for c in r["checks"])
    r = await call(
        m,
        "kea_reservation_add",
        reservation={"subnet-id": 1, "hw-address": "aa:aa:aa:aa:aa:aa", "ip-address": "192.0.2.10"},
        operation_target="memory",
    )
    assert any("already reserved" in c["message"] for c in r["checks"])
    r = await call(
        m,
        "kea_reservation_add",
        reservation={"subnet-id": 1, "hw-address": "aa:aa:aa:aa:aa:aa", "ip-address": "198.51.100.1"},
        operation_target="memory",
    )
    assert any("not inside subnet" in c["message"] for c in r["checks"])
    fake.reject_config_test = "simulated rejection"
    r = await call(
        m,
        "kea_reservation_add",
        reservation={"subnet-id": 1, "hw-address": "aa:aa:aa:aa:aa:aa", "ip-address": "192.0.2.20"},
        operation_target="memory",
        dry_run=False,
    )
    assert r["executed"] is False and "reservation-add" not in fake.commands()


async def test_config_change_guards_and_rollback():
    fake = FakeKea()
    m = make(fake, write=True)
    bad = await call(m, "kea_config_change", patch={"control-sockets": []})
    assert not bad["checks_passed"]
    dry = await call(m, "kea_config_change", patch={"valid-lifetime": 7200})
    stale = await call(m, "kea_config_change", patch={"valid-lifetime": 7200}, expected_hash="other", dry_run=False)
    assert stale["executed"] is False
    done = await call(m, "kea_config_change", patch={"valid-lifetime": 7200}, expected_hash=dry["current_hash"], dry_run=False)
    assert done["executed"] and fake.config["Dhcp4"]["valid-lifetime"] == 7200
    snap = done["rollback_snapshot"]
    back = await call(m, "kea_config_rollback", snapshot_id=snap, dry_run=False)
    assert back["executed"] and "valid-lifetime" not in fake.config["Dhcp4"]


async def test_generic_command_policy():
    fake = FakeKea()
    m = make(fake, write=True)
    r = await call(m, "kea_command", command="shutdown", dry_run=False)
    assert r["executed"] is False and "blocked" in r["message"]
    r = await call(m, "kea_command", command="status-get")
    assert r["result"] == 0
    assert "shutdown" not in fake.commands()


async def test_unsupported_command_is_detected():
    fake = FakeKea()
    fake.supported = {"config-get", "config-test", "lease4-get", "reservation-get", "reservation-get-by-address", "list-commands"}
    m = make(fake, write=True)
    r = await call(
        m,
        "kea_reservation_add",
        reservation={"subnet-id": 1, "hw-address": "aa:aa:aa:aa:aa:aa", "ip-address": "192.0.2.20"},
        operation_target="memory",
        dry_run=False,
    )
    assert r["executed"] is False
    assert any("does not support 'reservation-add'" in c["message"] for c in r["checks"])
