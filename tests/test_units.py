import json

import httpx
import pytest

from kea_mcp.client import KeaClient, KeaTransportError, parse_response
from kea_mcp.config import ConfigError, load_settings, parse_servers
from kea_mcp.safety import WriteRefused, check_write_allowed
from kea_mcp.util import apply_delta, json_diff, merge_patch, redact


def test_parse_servers_forms():
    s = parse_servers("https://kea1.example.org:8000, standby=https://kea2.example.org:8000/")
    assert [x.name for x in s] == ["kea1.example.org", "standby"]
    assert s[1].url == "https://kea2.example.org:8000/"
    with pytest.raises(ConfigError):
        parse_servers("")
    with pytest.raises(ConfigError):
        parse_servers("kea.example.org:8000")
    with pytest.raises(ConfigError):
        parse_servers("a=http://x.example:1,a=http://y.example:1")


def test_settings_defaults_and_blocklist(tmp_path):
    pw = tmp_path / "pw"
    pw.write_text("from-file\n")
    s = load_settings(
        {"KEA_URL": "http://k.example:8000", "KEA_USERNAME": "u", "KEA_PASSWORD_FILE": str(pw), "KEA_UNBLOCK_COMMANDS": "config-write"}
    )
    assert s.password == "from-file"
    assert s.allow_write is False
    assert "shutdown" in s.blocked_commands and "config-write" not in s.blocked_commands
    assert "from-file" not in repr(s)
    with pytest.raises(ConfigError):
        load_settings({"KEA_URL": "http://k.example:8000", "KEA_PASSWORD": "x"})
    with pytest.raises(ConfigError):
        load_settings({"KEA_URL": "http://k.example:8000", "KEA_ALLOW_WRITE": "maybe"})


def test_safety_policy():
    blocked = frozenset({"shutdown"})
    check_write_allowed("lease4-get", allow_write=False, blocked=blocked)
    with pytest.raises(WriteRefused):
        check_write_allowed("lease4-add", allow_write=False, blocked=blocked)
    check_write_allowed("lease4-add", allow_write=True, blocked=blocked)
    with pytest.raises(WriteRefused):
        check_write_allowed("shutdown", allow_write=True, blocked=blocked)


def test_parse_response_list_and_map():
    r = parse_response("k", "status-get", [{"result": 0, "text": "", "arguments": {"pid": 1}}])
    assert r.ok and r.arguments == {"pid": 1}
    r = parse_response("k", "x", {"result": 401, "text": "Unauthorized"})
    assert r.result == 401
    with pytest.raises(KeaTransportError):
        parse_response("k", "x", [])
    with pytest.raises(KeaTransportError):
        parse_response("k", "x", {"foo": 1})


async def test_client_sends_service_only_when_configured_and_blocks_before_network():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(json.loads(req.content))
        return httpx.Response(200, json=[{"result": 0, "text": "ok"}])

    s = load_settings({"KEA_URL": "http://k.example:8000", "KEA_SERVICE": "dhcp4"})
    c = KeaClient(s, transport=httpx.MockTransport(handler))
    await c.send("status-get")
    assert seen[-1] == {"command": "status-get", "service": ["dhcp4"]}
    with pytest.raises(WriteRefused):
        await c.send("lease4-add", {"ip-address": "192.0.2.1"})
    with pytest.raises(WriteRefused):
        await c.send("shutdown")
    assert len(seen) == 1
    await c.aclose()


async def test_client_non_json_401():
    s = load_settings({"KEA_URL": "http://k.example:8000"})
    c = KeaClient(s, transport=httpx.MockTransport(lambda r: httpx.Response(401, text="nope")))
    r = await c.send("status-get")
    assert r.result == 401


def test_redact():
    cfg = {"a": {"password": "x", "password-file": "/etc/p", "secret": "y", "user": "u"}, "l": [{"basic-auth-password": "z"}]}
    out = redact(cfg)
    assert out["a"]["password"] != "x" and out["a"]["secret"] != "y"
    assert out["a"]["password-file"] == "/etc/p" and out["a"]["user"] == "u"
    assert out["l"][0]["basic-auth-password"] != "z"
    assert cfg["a"]["password"] == "x"  # input untouched


def test_merge_patch_and_diff():
    a = {"x": 1, "y": {"z": 2, "w": 3}, "l": [1, 2]}
    b = merge_patch(a, {"x": None, "y": {"z": 5}, "l": [9]})
    assert b == {"y": {"z": 5, "w": 3}, "l": [9]}
    ops = {(d["op"], d["path"]) for d in json_diff(a, b)}
    assert ("remove", "/x") in ops and ("replace", "/y/z") in ops and ("replace", "/l") in ops


def test_apply_delta():
    sub = {
        "id": 1,
        "subnet": "192.0.2.0/24",
        "valid-lifetime": 100,
        "option-data": [{"name": "routers", "data": "192.0.2.1"}],
        "pools": [{"pool": "192.0.2.10-192.0.2.20", "option-data": [{"code": 4, "data": "192.0.2.5"}]}],
    }
    added = apply_delta(
        sub,
        {
            "id": 1,
            "option-data": [{"name": "routers", "data": "192.0.2.254"}, {"name": "domain-name", "data": "example.org"}],
            "pools": [{"pool": "192.0.2.30-192.0.2.40"}],
        },
        remove=False,
    )
    assert [o["data"] for o in added["option-data"]] == ["192.0.2.254", "example.org"]
    assert len(added["pools"]) == 2
    removed = apply_delta(
        sub,
        {
            "id": 1,
            "valid-lifetime": 0,
            "option-data": [{"name": "routers"}],
            "pools": [{"pool": "192.0.2.10 - 192.0.2.20", "option-data": [{"code": 4}]}],
        },
        remove=True,
    )
    assert "valid-lifetime" not in removed and removed["option-data"] == []
    assert removed["pools"] == [{"pool": "192.0.2.10-192.0.2.20", "option-data": []}]


def test_tls_strict_flag():
    import ssl

    from kea_mcp.client import make_ssl_context

    strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
    default = make_ssl_context(load_settings({"KEA_URL": "https://k.example:8000"}))
    relaxed = make_ssl_context(load_settings({"KEA_URL": "https://k.example:8000", "KEA_TLS_STRICT": "false"}))
    assert relaxed.verify_mode == ssl.CERT_REQUIRED and relaxed.check_hostname
    if strict:
        assert not relaxed.verify_flags & strict
        assert (default.verify_flags & strict) == (ssl.create_default_context().verify_flags & strict)


def _auth_transport(expected_user: str, accepted: dict[str, str], seen: list[str]):
    """Mock Kea that accepts only accepted['pw'] and records every Authorization header."""
    import base64

    def _h(request: httpx.Request) -> httpx.Response:
        header = request.headers.get("Authorization", "")
        seen.append(header)
        good = "Basic " + base64.b64encode(f"{expected_user}:{accepted['pw']}".encode()).decode()
        if header != good:
            return httpx.Response(401, json={"result": 401, "text": "Unauthorized"})
        return httpx.Response(200, json=[{"result": 0, "text": "", "arguments": {"pid": 1}}])

    return httpx.MockTransport(_h)


async def test_password_file_rotation_without_restart(tmp_path):
    """The password file is rotated while the server runs: no restart needed."""
    pw = tmp_path / "pw"
    pw.write_text("old-pw\n")
    s = load_settings({"KEA_URL": "http://k.example:8000", "KEA_USERNAME": "u", "KEA_PASSWORD_FILE": str(pw)})
    accepted = {"pw": "old-pw"}
    seen: list[str] = []
    c = KeaClient(s, transport=_auth_transport("u", accepted, seen))
    assert (await c.send("status-get")).ok

    # Rotation on the Kea side: old password now gives 401 ...
    accepted["pw"] = "new-pw"
    assert (await c.send("status-get")).result == 401
    # ... until the file is rotated too; then the same client works again.
    pw.write_text("new-pw\n")
    assert (await c.send("status-get")).ok
    await c.aclose()


async def test_password_reread_and_single_retry_on_401(tmp_path):
    """File changed but the stat cache still matches (same size/mtime): a 401 forces a re-read and one retry."""
    import os

    pw = tmp_path / "pw"
    pw.write_text("old-pw\n")
    s = load_settings({"KEA_URL": "http://k.example:8000", "KEA_USERNAME": "u", "KEA_PASSWORD_FILE": str(pw)})
    accepted = {"pw": "old-pw"}
    seen: list[str] = []
    c = KeaClient(s, transport=_auth_transport("u", accepted, seen))
    assert (await c.send("status-get")).ok
    st = pw.stat()
    pw.write_text("new-pw\n")  # same length
    os.utime(pw, ns=(st.st_atime_ns, st.st_mtime_ns))  # same mtime: stat cache cannot notice
    accepted["pw"] = "new-pw"
    seen.clear()
    assert (await c.send("status-get")).ok
    assert len(seen) == 2  # first try with the cached old password, one retry with the new one

    # Still wrong after re-reading: exactly one request, no retry loop.
    accepted["pw"] = "something-else"
    seen.clear()
    assert (await c.send("status-get")).result == 401
    assert len(seen) == 1
    await c.aclose()


async def test_password_env_fallback_when_file_unreadable(tmp_path):
    pw = tmp_path / "pw"
    pw.write_text("file-pw\n")
    s = load_settings({"KEA_URL": "http://k.example:8000", "KEA_USERNAME": "u", "KEA_PASSWORD_FILE": str(pw), "KEA_PASSWORD": "env-pw"})
    assert s.password == "file-pw" and s.password_file == str(pw)
    assert "file-pw" not in repr(s) and "env-pw" not in repr(s)
    accepted = {"pw": "file-pw"}
    seen: list[str] = []
    c = KeaClient(s, transport=_auth_transport("u", accepted, seen))
    assert (await c.send("status-get")).ok
    pw.unlink()  # file gone: last good password from the file is kept
    assert (await c.send("status-get")).ok
    await c.aclose()

    # File missing from the start: the env password is used.
    s2 = load_settings({"KEA_URL": "http://k.example:8000", "KEA_USERNAME": "u", "KEA_PASSWORD_FILE": str(pw), "KEA_PASSWORD": "env-pw"})
    accepted["pw"] = "env-pw"
    c2 = KeaClient(s2, transport=_auth_transport("u", accepted, seen))
    assert (await c2.send("status-get")).ok
    await c2.aclose()
