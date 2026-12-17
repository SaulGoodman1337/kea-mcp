"""Helpers: secret redaction, JSON merge patch, JSON diff, address checks."""

from __future__ import annotations

import copy
import ipaddress
from typing import Any

REDACTED = "***redacted***"
_SECRET_KEYS = ("password", "secret", "passwd", "token", "private-key", "key-data")


def _is_secret_key(key: str) -> bool:
    k = key.lower()
    if k.endswith("-file") or k.endswith("_file"):
        return False  # a path, not the secret itself
    return any(s in k for s in _SECRET_KEYS)


def redact(obj: Any) -> Any:
    """Return a deep copy with secret values replaced (passwords, TSIG secrets, ...)."""
    if isinstance(obj, dict):
        return {k: (REDACTED if _is_secret_key(k) and v not in (None, "") else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def merge_patch(target: Any, patch: Any) -> Any:
    """RFC 7386 JSON Merge Patch. Returns a new object; ``None`` deletes a key.
    Lists are replaced as a whole."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    result = copy.deepcopy(target) if isinstance(target, dict) else {}
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = merge_patch(result.get(key), value)
    return result


def json_diff(before: Any, after: Any, path: str = "", limit: int = 200) -> list[dict[str, Any]]:
    """Small structural diff, good enough to show a human what a change does."""
    out: list[dict[str, Any]] = []

    def walk(a: Any, b: Any, p: str) -> None:
        if len(out) >= limit:
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(set(a) | set(b), key=str):
                sub = f"{p}/{k}"
                if k not in a:
                    out.append({"op": "add", "path": sub, "value": b[k]})
                elif k not in b:
                    out.append({"op": "remove", "path": sub, "old": a[k]})
                else:
                    walk(a[k], b[k], sub)
        elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
            for i, (x, y) in enumerate(zip(a, b, strict=True)):
                walk(x, y, f"{p}/{i}")
        elif a != b:
            out.append({"op": "replace", "path": p or "/", "old": a, "value": b})

    walk(before, after, path)
    return out


def ip_in_prefix(ip: str, prefix: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return False


def parse_pool(pool: str) -> tuple[ipaddress._BaseAddress, ipaddress._BaseAddress]:
    """Kea pools are either 'a-b' ranges or 'prefix/len'."""
    pool = pool.replace(" ", "")
    if "-" in pool:
        lo, hi = pool.split("-", 1)
        return ipaddress.ip_address(lo), ipaddress.ip_address(hi)
    net = ipaddress.ip_network(pool, strict=False)
    return net[0], net[-1]


def ip_in_pools(ip: str, pools: list[dict[str, Any]]) -> bool:
    addr = ipaddress.ip_address(ip)
    for p in pools or []:
        try:
            lo, hi = parse_pool(str(p.get("pool", "")))
        except ValueError:
            continue
        if lo <= addr <= hi:
            return True
    return False


def overlapping(prefix: str, others: list[str]) -> list[str]:
    net = ipaddress.ip_network(prefix, strict=False)
    hits = []
    for o in others:
        try:
            other = ipaddress.ip_network(o, strict=False)
        except ValueError:
            continue
        if other.version == net.version and net.overlaps(other):
            hits.append(o)
    return hits


def normalize_mac(mac: str) -> str:
    raw = "".join(ch for ch in mac.lower() if ch in "0123456789abcdef")
    return ":".join(raw[i : i + 2] for i in range(0, len(raw), 2))


def _same_option(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if b.get("name") is not None and a.get("name") == b.get("name"):
        return b.get("space") in (None, a.get("space"))
    if b.get("code") is not None and a.get("code") == b.get("code"):
        return b.get("space") in (None, a.get("space"))
    return False


def _merge_options(cur: list[dict[str, Any]], delta: list[dict[str, Any]], remove: bool) -> list[dict[str, Any]]:
    out = [dict(o) for o in cur]
    for d in delta:
        idx = next((i for i, o in enumerate(out) if _same_option(o, d)), None)
        if remove:
            if idx is not None:
                del out[idx]
        elif idx is None:
            out.append(dict(d))
        else:
            out[idx] = {**out[idx], **d}
    return out


def apply_delta(subnet: dict[str, Any], delta: dict[str, Any], remove: bool) -> dict[str, Any]:
    """Local model of subnet*-delta-add / subnet*-delta-del, used to let
    config-test validate the result. Keys: pools by 'pool', options by name or code (+space)."""
    out = copy.deepcopy(subnet)
    for k, v in delta.items():
        if k in ("id", "subnet"):
            continue
        if k == "option-data":
            out["option-data"] = _merge_options(out.get("option-data", []), v, remove)
        elif k in ("pools", "pd-pools"):
            pkey = "pool" if k == "pools" else "prefix"
            pools = [dict(p) for p in out.get(k, [])]
            for dp in v:
                idx = next(
                    (i for i, p in enumerate(pools) if str(p.get(pkey, "")).replace(" ", "") == str(dp.get(pkey, "")).replace(" ", "")),
                    None,
                )
                if remove:
                    if idx is None:
                        continue
                    if set(dp) - {pkey}:
                        # remove only the listed parts of the pool
                        if "option-data" in dp:
                            pools[idx]["option-data"] = _merge_options(pools[idx].get("option-data", []), dp["option-data"], True)
                        for pk in set(dp) - {pkey, "option-data"}:
                            pools[idx].pop(pk, None)
                    else:
                        del pools[idx]
                elif idx is None:
                    pools.append(dict(dp))
                else:
                    merged = {**pools[idx], **{kk: vv for kk, vv in dp.items() if kk != "option-data"}}
                    if "option-data" in dp:
                        merged["option-data"] = _merge_options(pools[idx].get("option-data", []), dp["option-data"], False)
                    pools[idx] = merged
            out[k] = pools
        elif remove:
            out.pop(k, None)
        else:
            out[k] = copy.deepcopy(v)
    return out
