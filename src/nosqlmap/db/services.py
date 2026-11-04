"""Lightweight unauthenticated exposure checks for Redis, Elasticsearch and Memcached."""

from __future__ import annotations

import socket
from typing import Any

import httpx

from nosqlmap import output

DEFAULT_PORTS = {"redis": 6379, "elastic": 9200, "memcached": 11211}


def _recv(host: str, port: int, payload: bytes, timeout: float, maxbytes: int = 65536) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks, total = [], 0
        try:
            while total < maxbytes:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if len(data) < 4096:
                    break
        except socket.timeout:
            pass
    return b"".join(chunks)


def check_redis(host: str, port: int = 6379, timeout: float = 5.0) -> dict[str, Any]:
    """Send ``INFO`` on a raw socket. Unprotected Redis answers without auth."""
    result: dict[str, Any] = {"service": "redis", "host": host, "port": port,
                              "status": "unreachable", "open": False}
    try:
        raw = _recv(host, port, b"*1\r\n$4\r\nINFO\r\n", timeout).decode("utf-8", "replace")
    except OSError as exc:
        result["detail"] = str(exc)
        return result
    result["open"] = True
    if raw.startswith("-NOAUTH") or "NOAUTH Authentication required" in raw:
        result["status"] = "auth_required"
        return result
    if raw.startswith("-DENIED") or "protected-mode" in raw:
        result["status"] = "protected"
        result["detail"] = raw.strip().split("\r\n")[0]
        return result
    if raw.startswith("$") or "redis_version" in raw:
        result["status"] = "open"
        info = {}
        for line in raw.splitlines():
            if ":" in line and not line.startswith(("#", "$", "-")):
                k, _, v = line.partition(":")
                info[k] = v
        result["version"] = info.get("redis_version")
        result["mode"] = info.get("redis_mode")
        result["os"] = info.get("os")
        result["role"] = info.get("role")
    else:
        result["status"] = "error"
        result["detail"] = raw[:200]
    return result


def check_elasticsearch(host: str, port: int = 9200, scheme: str = "http",
                        timeout: float = 5.0, verify: bool = False) -> dict[str, Any]:
    """``GET /`` for version, then ``/_cat/indices`` for exposed indices."""
    result: dict[str, Any] = {"service": "elasticsearch", "host": host, "port": port,
                              "status": "unreachable", "open": False}
    base = f"{scheme}://{host}:{port}"
    try:
        with httpx.Client(timeout=timeout, verify=verify,
                          headers={"User-Agent": "nosqlmap"}) as client:
            root = client.get(f"{base}/")
            result["open"] = True
            if root.status_code in (401, 403):
                result["status"] = "auth_required"
                return result
            if root.status_code != 200:
                result["status"] = "error"
                result["detail"] = f"HTTP {root.status_code}"
                return result
            body = root.json()
            ver = (body.get("version") or {})
            if not (ver or body.get("tagline") or body.get("cluster_name")):
                result["status"] = "error"
                result["detail"] = "not elasticsearch"
                return result
            result["status"] = "open"
            result["version"] = ver.get("number")
            result["lucene"] = ver.get("lucene_version")
            result["cluster"] = body.get("cluster_name")
            idx = client.get(f"{base}/_cat/indices?format=json&bytes=b")
            if idx.status_code == 200:
                try:
                    result["indices"] = [
                        {"index": i.get("index"), "docs": i.get("docs.count"), "size": i.get("store.size")}
                        for i in idx.json() if not str(i.get("index", "")).startswith(".")
                    ]
                except ValueError:
                    result["indices"] = []
    except httpx.HTTPError as exc:
        result["detail"] = str(exc)
    except ValueError:
        result["status"] = "error"
        result["detail"] = "non-JSON response"
    return result


def check_memcached(host: str, port: int = 11211, timeout: float = 5.0) -> dict[str, Any]:
    """Send ``stats`` (ASCII protocol). Open memcached replies with STAT lines."""
    result: dict[str, Any] = {"service": "memcached", "host": host, "port": port,
                              "status": "unreachable", "open": False}
    try:
        raw = _recv(host, port, b"stats\r\n", timeout).decode("utf-8", "replace")
    except OSError as exc:
        result["detail"] = str(exc)
        return result
    result["open"] = True
    if "STAT " not in raw:
        result["status"] = "error"
        result["detail"] = raw[:200] or "no STAT lines"
        return result
    result["status"] = "open"
    stats = {}
    for line in raw.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[0] == "STAT":
            stats[parts[1]] = parts[2]
    result["version"] = stats.get("version")
    result["curr_items"] = stats.get("curr_items")
    result["total_items"] = stats.get("total_items")
    result["bytes"] = stats.get("bytes")
    return result


CHECKS = {"redis": check_redis, "elastic": check_elasticsearch, "memcached": check_memcached}


def check(service: str, host: str, port: int | None = None, timeout: float = 5.0,
          **kwargs: Any) -> dict[str, Any]:
    """Dispatch to the right service check. ``service`` is redis/elastic/memcached."""
    if service not in CHECKS:
        raise ValueError(f"unknown service {service!r}")
    port = port or DEFAULT_PORTS[service]
    return CHECKS[service](host, port, timeout=timeout, **kwargs)


def run(service: str, host: str, port: int | None = None, timeout: float = 5.0,
        **kwargs: Any) -> dict[str, Any]:
    result = check(service, host, port, timeout, **kwargs)
    status = result["status"]
    label = f"{result['service']} {result.get('version') or ''}".strip()
    if status == "open":
        output.success(f"{host}:{result['port']} {label} OPEN with no authentication")
    elif status in ("auth_required", "protected"):
        output.info(f"{host}:{result['port']} {label} reachable but {status}")
    elif status == "unreachable":
        output.debug(f"{host}:{result['port']} {service} unreachable: {result.get('detail')}")
    else:
        output.warn(f"{host}:{result['port']} {service}: {result.get('detail')}")
    return result


__all__ = ["check", "run", "check_redis", "check_elasticsearch", "check_memcached", "DEFAULT_PORTS"]
