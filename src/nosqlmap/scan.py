"""Asyncio mass scan for exposed NoSQL services across CIDR ranges and host lists."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from pathlib import Path
from typing import Any

from nosqlmap import output
from nosqlmap.db import couch, mongo, services

# service -> (default port, unauth-check callable taking (host, port, timeout))
SERVICE_PORTS: dict[str, int] = {
    "mongo": 27017, "couch": 5984, "redis": 6379, "elastic": 9200, "memcached": 11211,
}


def expand_targets(targets: list[str]) -> list[str]:
    """Expand CIDRs/ranges/hostnames into a flat host list (stdlib ``ipaddress``)."""
    hosts: list[str] = []
    seen: set[str] = set()

    def add(h: str) -> None:
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)

    for item in targets:
        item = item.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            add(item)  # hostname or single IP that isn't CIDR
            continue
        if net.num_addresses == 1:
            add(str(net.network_address))
        elif net.prefixlen >= net.max_prefixlen - 1:
            for ip in net:
                add(str(ip))
        else:
            for ip in net.hosts():  # skip network/broadcast for IPv4
                add(str(ip))
    return hosts


def parse_services(specs: list[str] | None) -> dict[str, int]:
    """Parse ``["mongo", "couch:5985"]`` into ``{service: port}``; None means all defaults."""
    if not specs:
        return dict(SERVICE_PORTS)
    out: dict[str, int] = {}
    for spec in specs:
        name, _, port = spec.partition(":")
        if name not in SERVICE_PORTS:
            raise ValueError(f"unknown service {name!r}; choose from {list(SERVICE_PORTS)}")
        out[name] = int(port) if port else SERVICE_PORTS[name]
    return out


async def _tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


def _unauth_check(service: str, host: str, port: int, timeout: float) -> dict[str, Any]:
    """Blocking unauth check for one open port (run in a thread by the scanner)."""
    if service == "mongo":
        return mongo.check_access(host, port, timeout=timeout)
    if service == "couch":
        return couch.check_access(host, port, timeout=timeout)
    return services.check(service, host, port, timeout=timeout)


async def _scan_one(host: str, service: str, port: int, timeout: float,
                    sem: asyncio.Semaphore) -> dict[str, Any] | None:
    async with sem:
        if not await _tcp_open(host, port, timeout):
            return None
        output.debug(f"{host}:{port} ({service}) open, running unauth check")
        result = await asyncio.to_thread(_unauth_check, service, host, port, timeout)
        result.setdefault("host", host)
        result.setdefault("port", port)
        result["service"] = {"mongo": "mongodb", "couch": "couchdb"}.get(service, service)
        return result


async def scan_async(targets: list[str], services_spec: list[str] | None = None,
                     concurrency: int = 200, timeout: float = 3.0) -> list[dict[str, Any]]:
    hosts = expand_targets(targets)
    svc = parse_services(services_spec)
    output.info(f"scanning {len(hosts)} host(s) x {len(svc)} service(s) "
                f"({len(hosts) * len(svc)} probes, concurrency {concurrency})")
    sem = asyncio.Semaphore(concurrency)
    tasks = [asyncio.create_task(_scan_one(h, s, p, timeout, sem))
             for h in hosts for s, p in svc.items()]
    results = [r for r in await asyncio.gather(*tasks) if r is not None]
    results.sort(key=lambda r: (r["host"], r["port"]))
    return results


def _report(results: list[dict[str, Any]]) -> None:
    from rich.table import Table
    t = Table(title=f"Scan results ({len(results)} open services)")
    for col in ("Host", "Port", "Service", "Status", "Version"):
        t.add_column(col)
    for r in results:
        status = r.get("status", "?")
        colored = f"[bold red]{status}[/bold red]" if status == "open" else status
        t.add_row(r["host"], str(r["port"]), r["service"], colored, str(r.get("version") or ""))
    output.console.print(t)
    opened = [r for r in results if r.get("status") == "open"]
    if opened:
        output.success(f"{len(opened)} service(s) accessible with no authentication")


def run(targets: list[str], services_spec: list[str] | None = None,
        concurrency: int = 200, timeout: float = 3.0,
        json_out: str | None = None) -> list[dict[str, Any]]:
    """Scan ``targets`` (CIDRs/hosts) for the given services; return a list of result dicts."""
    if isinstance(targets, str):
        targets = [targets]
    results = asyncio.run(scan_async(targets, services_spec, concurrency, timeout))
    if results:
        _report(results)
    else:
        output.warn("no open services found")
    if json_out:
        Path(json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(json_out).write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
        output.info(f"results written to {json_out}")
    return results


__all__ = ["run", "scan_async", "expand_targets", "parse_services", "SERVICE_PORTS"]
