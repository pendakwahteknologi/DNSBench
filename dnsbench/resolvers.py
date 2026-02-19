from __future__ import annotations

import csv
import ipaddress
import json
from pathlib import Path

from dnsbench.models import Endpoint, IPFamily, Resolver, Transport


def detect_family(address: str) -> IPFamily:
    ip = ipaddress.ip_address(address)
    return IPFamily.IPV4 if ip.version == 4 else IPFamily.IPV6


def parse_transports(value: str) -> list[Transport]:
    items = [item.strip().lower() for item in value.split(",") if item.strip()]
    if not items:
        raise ValueError("At least one transport is required: udp, tcp, dot, or doh")

    out: list[Transport] = []
    for item in items:
        if item == "udp":
            out.append(Transport.UDP)
        elif item == "tcp":
            out.append(Transport.TCP)
        elif item == "dot":
            out.append(Transport.DOT)
        elif item == "doh":
            out.append(Transport.DOH)
        else:
            raise ValueError(f"Unsupported transport '{item}'. Use udp, tcp, dot, or doh.")

    seen: set[str] = set()
    unique: list[Transport] = []
    for item in out:
        if item.value in seen:
            continue
        seen.add(item.value)
        unique.append(item)
    return unique


def build_endpoints(resolvers: list[Resolver], transports: list[Transport]) -> list[Endpoint]:
    endpoints = []
    for resolver in resolvers:
        for transport in transports:
            if transport is Transport.DOT and not resolver.dot_name:
                continue
            if transport is Transport.DOH and not resolver.doh_url:
                continue
            endpoints.append(Endpoint(resolver=resolver, transport=transport))
    return endpoints


def deduplicate_resolvers(resolvers: list[Resolver]) -> list[Resolver]:
    seen: set[tuple[str, str]] = set()
    unique: list[Resolver] = []

    for resolver in resolvers:
        key = (resolver.address, resolver.family.value)
        if key in seen:
            continue
        seen.add(key)
        unique.append(resolver)

    return unique


def load_resolvers(path: Path) -> list[Resolver]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        return _load_json(path)
    if suffix == ".csv":
        return _load_csv(path)
    return _load_plain(path)


def _load_json(path: Path) -> list[Resolver]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("JSON resolver file must contain a list of objects")

    resolvers: list[Resolver] = []
    for idx, item in enumerate(payload, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"JSON item {idx} is not an object")
        name = str(item.get("name", "")).strip()
        address = str(item.get("address", "")).strip()
        family_raw = str(item.get("family", "")).strip().lower()
        notes = str(item.get("notes", "")).strip()
        if not name or not address:
            raise ValueError(f"JSON item {idx} missing name/address")
        family = _coerce_family(address, family_raw)
        resolvers.append(Resolver(name=name, address=address, family=family, notes=notes))

    return resolvers


def _load_csv(path: Path) -> list[Resolver]:
    resolvers: list[Resolver] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"name", "address"}
        if not reader.fieldnames or not required.issubset({h.strip().lower() for h in reader.fieldnames}):
            raise ValueError("CSV must include columns: name,address[,family,notes]")

        for idx, row in enumerate(reader, start=2):
            name = str(row.get("name", "")).strip()
            address = str(row.get("address", "")).strip()
            family_raw = str(row.get("family", "")).strip().lower()
            notes = str(row.get("notes", "")).strip()
            if not name or not address:
                raise ValueError(f"CSV line {idx} missing name/address")
            family = _coerce_family(address, family_raw)
            resolvers.append(Resolver(name=name, address=address, family=family, notes=notes))

    return resolvers


def _load_plain(path: Path) -> list[Resolver]:
    """
    Plain format (one resolver per line):
    name,address[,family[,notes]]
    """
    resolvers: list[Resolver] = []
    for idx, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 2:
            raise ValueError(f"Line {idx} must be: name,address[,family[,notes]]")

        name = parts[0]
        address = parts[1]
        family_raw = parts[2].lower() if len(parts) > 2 and parts[2] else ""
        notes = parts[3] if len(parts) > 3 else ""
        family = _coerce_family(address, family_raw)

        resolvers.append(Resolver(name=name, address=address, family=family, notes=notes))

    return resolvers


def _coerce_family(address: str, family_raw: str) -> IPFamily:
    if family_raw in {"ipv4", "v4", "4"}:
        return IPFamily.IPV4
    if family_raw in {"ipv6", "v6", "6"}:
        return IPFamily.IPV6

    return detect_family(address)


def write_template(path: Path) -> None:
    content = """name,address,family,notes
My ISP DNS v4,203.0.113.53,ipv4,Primary v4 resolver
My ISP DNS v6,2001:db8::53,ipv6,Primary v6 resolver
"""
    path.write_text(content, encoding="utf-8")
