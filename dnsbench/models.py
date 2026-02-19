from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class IPFamily(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"


class Transport(str, Enum):
    UDP = "udp"
    TCP = "tcp"
    DOT = "dot"
    DOH = "doh"


@dataclass(frozen=True)
class Resolver:
    name: str
    address: str
    family: IPFamily
    notes: str = ""
    dot_name: str = ""
    doh_url: str = ""


@dataclass(frozen=True)
class Endpoint:
    resolver: Resolver
    transport: Transport

    @property
    def id(self) -> str:
        return (
            f"{self.resolver.name}|{self.resolver.address}|"
            f"{self.resolver.family.value}|{self.transport.value}"
        )


@dataclass(frozen=True)
class TestCase:
    id: str
    domain: str
    rtype: str
    category: str
    expect_rcode: str | None = None
    want_dnssec: bool = False


@dataclass(frozen=True)
class QueryTask:
    endpoint: Endpoint
    case: TestCase
    round_no: int
    token: str


@dataclass(frozen=True)
class QueryOutcome:
    endpoint: Endpoint
    case: TestCase
    round_no: int
    domain_queried: str
    success: bool
    latency_ms: float | None
    rcode: str
    timeout: bool
    answer_hash: str
    answer_records: int
    dnssec_ok: bool
    edns_ok: bool
    tcp_fallback: bool = False
    error: str = ""


@dataclass
class BenchmarkConfig:
    rounds: int
    timeout: float
    concurrency: int


@dataclass
class ResolverStats:
    endpoint: Endpoint
    total_queries: int
    successful_queries: int
    timeout_queries: int
    success_rate: float
    timeout_rate: float
    p50_ms: float
    p95_ms: float
    mean_ms: float
    stddev_ms: float
    jitter_ms: float
    jitter_ratio: float
    min_ms: float
    max_ms: float
    cache_warm_gain_ms: float
    cache_warm_gain_pct: float
    tcp_fallback_rate: float
    nxdomain_accuracy: float
    consistency: float
    dnssec_support: float
    edns_support: float
    stability_score: float
    score: float
