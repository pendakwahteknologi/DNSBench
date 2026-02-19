from __future__ import annotations

import statistics
from collections import defaultdict

from dnsbench.models import QueryOutcome, ResolverStats


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return float(values[0])

    ordered = sorted(values)
    idx = (len(ordered) - 1) * (p / 100.0)
    lower = int(idx)
    upper = min(lower + 1, len(ordered) - 1)
    weight = idx - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def _latency_score(p50_ms: float, p95_ms: float) -> tuple[float, float]:
    # Lower latency and tighter tail receive higher scores.
    p50_component = max(0.0, min(100.0, 100.0 - (p50_ms - 5.0) * 1.2))
    tail_delta = max(0.0, p95_ms - p50_ms)
    tail_component = max(0.0, min(100.0, 100.0 - tail_delta * 1.5))
    return p50_component, tail_component


def _cache_warm_gain(outcomes: list[QueryOutcome]) -> tuple[float, float]:
    first_round: list[float] = []
    later_rounds: list[float] = []
    for outcome in outcomes:
        if not outcome.success or outcome.latency_ms is None:
            continue
        if outcome.case.category == "nxdomain":
            continue
        if outcome.round_no == 1:
            first_round.append(float(outcome.latency_ms))
        elif outcome.round_no > 1:
            later_rounds.append(float(outcome.latency_ms))

    if not first_round or not later_rounds:
        return 0.0, 0.0

    first_mean = statistics.fmean(first_round)
    later_mean = statistics.fmean(later_rounds)
    gain_ms = first_mean - later_mean
    gain_pct = (gain_ms / first_mean) * 100.0 if first_mean > 0 else 0.0
    return gain_ms, gain_pct


def _stability_score(*, consistency: float, jitter_ratio: float, timeout_rate: float) -> float:
    consistency_component = consistency * 100.0
    jitter_component = max(0.0, min(100.0, 100.0 - (jitter_ratio * 130.0)))
    timeout_component = max(0.0, min(100.0, 100.0 - timeout_rate * 2.0))
    return (
        0.50 * consistency_component
        + 0.30 * jitter_component
        + 0.20 * timeout_component
    )


def _consistency(outcomes: list[QueryOutcome]) -> float:
    buckets: dict[str, set[str]] = defaultdict(set)

    for outcome in outcomes:
        if not outcome.success:
            continue
        if outcome.case.category == "nxdomain":
            continue
        if not outcome.answer_hash:
            continue
        buckets[outcome.case.id].add(outcome.answer_hash)

    if not buckets:
        return 0.0

    stable = sum(1 for hashes in buckets.values() if len(hashes) == 1)
    return stable / len(buckets)


def _score(
    *,
    success_rate: float,
    timeout_rate: float,
    p50_ms: float,
    p95_ms: float,
    cache_warm_gain_pct: float,
    nxdomain_accuracy: float,
    consistency: float,
    dnssec_support: float,
    edns_support: float,
    stability_score: float,
) -> float:
    latency_component, tail_component = _latency_score(p50_ms, p95_ms)
    cache_component = max(0.0, min(100.0, 50.0 + cache_warm_gain_pct * 2.0))

    raw = (
        0.34 * success_rate
        + 0.22 * latency_component
        + 0.08 * tail_component
        + 0.09 * nxdomain_accuracy
        + 0.09 * (consistency * 100.0)
        + 0.06 * stability_score
        + 0.05 * cache_component
        + 0.04 * (dnssec_support * 100.0)
        + 0.03 * (edns_support * 100.0)
        - 1.40 * timeout_rate
    )
    return max(0.0, min(100.0, raw))


def aggregate_stats(outcomes: list[QueryOutcome]) -> list[ResolverStats]:
    by_endpoint: dict[str, list[QueryOutcome]] = defaultdict(list)
    endpoint_lookup: dict[str, object] = {}

    for outcome in outcomes:
        by_endpoint[outcome.endpoint.id].append(outcome)
        endpoint_lookup[outcome.endpoint.id] = outcome.endpoint

    stats: list[ResolverStats] = []
    for endpoint_id, items in by_endpoint.items():
        total = len(items)
        successful = sum(1 for item in items if item.success)
        timeout_count = sum(1 for item in items if item.timeout)

        success_rate = (successful / total) * 100.0 if total else 0.0
        timeout_rate = (timeout_count / total) * 100.0 if total else 0.0

        latencies = [item.latency_ms for item in items if item.success and item.latency_ms is not None]
        latencies_f = [float(v) for v in latencies]

        p50_ms = percentile(latencies_f, 50)
        p95_ms = percentile(latencies_f, 95)
        mean_ms = statistics.fmean(latencies_f) if latencies_f else 0.0
        stddev_ms = statistics.pstdev(latencies_f) if len(latencies_f) > 1 else 0.0
        jitter_ms = max(0.0, p95_ms - p50_ms)
        jitter_ratio = (stddev_ms / mean_ms) if mean_ms > 0 else 1.0
        min_ms = min(latencies_f) if latencies_f else 0.0
        max_ms = max(latencies_f) if latencies_f else 0.0
        cache_warm_gain_ms, cache_warm_gain_pct = _cache_warm_gain(items)

        nx_items = [item for item in items if item.case.category == "nxdomain"]
        nxdomain_accuracy = (
            sum(1 for item in nx_items if item.success) / len(nx_items) * 100.0 if nx_items else 0.0
        )

        dnssec_items = [item for item in items if item.case.want_dnssec]
        dnssec_support = (
            sum(1 for item in dnssec_items if item.success and item.dnssec_ok) / len(dnssec_items)
            if dnssec_items
            else 0.0
        )

        edns_items = [item for item in items if item.rcode not in {"TIMEOUT", "ERROR"}]
        edns_support = (
            sum(1 for item in edns_items if item.edns_ok) / len(edns_items) if edns_items else 0.0
        )

        udp_items = [item for item in items if item.endpoint.transport.value == "udp"]
        tcp_fallback_rate = (
            sum(1 for item in udp_items if item.tcp_fallback) / len(udp_items) if udp_items else 0.0
        )

        consistency = _consistency(items)
        stability_score = _stability_score(
            consistency=consistency,
            jitter_ratio=jitter_ratio,
            timeout_rate=timeout_rate,
        )

        score = _score(
            success_rate=success_rate,
            timeout_rate=timeout_rate,
            p50_ms=p50_ms,
            p95_ms=p95_ms,
            cache_warm_gain_pct=cache_warm_gain_pct,
            nxdomain_accuracy=nxdomain_accuracy,
            consistency=consistency,
            dnssec_support=dnssec_support,
            edns_support=edns_support,
            stability_score=stability_score,
        )

        stats.append(
            ResolverStats(
                endpoint=endpoint_lookup[endpoint_id],
                total_queries=total,
                successful_queries=successful,
                timeout_queries=timeout_count,
                success_rate=success_rate,
                timeout_rate=timeout_rate,
                p50_ms=p50_ms,
                p95_ms=p95_ms,
                mean_ms=mean_ms,
                stddev_ms=stddev_ms,
                jitter_ms=jitter_ms,
                jitter_ratio=jitter_ratio,
                min_ms=min_ms,
                max_ms=max_ms,
                cache_warm_gain_ms=cache_warm_gain_ms,
                cache_warm_gain_pct=cache_warm_gain_pct,
                tcp_fallback_rate=tcp_fallback_rate,
                nxdomain_accuracy=nxdomain_accuracy,
                consistency=consistency,
                dnssec_support=dnssec_support,
                edns_support=edns_support,
                stability_score=stability_score,
                score=score,
            )
        )

    return sorted(
        stats,
        key=lambda item: (
            -item.score,
            -item.success_rate,
            item.p50_ms,
            item.p95_ms,
            item.endpoint.resolver.name,
        ),
    )
