from __future__ import annotations

import unittest

from dnsbench.ai import analyse_with_ai
from dnsbench.models import Endpoint, IPFamily, Resolver, ResolverStats, Transport


def _stats(
    *,
    name: str,
    address: str,
    score: float,
    p50: float,
    p95: float,
    success_rate: float,
    timeout_rate: float,
    consistency: float,
    dnssec_support: float,
    nxdomain_accuracy: float,
    stability_score: float,
) -> ResolverStats:
    endpoint = Endpoint(
        resolver=Resolver(name=name, address=address, family=IPFamily.IPV4),
        transport=Transport.UDP,
    )
    total = 120
    return ResolverStats(
        endpoint=endpoint,
        total_queries=total,
        successful_queries=int(total * (success_rate / 100.0)),
        timeout_queries=int(total * (timeout_rate / 100.0)),
        success_rate=success_rate,
        timeout_rate=timeout_rate,
        p50_ms=p50,
        p95_ms=p95,
        mean_ms=(p50 + p95) / 2.0,
        stddev_ms=max(0.1, (p95 - p50) / 2.0),
        jitter_ms=max(0.0, p95 - p50),
        jitter_ratio=max(0.01, (p95 - p50) / max(p50, 1.0)),
        min_ms=max(0.1, p50 - 2.0),
        max_ms=p95 + 2.0,
        cache_warm_gain_ms=2.0,
        cache_warm_gain_pct=8.0,
        tcp_fallback_rate=0.0,
        nxdomain_accuracy=nxdomain_accuracy,
        consistency=consistency,
        dnssec_support=dnssec_support,
        edns_support=1.0,
        stability_score=stability_score,
        score=score,
    )


class AITests(unittest.TestCase):
    def test_gaming_profile_prefers_low_latency(self) -> None:
        fast = _stats(
            name="FastDNS",
            address="1.1.1.1",
            score=86.0,
            p50=8.0,
            p95=12.0,
            success_rate=98.0,
            timeout_rate=0.5,
            consistency=0.96,
            dnssec_support=0.90,
            nxdomain_accuracy=99.0,
            stability_score=95.0,
        )
        slow = _stats(
            name="SlowDNS",
            address="9.9.9.9",
            score=91.0,
            p50=24.0,
            p95=42.0,
            success_rate=99.7,
            timeout_rate=0.1,
            consistency=0.99,
            dnssec_support=0.95,
            nxdomain_accuracy=100.0,
            stability_score=97.0,
        )

        analysis = analyse_with_ai([slow, fast], "gaming")
        self.assertEqual(analysis.selected_winner.resolver_name, "FastDNS")

    def test_security_profile_prefers_dnssec_nxdomain_strength(self) -> None:
        secure = _stats(
            name="SecureDNS",
            address="8.8.8.8",
            score=83.0,
            p50=18.0,
            p95=28.0,
            success_rate=98.0,
            timeout_rate=0.5,
            consistency=0.95,
            dnssec_support=1.0,
            nxdomain_accuracy=100.0,
            stability_score=93.0,
        )
        weak = _stats(
            name="WeakDNS",
            address="94.140.14.14",
            score=84.0,
            p50=13.0,
            p95=23.0,
            success_rate=98.5,
            timeout_rate=0.4,
            consistency=0.95,
            dnssec_support=0.35,
            nxdomain_accuracy=76.0,
            stability_score=92.0,
        )

        analysis = analyse_with_ai([weak, secure], "security")
        self.assertEqual(analysis.selected_winner.resolver_name, "SecureDNS")

    def test_anomaly_detection_flags_unstable_endpoint(self) -> None:
        stable = _stats(
            name="StableDNS",
            address="1.0.0.1",
            score=90.0,
            p50=10.0,
            p95=15.0,
            success_rate=99.0,
            timeout_rate=0.1,
            consistency=0.99,
            dnssec_support=0.95,
            nxdomain_accuracy=99.0,
            stability_score=97.0,
        )
        unstable = _stats(
            name="UnstableDNS",
            address="208.67.222.222",
            score=58.0,
            p50=40.0,
            p95=140.0,
            success_rate=81.0,
            timeout_rate=18.0,
            consistency=0.62,
            dnssec_support=0.50,
            nxdomain_accuracy=75.0,
            stability_score=45.0,
        )

        analysis = analyse_with_ai([stable, unstable], "balanced")
        flagged = [item.resolver_name for item in analysis.anomalies]
        self.assertIn("UnstableDNS", flagged)


if __name__ == "__main__":
    unittest.main()
