from __future__ import annotations

import unittest

from dnsbench.models import Endpoint, IPFamily, QueryOutcome, Resolver, TestCase, Transport
from dnsbench.scoring import aggregate_stats, percentile


class ScoringTests(unittest.TestCase):
    def test_percentile_linear_interpolation(self) -> None:
        values = [10.0, 20.0, 30.0, 40.0]
        self.assertAlmostEqual(percentile(values, 50), 25.0)
        self.assertAlmostEqual(percentile(values, 95), 38.5)

    def test_aggregate_stats_prefers_faster_reliable_endpoint(self) -> None:
        resolver_fast = Resolver("FastDNS", "1.1.1.1", IPFamily.IPV4)
        resolver_slow = Resolver("SlowDNS", "9.9.9.9", IPFamily.IPV4)
        ep_fast = Endpoint(resolver_fast, Transport.UDP)
        ep_slow = Endpoint(resolver_slow, Transport.UDP)
        core_case = TestCase("a", "example.com", "A", "core")
        nx_case = TestCase("nx", "bad.invalid", "A", "nxdomain", expect_rcode="NXDOMAIN")

        outcomes: list[QueryOutcome] = []
        for latency in [8.0, 9.0, 10.0, 11.0]:
            outcomes.append(
                QueryOutcome(
                    endpoint=ep_fast,
                    case=core_case,
                    round_no=1,
                    domain_queried="example.com",
                    success=True,
                    latency_ms=latency,
                    rcode="NOERROR",
                    timeout=False,
                    answer_hash="h1",
                    answer_records=1,
                    dnssec_ok=False,
                    edns_ok=True,
                )
            )

        outcomes.append(
            QueryOutcome(
                endpoint=ep_fast,
                case=nx_case,
                round_no=1,
                domain_queried="x.invalid",
                success=True,
                latency_ms=8.5,
                rcode="NXDOMAIN",
                timeout=False,
                answer_hash="",
                answer_records=0,
                dnssec_ok=False,
                edns_ok=True,
            )
        )

        for latency in [28.0, 31.0, 35.0]:
            outcomes.append(
                QueryOutcome(
                    endpoint=ep_slow,
                    case=core_case,
                    round_no=1,
                    domain_queried="example.com",
                    success=True,
                    latency_ms=latency,
                    rcode="NOERROR",
                    timeout=False,
                    answer_hash="h2",
                    answer_records=1,
                    dnssec_ok=False,
                    edns_ok=True,
                )
            )

        outcomes.append(
            QueryOutcome(
                endpoint=ep_slow,
                case=core_case,
                round_no=1,
                domain_queried="example.com",
                success=False,
                latency_ms=None,
                rcode="TIMEOUT",
                timeout=True,
                answer_hash="",
                answer_records=0,
                dnssec_ok=False,
                edns_ok=False,
            )
        )
        outcomes.append(
            QueryOutcome(
                endpoint=ep_slow,
                case=nx_case,
                round_no=1,
                domain_queried="x.invalid",
                success=False,
                latency_ms=33.0,
                rcode="SERVFAIL",
                timeout=False,
                answer_hash="",
                answer_records=0,
                dnssec_ok=False,
                edns_ok=True,
            )
        )

        ranked = aggregate_stats(outcomes)
        self.assertEqual(ranked[0].endpoint.resolver.name, "FastDNS")
        self.assertGreater(ranked[0].score, ranked[1].score)


if __name__ == "__main__":
    unittest.main()
