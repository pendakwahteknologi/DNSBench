from __future__ import annotations

import unittest

from dnsbench.queries import available_presets, build_query_preset


class QueryPresetTests(unittest.TestCase):
    def test_available_presets_contains_ultra(self) -> None:
        self.assertIn("ultra", available_presets())

    def test_ultra_is_strictly_deeper_than_isp(self) -> None:
        isp = build_query_preset("isp")
        ultra = build_query_preset("ultra")
        self.assertGreater(len(ultra), len(isp))

    def test_ultra_contains_security_and_fault_cases(self) -> None:
        ultra = build_query_preset("ultra")
        ids = {case.id for case in ultra}
        self.assertIn("dnskey_org", ids)
        self.assertIn("ds_org", ids)
        self.assertIn("nxdomain_random_4", ids)


if __name__ == "__main__":
    unittest.main()
