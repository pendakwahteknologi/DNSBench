from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dnsbench.models import IPFamily, Resolver, Transport
from dnsbench.resolvers import deduplicate_resolvers, detect_family, load_resolvers, parse_transports


class ResolverTests(unittest.TestCase):
    def test_detect_family(self) -> None:
        self.assertEqual(detect_family("8.8.8.8"), IPFamily.IPV4)
        self.assertEqual(detect_family("2001:4860:4860::8888"), IPFamily.IPV6)

    def test_parse_transports(self) -> None:
        parsed = parse_transports("udp,tcp,udp")
        self.assertEqual(parsed, [Transport.UDP, Transport.TCP])

    def test_deduplicate_resolvers(self) -> None:
        resolvers = [
            Resolver("A", "1.1.1.1", IPFamily.IPV4),
            Resolver("B", "1.1.1.1", IPFamily.IPV4),
            Resolver("A6", "2606:4700:4700::1111", IPFamily.IPV6),
        ]
        deduped = deduplicate_resolvers(resolvers)
        self.assertEqual(len(deduped), 2)

    def test_load_plain_resolvers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "resolvers.txt"
            path.write_text(
                "# comment\nMy DNS v4,203.0.113.53,ipv4,primary\nMy DNS v6,2001:db8::53,ipv6,primary\n",
                encoding="utf-8",
            )
            loaded = load_resolvers(path)
            self.assertEqual(len(loaded), 2)
            self.assertEqual(loaded[0].family, IPFamily.IPV4)
            self.assertEqual(loaded[1].family, IPFamily.IPV6)


if __name__ == "__main__":
    unittest.main()
