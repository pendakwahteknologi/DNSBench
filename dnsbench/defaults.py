from __future__ import annotations

from dnsbench.models import IPFamily, Resolver


def default_resolvers() -> list[Resolver]:
    """Curated public resolvers with both IPv4 and IPv6 endpoints."""
    return [
        Resolver("Cloudflare", "1.1.1.1", IPFamily.IPV4, "Primary", "cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
        Resolver("Cloudflare", "2606:4700:4700::1111", IPFamily.IPV6, "Primary", "cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
        Resolver("Google Public DNS", "8.8.8.8", IPFamily.IPV4, "Primary", "dns.google", "https://dns.google/dns-query"),
        Resolver("Google Public DNS", "2001:4860:4860::8888", IPFamily.IPV6, "Primary", "dns.google", "https://dns.google/dns-query"),
        Resolver("Quad9", "9.9.9.9", IPFamily.IPV4, "Primary", "dns.quad9.net", "https://dns.quad9.net/dns-query"),
        Resolver("Quad9", "2620:fe::fe", IPFamily.IPV6, "Primary", "dns.quad9.net", "https://dns.quad9.net/dns-query"),
        Resolver("OpenDNS", "208.67.222.222", IPFamily.IPV4, "Primary", "dns.opendns.com", "https://doh.opendns.com/dns-query"),
        Resolver("OpenDNS", "2620:119:35::35", IPFamily.IPV6, "Primary", "dns.opendns.com", "https://doh.opendns.com/dns-query"),
        Resolver("AdGuard", "94.140.14.14", IPFamily.IPV4, "Primary", "dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query"),
        Resolver("AdGuard", "2a10:50c0::ad1:ff", IPFamily.IPV6, "Primary", "dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query"),
        Resolver("CleanBrowsing", "185.228.168.9", IPFamily.IPV4, "Security", "security-filter-dns.cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/security-filter/"),
        Resolver("CleanBrowsing", "2a0d:2a00:1::2", IPFamily.IPV6, "Security", "security-filter-dns.cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/security-filter/"),
        Resolver("NextDNS", "45.90.28.0", IPFamily.IPV4, "Customizable", "dns.nextdns.io", "https://dns.nextdns.io"),
        Resolver("NextDNS", "2a07:a8c0::", IPFamily.IPV6, "Customizable", "dns.nextdns.io", "https://dns.nextdns.io"),
        Resolver("ControlD", "76.76.2.0", IPFamily.IPV4, "Customizable", "p0.freedns.controld.com", "https://freedns.controld.com/p0"),
        Resolver("ControlD", "2606:1a40::", IPFamily.IPV6, "Customizable", "p0.freedns.controld.com", "https://freedns.controld.com/p0"),
        Resolver("Quad101", "101.101.101.101", IPFamily.IPV4, "Primary", "dns.twnic.tw", "https://dns.twnic.tw/dns-query"),
        Resolver("Quad101", "2001:de4::101", IPFamily.IPV6, "Primary", "dns.twnic.tw", "https://dns.twnic.tw/dns-query"),
        Resolver("Mullvad DNS", "194.242.2.2", IPFamily.IPV4, "Privacy", "base.dns.mullvad.net", "https://base.dns.mullvad.net/dns-query"),
        Resolver("Mullvad DNS", "2a07:e340::2", IPFamily.IPV6, "Privacy", "base.dns.mullvad.net", "https://base.dns.mullvad.net/dns-query"),
        Resolver("Yandex DNS", "77.88.8.8", IPFamily.IPV4, "Primary", "common.dot.dns.yandex.net", "https://common.doh.dns.yandex.net/dns-query"),
        Resolver("Yandex DNS", "2a02:6b8::feed:0ff", IPFamily.IPV6, "Primary", "common.dot.dns.yandex.net", "https://common.doh.dns.yandex.net/dns-query"),
    ]
