from __future__ import annotations

from dnsbench.models import TestCase


def _base_cases() -> list[TestCase]:
    return [
        TestCase("a_example", "example.com", "A", "core"),
        TestCase("aaaa_example", "example.com", "AAAA", "core"),
        TestCase("a_google", "google.com", "A", "core"),
        TestCase("aaaa_google", "google.com", "AAAA", "core"),
        TestCase("mx_gmail", "gmail.com", "MX", "record_diversity"),
        TestCase("txt_google", "google.com", "TXT", "record_diversity"),
        TestCase("soa_iana", "iana.org", "SOA", "record_diversity"),
        TestCase("ns_com", "com", "NS", "record_diversity"),
        TestCase(
            "nxdomain_random",
            "{rand}.dnsbench.invalid",
            "A",
            "nxdomain",
            expect_rcode="NXDOMAIN",
        ),
        TestCase(
            "dnssec_ietf",
            "ietf.org",
            "A",
            "dnssec",
            want_dnssec=True,
        ),
    ]


def available_presets() -> tuple[str, ...]:
    return ("quick", "standard", "deep", "isp", "ultra")


def _deep_extra_cases() -> list[TestCase]:
    return [
        TestCase("a_cloudflare", "cloudflare.com", "A", "core"),
        TestCase("aaaa_cloudflare", "cloudflare.com", "AAAA", "core"),
        TestCase("ptr_1_1_1_1", "1.1.1.1.in-addr.arpa", "PTR", "record_diversity"),
        TestCase("a_openai", "openai.com", "A", "record_diversity"),
        TestCase("aaaa_openai", "openai.com", "AAAA", "record_diversity"),
        TestCase("ns_org", "org", "NS", "record_diversity"),
    ]


def _isp_extra_cases() -> list[TestCase]:
    return [
        TestCase("a_fastly", "fastly.com", "A", "isp_mix"),
        TestCase("aaaa_fastly", "fastly.com", "AAAA", "isp_mix"),
        TestCase("a_akamai", "akamai.com", "A", "isp_mix"),
        TestCase("aaaa_akamai", "akamai.com", "AAAA", "isp_mix"),
        TestCase("txt_openai", "openai.com", "TXT", "isp_mix"),
        TestCase("mx_outlook", "outlook.com", "MX", "isp_mix"),
        TestCase("nxdomain_random_2", "{rand}.nope.invalid", "A", "nxdomain", expect_rcode="NXDOMAIN"),
    ]


def _ultra_extra_cases() -> list[TestCase]:
    return [
        TestCase("a_apple", "apple.com", "A", "global_mix"),
        TestCase("aaaa_apple", "apple.com", "AAAA", "global_mix"),
        TestCase("a_microsoft", "microsoft.com", "A", "global_mix"),
        TestCase("aaaa_microsoft", "microsoft.com", "AAAA", "global_mix"),
        TestCase("a_amazon", "amazon.com", "A", "global_mix"),
        TestCase("aaaa_amazon", "amazon.com", "AAAA", "global_mix"),
        TestCase("a_wikipedia", "wikipedia.org", "A", "global_mix"),
        TestCase("aaaa_wikipedia", "wikipedia.org", "AAAA", "global_mix"),
        TestCase("a_netflix", "netflix.com", "A", "cdn_mix"),
        TestCase("aaaa_netflix", "netflix.com", "AAAA", "cdn_mix"),
        TestCase("mx_yahoo", "yahoo.com", "MX", "record_diversity"),
        TestCase("txt_cloudflare", "cloudflare.com", "TXT", "record_diversity"),
        TestCase("ns_net", "net", "NS", "record_diversity"),
        TestCase("soa_example", "example.com", "SOA", "record_diversity"),
        TestCase("ptr_8_8_8_8", "8.8.8.8.in-addr.arpa", "PTR", "record_diversity"),
        TestCase("caa_letsencrypt", "letsencrypt.org", "CAA", "security"),
        TestCase("ds_org", "org", "DS", "security", want_dnssec=True),
        TestCase("ds_com", "com", "DS", "security", want_dnssec=True),
        TestCase("dnskey_org", "org", "DNSKEY", "security", want_dnssec=True),
        TestCase("dnskey_com", "com", "DNSKEY", "security", want_dnssec=True),
        TestCase("srv_sip2sip", "_sip._udp.sip2sip.info", "SRV", "record_diversity"),
        TestCase("nxdomain_random_3", "{rand}.ultra-nope.invalid", "A", "nxdomain", expect_rcode="NXDOMAIN"),
        TestCase(
            "nxdomain_random_4",
            "{rand}.totallybad.invalid",
            "AAAA",
            "nxdomain",
            expect_rcode="NXDOMAIN",
        ),
    ]


def build_query_preset(name: str) -> list[TestCase]:
    normalized = name.strip().lower()
    base = _base_cases()
    deep = base + _deep_extra_cases()
    isp = deep + _isp_extra_cases()
    ultra = isp + _ultra_extra_cases()

    if normalized == "quick":
        return [
            base[0],
            base[2],
            base[8],
            base[9],
        ]

    if normalized == "standard":
        return base

    if normalized == "deep":
        return deep

    if normalized == "isp":
        return isp

    if normalized == "ultra":
        # Production-depth profile: broad domains, more record types, and extra fault checks.
        return ultra

    raise ValueError(
        f"Unknown preset '{name}'. Choose one of: {', '.join(available_presets())}."
    )
