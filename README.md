# DNSBench

DNSBench is a dual-stack DNS benchmarking CLI designed to identify the best resolver for real-world use. It characterises IPv4 and IPv6 resolvers over UDP, TCP, DoT, and DoH, runs multiple DNS test categories, computes reliability and latency metrics, and produces overall plus AI-assisted recommendations.

## Core Features

- **Dual-stack Benchmarking:** Auto-detects local routing capabilities to natively benchmark `IPv4` and/or `IPv6`.
- **Multi-transport Testing:** Supports cleartext (`UDP`, `TCP`) and modern encrypted protocols (`DoT`, `DoH`).
- **Interactive Terminal Visuals:** Leaderboards render latency percentiles (P50/P95) automatically using proportional Unicode bar charts.
- **Continuous Live Dashboard:** Run `dnsbench continuous` to monitor metrics and rank shifts in real-time.
- **Background Stress Testing:** Hammer endpoints for a specific duration via `dnsbench stress` to synthesise thousands of statistical queries before mathematically declaring an absolute winner.
- **AI-Assisted Recommendations:** Multi-profile ranking (`balanced`, `gaming`, `reliability`, `security`, `enterprise`) calculates anomaly thresholds and assesses unstable resolver behaviour accurately without manual assessment.
- **Exporting:** JSON report export for integration into broader automation pipelines.
- **Presets for test depth:** `quick`, `standard`, `deep`, `isp`, `ultra`.

## Supported DNS Test Categories

- Core resolution (`A`, `AAAA`)
- Record diversity (`MX`, `TXT`, `SOA`, `NS`, `PTR`, `SRV`, `CAA`)
- DNSSEC/security types (`DS`, `DNSKEY`)
- NXDOMAIN correctness
- DNSSEC response indicator (RRSIG presence when `DO` bit is requested)
- EDNS response indicator

## Installation

```bash
python3 -m pip install -e .
```

## Quick Start

Run the intelligent default sweep across `udp`, `tcp`, `dot`, and `doh`:

```bash
dnsbench run
```

Monitor your connection metrics dynamically on a live dashboard:

```bash
dnsbench continuous
```

Stress test all available public resolvers in the background for 60 seconds:

```bash
dnsbench stress --duration 60
```

Run AI recommendations tuned specifically to optimise for gaming latency:

```bash
dnsbench run --ai-usecase gaming
```

Force IPv6 testing only over encrypted Transports:

```bash
dnsbench run --no-ipv4 --ipv6 --transports dot,doh
```

## Commands

- `dnsbench run`: Execute a single snapshot benchmark and ranking.
- `dnsbench continuous`: Launch an infinite live-updating terminal ranking dashboard.
- `dnsbench stress`: Run a duration-bound background evaluation without UI spam.
- `dnsbench list-defaults`: Show built-in resolver targets.
- `dnsbench generate-template <path>`: Write a sample CSV resolver template for custom environments.

## Custom Resolver Files

You can test internal networked instances.

### CSV

```csv
name,address,family,notes,dot_name,doh_url
My ISP DNS v4,203.0.113.53,ipv4,Primary v4 resolver,dns.myisp.com,https://dns.myisp.com/dns-query
```

### JSON

```json
[
  {
    "name": "My ISP DNS v4", 
    "address": "203.0.113.53", 
    "family": "ipv4", 
    "notes": "Primary",
    "dot_name": "dns.myisp.com",
    "doh_url": "https://dns.myisp.com/dns-query"
  }
]
```

Use custom files natively:

```bash
dnsbench run --resolver-file my-resolvers.json
```

## Scoring Model (Summary)

Final scores are mathematically aggregated and weighted from:

- Success rate and timeout penalties
- P50 and P95 latency behaviour
- Jitter and stability behaviour
- Cache warm-up gain
- NXDOMAIN accuracy
- Response consistency across rounds
- DNSSEC and EDNS support indicators

Scores are normalised to a `0-100` ranking structure.

## Notes

- DNSSEC is measured as an indicator of signed-response handling (RRSIG presence) and does not fully emulate a validating recursive resolver's trust chain checks.
- Public resolver performance can vary significantly by region, peering, and time-of-day.
- For ISP deployment, include your in-network resolvers via `--resolver-file` and run multiple times during peak/off-peak windows.
