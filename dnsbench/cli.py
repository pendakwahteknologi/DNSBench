from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeRemainingColumn
from rich.table import Table

from dnsbench import __version__
from dnsbench.ai import AIAnalysis, available_ai_profiles, analyse_with_ai
from dnsbench.benchmark import run_benchmark
from dnsbench.defaults import default_resolvers
from dnsbench.models import BenchmarkConfig, IPFamily, QueryOutcome, ResolverStats
from dnsbench.queries import available_presets, build_query_preset
from dnsbench.resolvers import build_endpoints, deduplicate_resolvers, load_resolvers, parse_transports, write_template
from dnsbench.scoring import aggregate_stats
from dnsbench.network import detect_ipv4_capability, detect_ipv6_capability

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
    help="Dual-stack DNS benchmarking CLI with a rich terminal dashboard.",
)
console = Console()


def _filter_families(ipv4: bool, ipv6: bool, detect: bool = False) -> set[IPFamily]:
    families: set[IPFamily] = set()

    if detect:
        if ipv4 and detect_ipv4_capability():
            families.add(IPFamily.IPV4)
        elif ipv4:
            console.print("[yellow]Warning: System IPv4 capability not detected. Disabling IPv4 targets.[/yellow]")

        if ipv6 and detect_ipv6_capability():
            families.add(IPFamily.IPV6)
        elif ipv6:
            console.print("[yellow]Warning: System IPv6 capability not detected. Disabling IPv6 targets.[/yellow]")
    else:
        if ipv4:
            families.add(IPFamily.IPV4)
        if ipv6:
            families.add(IPFamily.IPV6)

    if not families:
        raise typer.BadParameter("No valid IP stacks available for testing. Check network connection or disable auto-detect.")
    return families


def _fmt_pct(value: float) -> str:
    return f"{value:.1f}%"


def _fmt_ms(value: float) -> str:
    return f"{value:.2f}"


def _score_style(score: float) -> str:
    if score >= 90:
        return "bold green"
    if score >= 80:
        return "green"
    if score >= 70:
        return "yellow"
    if score >= 55:
        return "magenta"
    return "red"


def _render_bar_graph(value: float, max_value: float, width: int = 15, color: str = "cyan") -> str:
    if max_value <= 0:
        return f"[{color}]{value:.2f}ms[/{color}]"
    
    blocks = [" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"]
    ratio = min(value / max_value, 1.0)
    filled_chars = int(ratio * width)
    remainder = (ratio * width) - filled_chars
    
    bar = "█" * filled_chars
    if filled_chars < width:
        bar += blocks[int(remainder * len(blocks))]
        bar += " " * (width - filled_chars - 1)
        
    return f"[{color}]{bar} {value:>6.2f}ms[/{color}]"


def _render_run_config(
    *,
    preset: str,
    rounds: int,
    timeout: float,
    concurrency: int,
    endpoint_count: int,
    case_count: int,
    stacks: set[IPFamily],
    transports: str,
    ai_profile: str,
    ai_insights: bool,
) -> None:
    stack_str = ", ".join(sorted(s.value for s in stacks))
    text = (
        f"[bold]DNSBench v{__version__}[/bold]\n"
        f"Preset: [cyan]{preset}[/cyan]\n"
        f"Rounds: [cyan]{rounds}[/cyan]  Timeout: [cyan]{timeout:.2f}s[/cyan]  Concurrency: [cyan]{concurrency}[/cyan]\n"
        f"Endpoints: [cyan]{endpoint_count}[/cyan]  Query types: [cyan]{case_count}[/cyan]  "
        f"Total tests: [cyan]{endpoint_count * case_count * rounds}[/cyan]\n"
        f"Stacks: [cyan]{stack_str}[/cyan]  Transports: [cyan]{transports}[/cyan]\n"
        f"AI Insights: [cyan]{'enabled' if ai_insights else 'disabled'}[/cyan]  "
        f"AI Profile: [cyan]{ai_profile}[/cyan]"
    )
    console.print(Panel.fit(text, border_style="bright_blue", title="Run Profile"))


def _render_ranked_table(stats: list[ResolverStats], top: int) -> None:
    table = Table(title="DNS Resolver Ranking", box=box.SIMPLE_HEAVY)
    table.add_column("#", justify="right", style="bold")
    table.add_column("Resolver", style="bold")
    table.add_column("IP", style="cyan")
    table.add_column("Stack")
    table.add_column("Proto")
    table.add_column("Score", justify="right")
    table.add_column("Success", justify="right")
    table.add_column("P50 (Median)", justify="right", no_wrap=True)
    table.add_column("P95 (Tail)", justify="right", no_wrap=True)
    table.add_column("Jitter", justify="right")
    table.add_column("Warm", justify="right")
    table.add_column("Stable", justify="right")
    table.add_column("NXDOM", justify="right")
    table.add_column("DNSSEC", justify="right")
    table.add_column("TC->TCP", justify="right")
    table.add_column("Timeout", justify="right")

    visible_stats = stats[:top]
    max_p95 = max((s.p95_ms for s in visible_stats if s.p95_ms is not None), default=0.0)

    for idx, item in enumerate(visible_stats, start=1):
        score = f"{item.score:.2f}"
        
        p50_col = _render_bar_graph(item.p50_ms, max_p95, color="cyan")
        p95_col = _render_bar_graph(item.p95_ms, max_p95, color="magenta")

        table.add_row(
            str(idx),
            item.endpoint.resolver.name,
            item.endpoint.resolver.address,
            item.endpoint.resolver.family.value,
            item.endpoint.transport.value,
            f"[{_score_style(item.score)}]{score}[/{_score_style(item.score)}]",
            _fmt_pct(item.success_rate),
            p50_col,
            p95_col,
            _fmt_ms(item.jitter_ms),
            _fmt_pct(item.cache_warm_gain_pct),
            _fmt_pct(item.stability_score),
            _fmt_pct(item.nxdomain_accuracy),
            _fmt_pct(item.dnssec_support * 100.0),
            _fmt_pct(item.tcp_fallback_rate * 100.0),
            _fmt_pct(item.timeout_rate),
        )

    console.print(table)


def _render_recommendation(stats: list[ResolverStats], ai_analysis: AIAnalysis | None = None) -> None:
    if not stats:
        return

    best = stats[0]
    best_ipv4 = next((item for item in stats if item.endpoint.resolver.family is IPFamily.IPV4), None)
    best_ipv6 = next((item for item in stats if item.endpoint.resolver.family is IPFamily.IPV6), None)

    complete = [item for item in stats if item.success_rate >= 95.0]
    fastest = min(complete or stats, key=lambda item: (item.p50_ms, -item.success_rate))
    reliable = max(stats, key=lambda item: (item.success_rate, -item.timeout_rate, item.score))

    lines = [
        f"[bold green]Best Overall[/bold green]: {best.endpoint.resolver.name} ({best.endpoint.resolver.address}, {best.endpoint.transport.value}) - score {best.score:.2f}",
        f"[bold cyan]Fastest[/bold cyan]: {fastest.endpoint.resolver.name} ({fastest.endpoint.resolver.address}) - p50 {fastest.p50_ms:.2f}ms",
        f"[bold yellow]Most Reliable[/bold yellow]: {reliable.endpoint.resolver.name} ({reliable.endpoint.resolver.address}) - success {reliable.success_rate:.1f}%",
    ]

    if ai_analysis is not None:
        ai = ai_analysis.selected_winner
        lines.append(
            f"[bold magenta]AI ({ai_analysis.selected_profile})[/bold magenta]: {ai.resolver_name} ({ai.address}, {ai.transport}) - profile {ai.score:.2f} @ {ai_analysis.confidence:.1f}% confidence"
        )

    if best_ipv4 is not None:
        lines.append(
            f"[bold]Best IPv4[/bold]: {best_ipv4.endpoint.resolver.name} ({best_ipv4.endpoint.resolver.address}) - {best_ipv4.score:.2f}"
        )
    if best_ipv6 is not None:
        lines.append(
            f"[bold]Best IPv6[/bold]: {best_ipv6.endpoint.resolver.name} ({best_ipv6.endpoint.resolver.address}) - {best_ipv6.score:.2f}"
        )

    console.print(Panel("\n".join(lines), title="Recommendation", border_style="green"))


def _render_ai_profiles(analysis: AIAnalysis) -> None:
    table = Table(title="AI Multi-Profile Winners", box=box.SIMPLE)
    table.add_column("Profile", style="bold")
    table.add_column("Resolver")
    table.add_column("IP")
    table.add_column("Stack")
    table.add_column("Proto")
    table.add_column("AI Score", justify="right")
    table.add_column("Base Score", justify="right")

    for item in analysis.profile_winners:
        style = "bold magenta" if item.profile == analysis.selected_profile else "none"
        table.add_row(
            f"[{style}]{item.profile}[/{style}]" if style != "none" else item.profile,
            item.resolver_name,
            item.address,
            item.family,
            item.transport,
            f"{item.score:.2f}",
            f"{item.base_score:.2f}",
        )

    console.print(table)


def _render_ai_narrative(analysis: AIAnalysis) -> None:
    body = "\n".join(analysis.narrative)
    console.print(Panel(body, title="AI Insights", border_style="magenta"))

    if not analysis.anomalies:
        return

    table = Table(title="AI Anomaly Detection", box=box.SIMPLE)
    table.add_column("Resolver")
    table.add_column("IP")
    table.add_column("Proto")
    table.add_column("Risk", justify="right")
    table.add_column("Signal")

    for item in analysis.anomalies:
        table.add_row(
            item.resolver_name,
            item.address,
            item.transport,
            f"{item.risk:.1f}%",
            item.reason,
        )

    console.print(table)


def _render_error_summary(outcomes: list[QueryOutcome], top: int = 8) -> None:
    failures = [item for item in outcomes if not item.success]
    if not failures:
        return

    bucket = Counter(
        (
            item.endpoint.resolver.name,
            item.endpoint.resolver.address,
            item.endpoint.transport.value,
            item.rcode,
        )
        for item in failures
    )

    table = Table(title="Top Failure Patterns", box=box.SIMPLE)
    table.add_column("Resolver")
    table.add_column("IP")
    table.add_column("Proto")
    table.add_column("Reason")
    table.add_column("Count", justify="right")

    for (name, ip, proto, reason), count in bucket.most_common(top):
        table.add_row(name, ip, proto, reason, str(count))

    console.print(table)


def _export_json(
    *,
    output: Path,
    started_at: datetime,
    ended_at: datetime,
    preset: str,
    rounds: int,
    timeout: float,
    concurrency: int,
    ai_profile: str,
    ai_analysis: AIAnalysis | None,
    stats: list[ResolverStats],
) -> None:
    payload = {
        "metadata": {
            "version": __version__,
            "started_at": started_at.isoformat(),
            "ended_at": ended_at.isoformat(),
            "duration_seconds": (ended_at - started_at).total_seconds(),
        },
        "config": {
            "preset": preset,
            "rounds": rounds,
            "timeout": timeout,
            "concurrency": concurrency,
            "ai_profile": ai_profile,
            "ai_insights": ai_analysis is not None,
        },
        "ranked_results": [
            {
                "resolver": item.endpoint.resolver.name,
                "address": item.endpoint.resolver.address,
                "family": item.endpoint.resolver.family.value,
                "transport": item.endpoint.transport.value,
                "score": item.score,
                "success_rate": item.success_rate,
                "timeout_rate": item.timeout_rate,
                "p50_ms": item.p50_ms,
                "p95_ms": item.p95_ms,
                "mean_ms": item.mean_ms,
                "stddev_ms": item.stddev_ms,
                "jitter_ms": item.jitter_ms,
                "jitter_ratio": item.jitter_ratio,
                "cache_warm_gain_ms": item.cache_warm_gain_ms,
                "cache_warm_gain_pct": item.cache_warm_gain_pct,
                "stability_score": item.stability_score,
                "tcp_fallback_rate": item.tcp_fallback_rate,
                "nxdomain_accuracy": item.nxdomain_accuracy,
                "consistency": item.consistency,
                "dnssec_support": item.dnssec_support,
                "edns_support": item.edns_support,
                "total_queries": item.total_queries,
            }
            for item in stats
        ],
    }

    if ai_analysis is not None:
        payload["ai"] = {
            "selected_profile": ai_analysis.selected_profile,
            "confidence": ai_analysis.confidence,
            "selected_winner": {
                "resolver": ai_analysis.selected_winner.resolver_name,
                "address": ai_analysis.selected_winner.address,
                "family": ai_analysis.selected_winner.family,
                "transport": ai_analysis.selected_winner.transport,
                "score": ai_analysis.selected_winner.score,
                "base_score": ai_analysis.selected_winner.base_score,
            },
            "profile_winners": [
                {
                    "profile": item.profile,
                    "resolver": item.resolver_name,
                    "address": item.address,
                    "family": item.family,
                    "transport": item.transport,
                    "score": item.score,
                    "base_score": item.base_score,
                }
                for item in ai_analysis.profile_winners
            ],
            "anomalies": [
                {
                    "resolver": item.resolver_name,
                    "address": item.address,
                    "transport": item.transport,
                    "risk": item.risk,
                    "reason": item.reason,
                }
                for item in ai_analysis.anomalies
            ],
            "narrative": ai_analysis.narrative,
        }

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _resolve_ai_profile(profile: str) -> str:
    normalized = profile.strip().lower()
    if normalized in available_ai_profiles():
        return normalized
    supported = ", ".join(available_ai_profiles())
    raise typer.BadParameter(f"Unknown AI profile '{profile}'. Choose one of: {supported}")


@app.command("run")
def run_command(
    preset: str = typer.Option("standard", help="Benchmark profile: quick, standard, deep, isp, ultra."),
    rounds: int = typer.Option(2, min=1, max=40, help="How many rounds per query case."),
    timeout: float = typer.Option(1.8, min=0.2, max=15.0, help="Per-query timeout in seconds."),
    concurrency: int = typer.Option(120, min=1, max=2000, help="Maximum concurrent DNS queries."),
    thorough: bool = typer.Option(False, "--thorough", help="Enable thorough mode (forces ultra profile, >=4 rounds, >=2.5s timeout)."),
    transports: str = typer.Option("udp,tcp,dot,doh", help="Comma list: udp, tcp, dot, doh."),
    resolver_file: Path | None = typer.Option(None, exists=True, file_okay=True, dir_okay=False, readable=True, help="Optional custom resolver list (.json, .csv, or plain text)."),
    include_defaults: bool = typer.Option(True, "--include-defaults/--no-defaults", help="Include built-in public resolvers."),
    ipv4: bool = typer.Option(True, "--ipv4/--no-ipv4", help="Benchmark IPv4 resolvers."),
    ipv6: bool = typer.Option(True, "--ipv6/--no-ipv6", help="Benchmark IPv6 resolvers."),
    ai_insights: bool = typer.Option(True, "--ai-insights/--no-ai-insights", help="Enable AI-assisted multi-profile analysis and anomaly detection."),
    ai_usecase: str = typer.Option("balanced", help="AI profile: balanced, gaming, reliability, security, enterprise."),
    top: int = typer.Option(12, min=1, max=200, help="How many ranked rows to display."),
    output_json: Path | None = typer.Option(None, help="Optional path to write machine-readable JSON output."),
) -> None:
    """Run dual-stack DNS benchmark and rank resolvers by score."""
    started_at = datetime.now(timezone.utc)

    if thorough:
        preset = "ultra"
        rounds = max(rounds, 4)
        timeout = max(timeout, 2.5)

    normalized_preset = preset.strip().lower()
    if normalized_preset not in available_presets():
        supported = ", ".join(available_presets())
        raise typer.BadParameter(f"Unknown preset '{preset}'. Choose one of: {supported}")

    ai_profile = _resolve_ai_profile(ai_usecase)

    families = _filter_families(ipv4=ipv4, ipv6=ipv6, detect=False)
    selected_transports = parse_transports(transports)
    cases = build_query_preset(normalized_preset)

    resolvers = []
    if include_defaults:
        resolvers.extend(default_resolvers())

    if resolver_file is not None:
        resolvers.extend(load_resolvers(resolver_file))

    if not resolvers:
        raise typer.BadParameter("No resolvers configured. Enable defaults or pass --resolver-file")

    resolvers = deduplicate_resolvers([resolver for resolver in resolvers if resolver.family in families])
    if not resolvers:
        raise typer.BadParameter("No resolvers left after IPv4/IPv6 filtering")

    endpoints = build_endpoints(resolvers, selected_transports)
    config = BenchmarkConfig(rounds=rounds, timeout=timeout, concurrency=concurrency)

    _render_run_config(
        preset=normalized_preset,
        rounds=rounds,
        timeout=timeout,
        concurrency=concurrency,
        endpoint_count=len(endpoints),
        case_count=len(cases),
        stacks=families,
        transports=",".join(t.value for t in selected_transports),
        ai_profile=ai_profile,
        ai_insights=ai_insights,
    )

    total_tests = len(endpoints) * len(cases) * rounds

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeRemainingColumn(),
        console=console,
    ) as progress:
        task_id = progress.add_task("Running DNS tests", total=total_tests)

        def on_result(done: int, total: int) -> None:
            progress.update(task_id, completed=done, total=total)

        outcomes = run_benchmark(config=config, endpoints=endpoints, cases=cases, on_result=on_result)

    stats = aggregate_stats(outcomes)
    if not stats:
        console.print("[red]No results were collected.[/red]")
        raise typer.Exit(code=2)

    ai_analysis: AIAnalysis | None = None
    if ai_insights:
        ai_analysis = analyse_with_ai(stats, ai_profile)

    _render_ranked_table(stats, top=top)
    _render_recommendation(stats, ai_analysis=ai_analysis)
    if ai_analysis is not None:
        _render_ai_profiles(ai_analysis)
        _render_ai_narrative(ai_analysis)
    _render_error_summary(outcomes)

    ended_at = datetime.now(timezone.utc)
    duration = (ended_at - started_at).total_seconds()
    console.print(f"[bold]Completed[/bold] in {duration:.2f}s across {total_tests} tests.")

    if output_json is not None:
        _export_json(
            output=output_json,
            started_at=started_at,
            ended_at=ended_at,
            preset=normalized_preset,
            rounds=rounds,
            timeout=timeout,
            concurrency=concurrency,
            ai_profile=ai_profile,
            ai_analysis=ai_analysis,
            stats=stats,
        )
        console.print(f"JSON report written to [cyan]{output_json}[/cyan]")


@app.command("list-defaults")
def list_defaults_command() -> None:
    """Show built-in resolver targets."""
    table = Table(title="Built-In Resolvers", box=box.SIMPLE)
    table.add_column("Name", style="bold")
    table.add_column("Address")
    table.add_column("Family")
    table.add_column("Notes")

    for resolver in default_resolvers():
        table.add_row(resolver.name, resolver.address, resolver.family.value, resolver.notes)

    console.print(table)


@app.command("generate-template")
def generate_template_command(
    output: Path = typer.Argument(..., help="Where to write sample CSV template."),
) -> None:
    """Generate a CSV template for custom resolver lists."""
    write_template(output)
    console.print(f"Template written to [cyan]{output}[/cyan]")


def _render_live_dashboard(
    stats: list[ResolverStats],
    ai_analysis: AIAnalysis | None,
    iteration: int,
    total_tests: int,
) -> rich.console.Group:
    table = Table(title="Live DNS Resolver Ranking", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("#", justify="right", style="bold")
    table.add_column("Resolver", style="bold")
    table.add_column("IP", style="cyan")
    table.add_column("Stack")
    table.add_column("Proto")
    table.add_column("Score", justify="right")
    table.add_column("Success", justify="right")
    table.add_column("P50 (Median)", justify="right", no_wrap=True)
    table.add_column("P95 (Tail)", justify="right", no_wrap=True)

    visible_stats = stats[:16]
    max_p95 = max((s.p95_ms for s in visible_stats if s.p95_ms is not None), default=0.0)

    for idx, item in enumerate(visible_stats, start=1):
        score = f"{item.score:.2f}"
        p50_col = _render_bar_graph(item.p50_ms, max_p95, color="cyan")
        p95_col = _render_bar_graph(item.p95_ms, max_p95, color="magenta")

        table.add_row(
            str(idx),
            item.endpoint.resolver.name,
            item.endpoint.resolver.address,
            item.endpoint.resolver.family.value,
            item.endpoint.transport.value,
            f"[{_score_style(item.score)}]{score}[/{_score_style(item.score)}]",
            _fmt_pct(item.success_rate),
            p50_col,
            p95_col,
        )

    best = stats[0] if stats else None
    footer_lines = []
    if best is not None:
        footer_lines.append(f"[bold green]Best Overall[/bold green]: {best.endpoint.resolver.name} ({best.endpoint.transport.value}) - score {best.score:.2f}")

    if ai_analysis is not None:
        ai = ai_analysis.selected_winner
        footer_lines.append(f"[bold magenta]AI ({ai_analysis.selected_profile})[/bold magenta]: {ai.resolver_name} ({ai.transport}) - profile {ai.score:.2f}")

    footer_panel = Panel("\n".join(footer_lines), title=f"Iteration: {iteration} | Total Queries: {total_tests}", border_style="blue")
    
    from rich.console import Group
    return Group(table, footer_panel)


import time
from rich.live import Live

@app.command("continuous")
def continuous_command(
    preset: str = typer.Option("standard", help="Benchmark profile: quick, standard, deep, isp, ultra."),
    rounds: int = typer.Option(2, min=1, max=40, help="How many rounds per query case."),
    timeout: float = typer.Option(1.8, min=0.2, max=15.0, help="Per-query timeout in seconds."),
    concurrency: int = typer.Option(120, min=1, max=2000, help="Maximum concurrent DNS queries."),
    transports: str = typer.Option("udp,tcp,dot,doh", help="Comma list: udp, tcp, dot, doh."),
    resolver_file: Path | None = typer.Option(None, exists=True, file_okay=True, dir_okay=False, readable=True, help="Optional custom resolver list (.json, .csv, or plain text)."),
    include_defaults: bool = typer.Option(True, "--include-defaults/--no-defaults", help="Include built-in public resolvers."),
    ai_usecase: str = typer.Option("balanced", help="AI profile: balanced, gaming, reliability, security, enterprise."),
    delay: float = typer.Option(5.0, min=1.0, help="Delay in seconds between testing loops."),
) -> None:
    """Continuously test DNS servers using a live terminal dashboard and auto-detect system capabilities."""
    normalized_preset = preset.strip().lower()
    if normalized_preset not in available_presets():
        raise typer.BadParameter(f"Unknown preset '{preset}'.")
    ai_profile = _resolve_ai_profile(ai_usecase)

    # Auto detect families
    console.print("[cyan]Detecting network routing capabilities...[/cyan]")
    families = _filter_families(ipv4=True, ipv6=True, detect=True)
    selected_transports = parse_transports(transports)
    cases = build_query_preset(normalized_preset)

    resolvers = []
    if include_defaults:
        resolvers.extend(default_resolvers())
    if resolver_file is not None:
        resolvers.extend(load_resolvers(resolver_file))

    resolvers = deduplicate_resolvers([resolver for resolver in resolvers if resolver.family in families])
    endpoints = build_endpoints(resolvers, selected_transports)
    config = BenchmarkConfig(rounds=rounds, timeout=timeout, concurrency=concurrency)

    console.clear()
    iteration = 0
    total_queries = 0

    try:
        with Live(console=console, refresh_per_second=4, screen=True) as live:
            while True:
                iteration += 1
                outcomes = run_benchmark(config=config, endpoints=endpoints, cases=cases)
                total_queries += len(outcomes)
                stats = aggregate_stats(outcomes)

                if stats:
                    ai_analysis = analyse_with_ai(stats, ai_profile)
                    dashboard = _render_live_dashboard(stats, ai_analysis, iteration, total_queries)
                    live.update(dashboard)

                time.sleep(delay)

    except KeyboardInterrupt:
        console.clear()
        console.print(f"[bold green]Continuous benchmark stopped gracefully after {iteration} iterations.[/bold green]")


@app.command("stress")
def stress_command(
    preset: str = typer.Option("standard", help="Benchmark profile: quick, standard, deep, isp, ultra."),
    rounds: int = typer.Option(2, min=1, max=40, help="How many rounds per query case."),
    timeout: float = typer.Option(1.8, min=0.2, max=15.0, help="Per-query timeout in seconds."),
    concurrency: int = typer.Option(120, min=1, max=2000, help="Maximum concurrent DNS queries."),
    transports: str = typer.Option("udp,tcp,dot,doh", help="Comma list: udp, tcp, dot, doh."),
    resolver_file: Path | None = typer.Option(None, exists=True, file_okay=True, dir_okay=False, readable=True, help="Optional custom resolver list (.json, .csv, or plain text)."),
    include_defaults: bool = typer.Option(True, "--include-defaults/--no-defaults", help="Include built-in public resolvers."),
    ai_usecase: str = typer.Option("balanced", help="AI profile: balanced, gaming, reliability, security, enterprise."),
    duration: int = typer.Option(60, min=5, help="Duration in seconds to run the stress test for."),
) -> None:
    """Stress test DNS servers in the background for a specific duration and return the final overall winner."""
    normalized_preset = preset.strip().lower()
    if normalized_preset not in available_presets():
        raise typer.BadParameter(f"Unknown preset '{preset}'.")
    ai_profile = _resolve_ai_profile(ai_usecase)

    # Auto detect families
    console.print("[cyan]Detecting network routing capabilities...[/cyan]")
    families = _filter_families(ipv4=True, ipv6=True, detect=True)
    selected_transports = parse_transports(transports)
    cases = build_query_preset(normalized_preset)

    resolvers = []
    if include_defaults:
        resolvers.extend(default_resolvers())
    if resolver_file is not None:
        resolvers.extend(load_resolvers(resolver_file))

    resolvers = deduplicate_resolvers([resolver for resolver in resolvers if resolver.family in families])
    endpoints = build_endpoints(resolvers, selected_transports)
    config = BenchmarkConfig(rounds=rounds, timeout=timeout, concurrency=concurrency)

    console.clear()
    
    end_time = time.perf_counter() + duration
    iteration = 0
    total_outcomes = []

    try:
        with console.status(f"[bold green]Running internal stress test across {len(endpoints)} targets for {duration} seconds...[/bold green]") as status:
            while time.perf_counter() < end_time:
                iteration += 1
                outcomes = run_benchmark(config=config, endpoints=endpoints, cases=cases)
                total_outcomes.extend(outcomes)
                
                remaining = int(end_time - time.perf_counter())
                if remaining > 0:
                    status.update(f"[bold green]Stress testing... ({remaining}s remaining)[/bold green] [cyan]| iterations: {iteration} | total queries: {len(total_outcomes)}[/cyan]")
                else:
                    status.update(f"[bold green]Finalizing data synthesis from {len(total_outcomes)} total queries...[/bold green]")
        
        console.clear()
        stats = aggregate_stats(total_outcomes)
        if not stats:
            console.print("[red]No successful query outcomes to build a report with.[/red]")
            return

        ai_analysis = analyse_with_ai(stats, ai_profile)
        
        console.print(f"[bold blue]Stress Test Complete![/bold blue] (Duration: {duration}s | Queries: {len(total_outcomes)})")
        console.print(Panel(f"The best overall server across {len(total_outcomes)} consecutive queries was [bold green]{stats[0].endpoint.resolver.name}[/bold green] ([cyan]{stats[0].endpoint.resolver.address}[/cyan]) via [magenta]{stats[0].endpoint.transport.value}[/magenta]", border_style="green", title="Absolute Winner"))
        
        _render_recommendation(stats, ai_analysis)

    except KeyboardInterrupt:
        console.print(f"\n[yellow]Stress test interrupted by user gracefully after {iteration} iterations.[/yellow]")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
