from __future__ import annotations

from dataclasses import dataclass

from dnsbench.models import ResolverStats


AI_PROFILES: tuple[str, ...] = (
    "balanced",
    "gaming",
    "reliability",
    "security",
    "enterprise",
)


def available_ai_profiles() -> tuple[str, ...]:
    return AI_PROFILES


@dataclass(frozen=True)
class AIProfileWinner:
    profile: str
    resolver_name: str
    address: str
    family: str
    transport: str
    score: float
    base_score: float


@dataclass(frozen=True)
class AIAnomaly:
    resolver_name: str
    address: str
    transport: str
    risk: float
    reason: str


@dataclass(frozen=True)
class AIAnalysis:
    selected_profile: str
    confidence: float
    selected_winner: AIProfileWinner
    profile_winners: list[AIProfileWinner]
    anomalies: list[AIAnomaly]
    narrative: list[str]


def _range(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    return min(values), max(values)


def _scale(value: float, bounds: tuple[float, float], inverse: bool = False) -> float:
    low, high = bounds
    if high <= low:
        return 0.5
    unit = (value - low) / (high - low)
    if inverse:
        unit = 1.0 - unit
    return max(0.0, min(1.0, unit))


def _profile_score(
    *,
    profile: str,
    base_score: float,
    latency_quality: float,
    tail_quality: float,
    reliability_quality: float,
    stability_quality: float,
    security_quality: float,
) -> float:
    if profile == "balanced":
        return base_score
    if profile == "gaming":
        return 100.0 * (
            0.50 * latency_quality
            + 0.25 * tail_quality
            + 0.25 * reliability_quality
        )
    if profile == "reliability":
        return 100.0 * (
            0.65 * reliability_quality
            + 0.20 * stability_quality
            + 0.15 * latency_quality
        )
    if profile == "security":
        return 100.0 * (
            0.65 * security_quality
            + 0.25 * reliability_quality
            + 0.10 * latency_quality
        )
    if profile == "enterprise":
        return 100.0 * (
            0.35 * reliability_quality
            + 0.25 * latency_quality
            + 0.20 * stability_quality
            + 0.20 * security_quality
        )
    raise ValueError(f"Unsupported profile '{profile}'")


def _confidence(selected_scores: list[float], total_queries: int, timeout_rate: float) -> float:
    if not selected_scores:
        return 0.0

    top = selected_scores[0]
    second = selected_scores[1] if len(selected_scores) > 1 else top - 8.0
    gap = max(0.0, top - second)
    sample_factor = min(1.0, total_queries / 240.0)

    raw = (
        54.0
        + gap * 1.8
        + sample_factor * 20.0
        - timeout_rate * 0.30
    )
    return max(25.0, min(99.0, raw))


def analyse_with_ai(stats: list[ResolverStats], selected_profile: str) -> AIAnalysis:
    if not stats:
        raise ValueError("No resolver stats provided")
    if selected_profile not in AI_PROFILES:
        supported = ", ".join(AI_PROFILES)
        raise ValueError(f"Unknown AI profile '{selected_profile}'. Choose one of: {supported}.")

    p50_bounds = _range([item.p50_ms for item in stats])
    jitter_bounds = _range([item.jitter_ms for item in stats])
    timeout_bounds = _range([item.timeout_rate for item in stats])
    fallback_bounds = _range([item.tcp_fallback_rate for item in stats])

    profile_rankings: dict[str, list[tuple[ResolverStats, float]]] = {profile: [] for profile in AI_PROFILES}
    anomalies: list[AIAnomaly] = []

    for item in stats:
        latency_quality = _scale(item.p50_ms, p50_bounds, inverse=True)
        tail_quality = _scale(item.jitter_ms, jitter_bounds, inverse=True)
        reliability_quality = (
            0.70 * (item.success_rate / 100.0)
            + 0.20 * (1.0 - (item.timeout_rate / 100.0))
            + 0.10 * item.consistency
        )
        stability_quality = (
            0.60 * (item.stability_score / 100.0)
            + 0.20 * tail_quality
            + 0.20 * (1.0 - _scale(item.timeout_rate, timeout_bounds))
        )
        security_quality = (
            0.45 * (item.nxdomain_accuracy / 100.0)
            + 0.40 * item.dnssec_support
            + 0.15 * item.edns_support
        )

        for profile in AI_PROFILES:
            profile_rankings[profile].append(
                (
                    item,
                    _profile_score(
                        profile=profile,
                        base_score=item.score,
                        latency_quality=latency_quality,
                        tail_quality=tail_quality,
                        reliability_quality=reliability_quality,
                        stability_quality=stability_quality,
                        security_quality=security_quality,
                    ),
                )
            )

        risk = (
            0.35 * _scale(item.timeout_rate, timeout_bounds)
            + 0.25 * (1.0 - item.consistency)
            + 0.25 * _scale(item.jitter_ms, jitter_bounds)
            + 0.15 * _scale(item.tcp_fallback_rate, fallback_bounds)
        )

        if risk >= 0.55:
            if item.timeout_rate >= 10.0:
                reason = "high timeout rate"
            elif item.jitter_ms >= 40.0:
                reason = "high jitter/tail latency"
            elif item.consistency < 0.85:
                reason = "inconsistent answers across rounds"
            else:
                reason = "unstable mixed behaviour"

            anomalies.append(
                AIAnomaly(
                    resolver_name=item.endpoint.resolver.name,
                    address=item.endpoint.resolver.address,
                    transport=item.endpoint.transport.value,
                    risk=risk * 100.0,
                    reason=reason,
                )
            )

    for profile in AI_PROFILES:
        profile_rankings[profile].sort(
            key=lambda pair: (
                -pair[1],
                -pair[0].success_rate,
                pair[0].p50_ms,
            )
        )

    profile_winners: list[AIProfileWinner] = []
    for profile in AI_PROFILES:
        item, score = profile_rankings[profile][0]
        profile_winners.append(
            AIProfileWinner(
                profile=profile,
                resolver_name=item.endpoint.resolver.name,
                address=item.endpoint.resolver.address,
                family=item.endpoint.resolver.family.value,
                transport=item.endpoint.transport.value,
                score=score,
                base_score=item.score,
            )
        )

    selected_item, selected_score = profile_rankings[selected_profile][0]
    selected_winner = AIProfileWinner(
        profile=selected_profile,
        resolver_name=selected_item.endpoint.resolver.name,
        address=selected_item.endpoint.resolver.address,
        family=selected_item.endpoint.resolver.family.value,
        transport=selected_item.endpoint.transport.value,
        score=selected_score,
        base_score=selected_item.score,
    )
    confidence = _confidence(
        selected_scores=[score for _, score in profile_rankings[selected_profile][:2]],
        total_queries=selected_item.total_queries,
        timeout_rate=selected_item.timeout_rate,
    )

    narrative = [
        (
            f"AI profile '{selected_profile}' selects "
            f"{selected_winner.resolver_name} ({selected_winner.address}, {selected_winner.transport}) "
            f"with profile score {selected_winner.score:.2f}."
        ),
        (
            f"Confidence {confidence:.1f}% from score separation, sample depth "
            f"({selected_item.total_queries} queries), and error behaviour."
        ),
    ]
    if anomalies:
        narrative.append(f"{len(anomalies)} endpoint(s) flagged for instability risk.")
    else:
        narrative.append("No high-risk anomalies detected in this run.")

    anomalies = sorted(anomalies, key=lambda item: item.risk, reverse=True)
    return AIAnalysis(
        selected_profile=selected_profile,
        confidence=confidence,
        selected_winner=selected_winner,
        profile_winners=profile_winners,
        anomalies=anomalies[:8],
        narrative=narrative,
    )
