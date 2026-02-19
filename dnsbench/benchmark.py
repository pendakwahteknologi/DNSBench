from __future__ import annotations

import hashlib
import random
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

from dnsbench.models import BenchmarkConfig, Endpoint, QueryOutcome, QueryTask, TestCase, Transport


def _materialize_domain(case: TestCase, token: str) -> str:
    return case.domain.replace("{rand}", token)


def _response_hash(response: dns.message.Message) -> str:
    records: list[str] = []
    for rrset in response.answer:
        rtype = dns.rdatatype.to_text(rrset.rdtype)
        for rdata in rrset:
            records.append(f"{rtype}:{rdata.to_text()}")

    if not records:
        return ""

    raw = "\n".join(sorted(records)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_success(case: TestCase, rcode_text: str) -> bool:
    if case.expect_rcode is not None:
        return rcode_text == case.expect_rcode
    return rcode_text == "NOERROR"


def _run_one(task: QueryTask, timeout: float) -> QueryOutcome:
    domain = _materialize_domain(task.case, task.token)
    query = dns.message.make_query(
        qname=domain,
        rdtype=task.case.rtype,
        use_edns=0,
        want_dnssec=task.case.want_dnssec,
    )

    start = time.perf_counter()
    try:
        tcp_fallback = False
        if task.endpoint.transport is Transport.UDP:
            response = dns.query.udp(
                q=query,
                where=task.endpoint.resolver.address,
                timeout=timeout,
                ignore_unexpected=True,
            )
            if response.flags & dns.flags.TC:
                # Truncated UDP responses require TCP for accurate correctness/latency scoring.
                response = dns.query.tcp(
                    q=query,
                    where=task.endpoint.resolver.address,
                    timeout=timeout,
                )
                tcp_fallback = True
        elif task.endpoint.transport is Transport.TCP:
            response = dns.query.tcp(
                q=query,
                where=task.endpoint.resolver.address,
                timeout=timeout,
            )
        elif task.endpoint.transport is Transport.DOT:
            response = dns.query.tls(
                q=query,
                where=task.endpoint.resolver.address,
                server_hostname=task.endpoint.resolver.dot_name,
                timeout=timeout,
            )
        elif task.endpoint.transport is Transport.DOH:
            response = dns.query.https(
                q=query,
                where=task.endpoint.resolver.doh_url,
                bootstrap_address=task.endpoint.resolver.address,
                timeout=timeout,
            )
        else:
            raise ValueError(f"Unknown transport {task.endpoint.transport}")

        latency_ms = (time.perf_counter() - start) * 1000
        rcode_text = dns.rcode.to_text(response.rcode())
        answer_records = sum(len(rrset) for rrset in response.answer)
        dnssec_ok = task.case.want_dnssec and any(
            rrset.rdtype == dns.rdatatype.RRSIG
            for rrset in [*response.answer, *response.authority]
        )
        edns_ok = response.edns >= 0

        return QueryOutcome(
            endpoint=task.endpoint,
            case=task.case,
            round_no=task.round_no,
            domain_queried=domain,
            success=_is_success(task.case, rcode_text),
            latency_ms=latency_ms,
            rcode=rcode_text,
            timeout=False,
            answer_hash=_response_hash(response),
            answer_records=answer_records,
            dnssec_ok=dnssec_ok,
            edns_ok=edns_ok,
            tcp_fallback=tcp_fallback,
        )
    except dns.exception.Timeout:
        return QueryOutcome(
            endpoint=task.endpoint,
            case=task.case,
            round_no=task.round_no,
            domain_queried=domain,
            success=False,
            latency_ms=None,
            rcode="TIMEOUT",
            timeout=True,
            answer_hash="",
            answer_records=0,
            dnssec_ok=False,
            edns_ok=False,
            error="Query timed out",
        )
    except Exception as exc:  # noqa: BLE001
        return QueryOutcome(
            endpoint=task.endpoint,
            case=task.case,
            round_no=task.round_no,
            domain_queried=domain,
            success=False,
            latency_ms=None,
            rcode="ERROR",
            timeout=False,
            answer_hash="",
            answer_records=0,
            dnssec_ok=False,
            edns_ok=False,
            error=str(exc),
        )


def build_tasks(
    endpoints: list[Endpoint],
    cases: list[TestCase],
    rounds: int,
) -> list[list[QueryTask]]:
    tokens = {}
    for endpoint in endpoints:
        for case in cases:
            tokens[(endpoint, case)] = secrets.token_hex(4)

    rounds_tasks: list[list[QueryTask]] = []
    for round_no in range(1, rounds + 1):
        round_tasks: list[QueryTask] = []
        for endpoint in endpoints:
            for case in cases:
                round_tasks.append(
                    QueryTask(
                        endpoint=endpoint,
                        case=case,
                        round_no=round_no,
                        token=tokens[(endpoint, case)],
                    )
                )
        random.shuffle(round_tasks)
        rounds_tasks.append(round_tasks)

    return rounds_tasks


def run_benchmark(
    config: BenchmarkConfig,
    endpoints: list[Endpoint],
    cases: list[TestCase],
    on_result: Callable[[int, int], None] | None = None,
) -> list[QueryOutcome]:
    rounds_tasks = build_tasks(endpoints=endpoints, cases=cases, rounds=config.rounds)
    total = sum(len(rt) for rt in rounds_tasks)
    completed = 0
    outcomes: list[QueryOutcome] = []

    with ThreadPoolExecutor(max_workers=config.concurrency) as executor:
        for round_tasks in rounds_tasks:
            futures = [executor.submit(_run_one, task, config.timeout) for task in round_tasks]
            for future in as_completed(futures):
                outcomes.append(future.result())
                completed += 1
                if on_result is not None:
                    on_result(completed, total)

    return outcomes
