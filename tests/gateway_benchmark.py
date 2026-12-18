"""Opt-in measurements on the disposable, genuinely provisioned PostgreSQL fixture."""

import json
import os
import platform
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from uuid import uuid4


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = (len(ordered) - 1) * fraction
    left = int(index)
    right = min(left + 1, len(ordered) - 1)
    return round(ordered[left] + (ordered[right] - ordered[left]) * (index - left), 3)


def measure(operation: Any, company: str, engine: Any) -> None:
    phase = os.environ.get("XARIONIX_GATEWAY_BENCHMARK")
    if phase not in {"before", "after"}:
        return
    rows = []
    run = uuid4().hex
    target = Path(__file__).resolve().parents[1] / "reports" / f"gateway-benchmark-{phase}.json"
    target.parent.mkdir(exist_ok=True)
    info = engine.call("GET", "/info")
    report = {
        "phase": phase,
        "driver": platform.platform(),
        "runtime": {k: info[k] for k in ("NCPU", "MemTotal", "CgroupVersion", "ServerVersion")},
        "transport": "private SSH Unix socket forwarding to native rootless engine",
        "warmup": 1,
        "p99_note": "Diagnostic only with 30 samples",
        "measurements": rows,
    }

    def save():
        target.write_text(json.dumps(report, indent=2) + "\n")

    def once(item: tuple[str, int]) -> tuple[float, int, str | None]:
        op, index = item
        body = {"name": f"benchmark-{run}-{index}"} if op == "items-create" else {}
        # Authentication acquisition/refresh belongs to setup, not Gateway latency.
        request = operation.prepare() if hasattr(operation, "prepare") else operation
        start = time.monotonic()
        response = request("alice", company, op, body)
        elapsed = (time.monotonic() - start) * 1000
        code = None
        if response.status_code != 200:
            detail = response.json().get("detail", {})
            code = detail.get("code") if isinstance(detail, dict) else "http_error"
        return elapsed, response.status_code, code

    # There is deliberately no retry, especially for writes with uncertain outcomes.
    for kind in ("status-read", "items-read", "items-create"):
        warmup = once((kind, -1))
        samples = [once((kind, i)) for i in range(30)]
        successes = [duration for duration, status, _ in samples if status == 200]
        rows.append(
            {
                "operation": kind,
                "concurrency": 1,
                "samples": len(samples),
                "successes": len(successes),
                "status_counts": dict(Counter(status for _, status, _ in samples)),
                "error_codes": dict(Counter(code for _, _, code in samples if code)),
                "warmup_ms": round(warmup[0], 3),
                "warmup_status": warmup[1],
                "warmup_error": warmup[2],
                "p50_ms": percentile(successes, 0.5),
                "p95_ms": percentile(successes, 0.95),
                "p99_ms": percentile(successes, 0.99),
            }
        )
        save()
        print(f"Benchmark {phase}: {kind}, {len(successes)}/30 successful", flush=True)
    for clients in (1, 2, 4, 8, 16):
        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=clients) as pool:
            samples = list(pool.map(once, [("status-read", i) for i in range(32)]))
        elapsed = time.monotonic() - start
        durations = [duration for duration, status, _ in samples if status == 200]
        rows.append(
            {
                "operation": "status-read",
                "concurrency": clients,
                "samples": len(samples),
                "successes": len(durations),
                "status_counts": dict(Counter(status for _, status, _ in samples)),
                "error_codes": dict(Counter(code for _, _, code in samples if code)),
                "p50_ms": percentile(durations, 0.5),
                "p95_ms": percentile(durations, 0.95),
                "p99_ms": percentile(durations, 0.99),
                "successes_per_second": round(len(durations) / elapsed, 3),
            }
        )
        save()
        print(f"Benchmark {phase}: concurrency {clients}, {len(durations)}/32 successful", flush=True)
    save()
    assert all(row["successes"] == 30 for row in rows[:3]), "Warm baseline contains failures"
