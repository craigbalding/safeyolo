#!/usr/bin/env python3
"""Check SafeYolo proxy_baseline --json output against deterministic budgets and/or a paired A/B base run.

Deterministic counters (`proxy_allocs_per_req`, `proxy_bytes_per_req`,
`audit_bytes_per_req`, `origin_accepts`, micro `allocs_per_op`/`bytes_per_op`)
are enforced as hard budget gates. Wall-clock and CPU timings are compared
paired A/B when `--base` is provided.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any


def _is_valid_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def _index_by_name(rows: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    indexed: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    for row in rows:
        name = row.get("name")
        if not isinstance(name, str) or not name:
            duplicates.append("<missing name>")
            continue
        if name in indexed:
            duplicates.append(name)
        indexed[name] = row
    return indexed, duplicates


def check_budgets(baseline: dict[str, Any], current: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    micro_cur, micro_dups = _index_by_name(current.get("micro", []))
    for dup in micro_dups:
        failures.append(f"micro `{dup}` duplicated or unnamed in current benchmark output")
    for name, limits in baseline.get("micro", {}).items():
        row = micro_cur.get(name)
        if row is None:
            failures.append(f"micro `{name}` missing from current benchmark output")
            continue
        for limit_key, metric_key in (
            ("max_allocs_per_op", "allocs_per_op"),
            ("max_bytes_per_op", "bytes_per_op"),
        ):
            if limit_key not in limits:
                continue
            val = row.get(metric_key)
            limit = limits[limit_key]
            if not _is_valid_number(val):
                failures.append(f"micro `{name}` {metric_key}={val!r} is missing or non-finite")
            elif val > limit:
                failures.append(
                    f"micro `{name}` {metric_key}={val:.2f} exceeded budget {limit:.2f}"
                )

    e2e_cur, e2e_dups = _index_by_name(current.get("e2e", []))
    for dup in e2e_dups:
        failures.append(f"e2e `{dup}` duplicated or unnamed in current benchmark output")
    for name, limits in baseline.get("e2e", {}).items():
        row = e2e_cur.get(name)
        if row is None:
            failures.append(f"e2e `{name}` missing from current benchmark output")
            continue
        for limit_key, metric_key in (
            ("max_proxy_allocs_per_req", "proxy_allocs_per_req"),
            ("max_proxy_bytes_per_req", "proxy_bytes_per_req"),
            ("max_audit_bytes_per_req", "audit_bytes_per_req"),
            ("max_origin_accepts", "origin_accepts"),
        ):
            if limit_key not in limits:
                continue
            val = row.get(metric_key)
            limit = limits[limit_key]
            if not _is_valid_number(val):
                failures.append(f"e2e `{name}` {metric_key}={val!r} is missing or non-finite")
            elif val > limit:
                failures.append(
                    f"e2e `{name}` {metric_key}={val:.1f} exceeded budget {limit:.1f}"
                )
    return failures


def _compare_metric(
    kind: str,
    name: str,
    metric: str,
    prev_val: Any,
    cur_val: Any,
    tol_pct: float,
    out: list[str],
) -> None:
    if not _is_valid_number(prev_val) or not _is_valid_number(cur_val):
        out.append(f"{kind} `{name}` {metric} has invalid value ({prev_val!r} -> {cur_val!r})")
        return
    if prev_val == 0:
        if cur_val > 0:
            out.append(f"{kind} `{name}` {metric} regressed from 0 -> {cur_val:.2f}")
        return
    pct = ((cur_val - prev_val) / prev_val) * 100.0
    if pct > tol_pct:
        out.append(
            f"{kind} `{name}` {metric} regressed +{pct:.1f}% ({prev_val:.1f} -> {cur_val:.1f}, threshold +{tol_pct:.1f}%)"
        )


def compare_ab(
    base: dict[str, Any],
    current: dict[str, Any],
    timing_threshold_pct: float,
) -> tuple[list[str], list[str]]:
    """Compare a paired A/B run on the same runner.

    Returns `(warnings, deterministic_regressions)`.
    """
    warnings: list[str] = []
    det_regressions: list[str] = []

    base_micro, base_dups = _index_by_name(base.get("micro", []))
    cur_micro, cur_dups = _index_by_name(current.get("micro", []))
    for source, duplicates in (("base", base_dups), ("current", cur_dups)):
        for name in duplicates:
            det_regressions.append(f"micro `{name}` duplicated or unnamed in {source} benchmark output")
    for name, prev in base_micro.items():
        cur = cur_micro.get(name)
        if cur is None:
            det_regressions.append(f"micro `{name}` dropped from current benchmark output")
            continue
        _compare_metric(
            "micro", name, "p50_us", prev.get("p50_us"), cur.get("p50_us"), timing_threshold_pct, warnings
        )
        for metric, tol_pct in (("allocs_per_op", 10.0), ("bytes_per_op", 10.0)):
            _compare_metric(
                "micro", name, metric, prev.get(metric), cur.get(metric), tol_pct, det_regressions
            )

    base_e2e, base_dups = _index_by_name(base.get("e2e", []))
    cur_e2e, cur_dups = _index_by_name(current.get("e2e", []))
    for source, duplicates in (("base", base_dups), ("current", cur_dups)):
        for name in duplicates:
            det_regressions.append(f"e2e `{name}` duplicated or unnamed in {source} benchmark output")
    for name, prev in base_e2e.items():
        cur = cur_e2e.get(name)
        if cur is None:
            det_regressions.append(f"e2e `{name}` dropped from current benchmark output")
            continue
        for metric in ("p50_us", "cpu_us_per_req"):
            _compare_metric(
                "e2e", name, metric, prev.get(metric), cur.get(metric), timing_threshold_pct, warnings
            )
        for metric, tol_pct in (
            ("proxy_allocs_per_req", 10.0),
            ("proxy_bytes_per_req", 10.0),
            ("audit_bytes_per_req", 5.0),
        ):
            _compare_metric(
                "e2e", name, metric, prev.get(metric), cur.get(metric), tol_pct, det_regressions
            )
        prev_accepts = prev.get("origin_accepts")
        cur_accepts = cur.get("origin_accepts")
        if not _is_valid_number(prev_accepts) or not _is_valid_number(cur_accepts):
            det_regressions.append(
                f"e2e `{name}` origin_accepts has invalid value ({prev_accepts!r} -> {cur_accepts!r})"
            )
        elif cur_accepts > prev_accepts:
            det_regressions.append(
                f"e2e `{name}` origin_accepts increased ({prev_accepts} -> {cur_accepts})"
            )
    return warnings, det_regressions


def _fmt_delta(cur: Any, prev: Any) -> str:
    if not _is_valid_number(cur) or not _is_valid_number(prev) or prev == 0:
        return ""
    pct = ((cur - prev) / prev) * 100.0
    sign = "+" if pct > 0 else ""
    return f" ({sign}{pct:.1f}%)"


def _fmt_number(value: Any, precision: int) -> str:
    return f"{value:.{precision}f}" if _is_valid_number(value) else "n/a"


def render_markdown(
    current: dict[str, Any],
    baseline: dict[str, Any] | None,
    base: dict[str, Any] | None,
    budget_failures: list[str],
    ab_warnings: list[str],
    ab_det_regressions: list[str],
    failed: bool,
) -> str:
    lines: list[str] = ["## SafeYolo Proxy Performance Gate", ""]
    status = "FAIL" if failed else "PASS"
    rss = current.get("rss_mb")
    rss_str = f"{rss:.1f} MiB" if _is_valid_number(rss) else "n/a"
    lines.append(f"**Status:** `{status}` | **RSS:** {rss_str}")
    lines.append("")

    base_e2e, _ = _index_by_name(base.get("e2e", [])) if base else ({}, [])
    budget_e2e = baseline.get("e2e", {}) if baseline else {}

    lines.append(
        "| Workload | p50 (ms) | RPS | CPU (us/req) | Proxy Allocs (budget) | Audit B/req (budget) | Accepts |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for row in current.get("e2e", []):
        name = row.get("name", "<missing name>")
        prev = base_e2e.get(name)
        lim = budget_e2e.get(name, {})
        p50_ms = row["p50_us"] / 1000.0 if _is_valid_number(row.get("p50_us")) else float("nan")
        p50_s = f"{p50_ms:.2f}{_fmt_delta(row.get('p50_us'), prev.get('p50_us') if prev else None)}"
        cpu_val = row.get("cpu_us_per_req")
        cpu_s = (
            f"{cpu_val:.0f}{_fmt_delta(cpu_val, prev.get('cpu_us_per_req') if prev else None)}"
            if _is_valid_number(cpu_val)
            else "n/a"
        )
        alloc_lim = f" / {lim['max_proxy_allocs_per_req']:.0f}" if "max_proxy_allocs_per_req" in lim else ""
        audit_lim = f" / {lim['max_audit_bytes_per_req']:.0f}" if "max_audit_bytes_per_req" in lim else ""
        rps_val = row.get("rps")
        rps_s = f"{rps_val:.0f}" if _is_valid_number(rps_val) else "n/a"
        alloc_val = row.get("proxy_allocs_per_req")
        alloc_s = f"{alloc_val:.0f}" if _is_valid_number(alloc_val) else f"{alloc_val!r}"
        audit_val = row.get("audit_bytes_per_req")
        audit_s = f"{audit_val:.0f}" if _is_valid_number(audit_val) else f"{audit_val!r}"
        lines.append(
            f"| `{name}` | {p50_s} | {rps_s} | {cpu_s} | "
            f"{alloc_s}{alloc_lim} | "
            f"{audit_s}{audit_lim} | {row.get('origin_accepts')} |"
        )

    if current.get("micro"):
        lines.extend(["", "### Microbenchmarks", "", "| Benchmark | p50 (us) | Allocs/op | Bytes/op |", "|---|---:|---:|---:|"])
        for row in current["micro"]:
            lines.append(
                f"| `{row.get('name', '<missing name>')}` | {_fmt_number(row.get('p50_us'), 3)} | "
                f"{_fmt_number(row.get('allocs_per_op'), 2)} | {_fmt_number(row.get('bytes_per_op'), 1)} |"
            )

    if budget_failures:
        lines.extend(["", "### Budget Failures", ""])
        lines.extend(f"- {item}" for item in budget_failures)
    if ab_det_regressions:
        lines.extend(["", "### Paired A/B Deterministic Regressions", ""])
        lines.extend(f"- {item}" for item in ab_det_regressions)
    if ab_warnings:
        lines.extend(["", "### Paired A/B Timing Advisories", ""])
        lines.extend(f"- {item}" for item in ab_warnings)

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current", type=Path, required=True, help="Path to proxy_baseline --json output")
    parser.add_argument("--baseline", type=Path, help="Path to checked-in proxy/perf-baseline.json budgets")
    parser.add_argument("--base", type=Path, help="Optional paired A/B base proxy_baseline --json output")
    parser.add_argument("--fail-on-ab-timing", action="store_true", help="Fail if paired A/B wall/CPU timing regresses")
    parser.add_argument("--markdown-out", type=Path, help="Optional path to write Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    args = parser.parse_args(argv)

    if not args.baseline and not args.base:
        parser.error("at least one of --baseline or --base is required")

    current = json.loads(args.current.read_text(encoding="utf-8"))
    baseline = json.loads(args.baseline.read_text(encoding="utf-8")) if args.baseline else None
    base = json.loads(args.base.read_text(encoding="utf-8")) if args.base else None

    budget_failures = check_budgets(baseline, current) if baseline else []
    timing_threshold = float(baseline.get("ab_timing_regression_pct", 25.0)) if baseline else 25.0
    ab_warnings, ab_det_regressions = (
        compare_ab(base, current, timing_threshold) if base else ([], [])
    )
    failed = bool(budget_failures or ab_det_regressions or (args.fail_on_ab_timing and ab_warnings))

    markdown = render_markdown(
        current, baseline, base, budget_failures, ab_warnings, ab_det_regressions, failed=failed
    )
    print(markdown)
    if args.markdown_out:
        with args.markdown_out.open("a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
