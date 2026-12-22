"""Unit tests for scripts/check_proxy_perf.py deterministic budget gate and A/B comparator."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_proxy_perf  # noqa: E402


def _baseline() -> dict:
    return json.loads((REPO_ROOT / "proxy" / "perf-baseline.json").read_text(encoding="utf-8"))


def _passing_sample() -> dict:
    baseline = _baseline()
    return {
        "rss_mb": 48.0,
        "micro": [
            {
                "name": name,
                "iterations": 100,
                "mean_us": limits["reference_p50_us"],
                "p50_us": limits["reference_p50_us"],
                "p95_us": limits["reference_p50_us"] * 1.1,
                "p99_us": limits["reference_p50_us"] * 1.2,
                "allocs_per_op": limits["max_allocs_per_op"] * 0.5,
                "bytes_per_op": limits["max_bytes_per_op"] * 0.5,
            }
            for name, limits in baseline["micro"].items()
        ],
        "e2e": [
            {
                "name": name,
                "requests": 300,
                "concurrency": 1,
                "wall_ms": 200.0,
                "rps": 1000.0,
                "p50_us": limits["reference_p50_us"],
                "p95_us": limits["reference_p50_us"] * 1.2,
                "p99_us": limits["reference_p50_us"] * 1.4,
                "cpu_us_per_req": limits["reference_cpu_us_per_req"],
                "proxy_allocs_per_req": limits["max_proxy_allocs_per_req"] * 0.85,
                "proxy_bytes_per_req": limits["max_proxy_bytes_per_req"] * 0.85,
                "audit_bytes_per_req": limits["max_audit_bytes_per_req"] * 0.85,
                "origin_accepts": limits["max_origin_accepts"],
            }
            for name, limits in baseline["e2e"].items()
        ],
    }


class CheckProxyPerfTests(unittest.TestCase):
    def test_passing_sample_passes_budgets(self) -> None:
        failures = check_proxy_perf.check_budgets(_baseline(), _passing_sample())
        self.assertEqual(failures, [])

    def test_budget_gate_catches_allocation_audit_and_pooling_regressions(self) -> None:
        sample = _passing_sample()
        sample["e2e"][0]["proxy_allocs_per_req"] = 5000.0
        sample["e2e"][1]["audit_bytes_per_req"] = 6700.0
        sample["e2e"][2]["origin_accepts"] = 300
        failures = check_proxy_perf.check_budgets(_baseline(), sample)
        self.assertEqual(len(failures), 3)
        self.assertTrue(any("proxy_allocs_per_req" in msg for msg in failures))
        self.assertTrue(any("audit_bytes_per_req" in msg for msg in failures))
        self.assertTrue(any("origin_accepts" in msg for msg in failures))

    def test_ab_comparison_flags_timing_and_deterministic_regressions(self) -> None:
        base = _passing_sample()
        pr = copy.deepcopy(base)
        pr["e2e"][0]["p50_us"] *= 1.50
        pr["e2e"][0]["proxy_allocs_per_req"] *= 1.25
        pr["e2e"][1]["origin_accepts"] = 5

        warnings, det = check_proxy_perf.compare_ab(base, pr, timing_threshold_pct=25.0)
        self.assertTrue(any("p50_us" in w for w in warnings))
        self.assertTrue(any("proxy_allocs_per_req" in d for d in det))
        self.assertTrue(any("origin_accepts" in d for d in det))

    def test_cli_main_writes_markdown_and_returns_expected_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cur_path = tmp_path / "cur.json"
            md_path = tmp_path / "summary.md"
            cur_path.write_text(json.dumps(_passing_sample()), encoding="utf-8")

            rc = check_proxy_perf.main(
                [
                    "--current",
                    str(cur_path),
                    "--baseline",
                    str(REPO_ROOT / "proxy" / "perf-baseline.json"),
                    "--markdown-out",
                    str(md_path),
                ]
            )
            self.assertEqual(rc, 0)
            summary = md_path.read_text(encoding="utf-8")
            self.assertIn("**Status:** `PASS`", summary)
            self.assertIn("plain_h1_keepalive", summary)

    def test_null_rss_and_fail_on_ab_timing_report_consistent_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base_sample = _passing_sample()
            cur_sample = copy.deepcopy(base_sample)
            cur_sample["rss_mb"] = None
            cur_sample["e2e"][0]["p50_us"] *= 1.60

            base_path = tmp_path / "base.json"
            cur_path = tmp_path / "cur.json"
            md_path = tmp_path / "summary.md"
            base_path.write_text(json.dumps(base_sample), encoding="utf-8")
            cur_path.write_text(json.dumps(cur_sample), encoding="utf-8")

            rc = check_proxy_perf.main(
                [
                    "--current",
                    str(cur_path),
                    "--base",
                    str(base_path),
                    "--fail-on-ab-timing",
                    "--markdown-out",
                    str(md_path),
                ]
            )
            self.assertEqual(rc, 1)
            summary = md_path.read_text(encoding="utf-8")
            self.assertIn("**Status:** `FAIL`", summary)
            self.assertIn("**RSS:** n/a", summary)

    def test_nan_negative_and_missing_metrics_fail_budgets(self) -> None:
        sample = _passing_sample()
        sample["e2e"][0]["proxy_allocs_per_req"] = float("nan")
        sample["e2e"][1]["audit_bytes_per_req"] = -5.0
        del sample["e2e"][2]["origin_accepts"]
        sample["micro"][0]["allocs_per_op"] = None
        failures = check_proxy_perf.check_budgets(_baseline(), sample)
        self.assertEqual(len(failures), 4, failures)
        self.assertTrue(all("missing or non-finite" in f for f in failures))

    def test_ab_catches_dropped_scenarios_micro_and_zero_to_nonzero(self) -> None:
        base = _passing_sample()
        base["micro"][0]["allocs_per_op"] = 0.0
        pr = copy.deepcopy(base)
        pr["micro"][0]["allocs_per_op"] = 2.0
        pr["e2e"][0]["proxy_bytes_per_req"] *= 1.25
        pr["e2e"].pop()

        _, det = check_proxy_perf.compare_ab(base, pr, timing_threshold_pct=25.0)
        self.assertTrue(any("regressed from 0 ->" in d for d in det), det)
        self.assertTrue(any("proxy_bytes_per_req" in d for d in det), det)
        self.assertTrue(any("dropped from current benchmark output" in d for d in det), det)

    def test_cli_requires_baseline_or_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cur_path = Path(tmp) / "cur.json"
            cur_path.write_text(json.dumps(_passing_sample()), encoding="utf-8")
            with self.assertRaises(SystemExit) as ctx:
                check_proxy_perf.main(["--current", str(cur_path)])
            self.assertEqual(ctx.exception.code, 2)

    def test_ab_rejects_duplicate_and_unnamed_rows_in_both_runs(self) -> None:
        for section in ("micro", "e2e"):
            for source in ("base", "current"):
                for unnamed in (False, True):
                    with self.subTest(section=section, source=source, unnamed=unnamed):
                        base = _passing_sample()
                        current = copy.deepcopy(base)
                        sample = base if source == "base" else current
                        duplicate = copy.deepcopy(sample[section][0])
                        if unnamed:
                            del duplicate["name"]
                        else:
                            # The last duplicate would hide the changed counter.
                            metric = "allocs_per_op" if section == "micro" else "proxy_allocs_per_req"
                            sample[section][0][metric] *= 2
                        sample[section].append(duplicate)
                        _, failures = check_proxy_perf.compare_ab(base, current, 25.0)
                        self.assertTrue(
                            any(f"in {source} benchmark output" in failure for failure in failures),
                            failures,
                        )

    def test_cli_reports_invalid_counters_without_losing_failure_summary(self) -> None:
        sample = _passing_sample()
        sample["micro"][0]["allocs_per_op"] = None
        sample["micro"][0]["p50_us"] = None
        del sample["micro"][1]["bytes_per_op"]
        del sample["e2e"][0]["name"]
        with tempfile.TemporaryDirectory() as tmp:
            current_path = Path(tmp) / "current.json"
            markdown_path = Path(tmp) / "summary.md"
            current_path.write_text(json.dumps(sample), encoding="utf-8")
            result = check_proxy_perf.main(
                ["--current", str(current_path), "--baseline",
                 str(REPO_ROOT / "proxy" / "perf-baseline.json"),
                 "--markdown-out", str(markdown_path)]
            )
            self.assertEqual(result, 1)
            summary = markdown_path.read_text(encoding="utf-8")
            self.assertIn("**Status:** `FAIL`", summary)
            self.assertIn("### Budget Failures", summary)
            self.assertIn("<missing name>", summary)
            self.assertIn("n/a", summary)


if __name__ == "__main__":
    unittest.main()
