"""Behavior checks for preserved detection functions and the actual pipeline."""
from datetime import datetime, timedelta
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "detection"))
from login_detection import detect_bruteforce_fast, detect_bruteforce, detect_bruteforce_ip, detect_login_injection
from advanced_detection import detect_offboarded_access, detect_unauthorized_access
from scoring import calculate_risk_score
from scripts.run_demo import execute_case, validate

NOW = datetime(2026, 10, 26, 2, 14, 50)


def failed_rows(count=5, spacing=1):
    return [dict(time=(NOW - timedelta(seconds=i * spacing)).strftime("%Y-%m-%d %H:%M:%S"),
                 user="demo_active", src_ip="192.0.2.20", action="login", result="fail")
            for i in range(count)]


class DetectionRules(unittest.TestCase):
    def test_fast_five_in_window(self):
        self.assertTrue(detect_bruteforce_fast(failed_rows(), "demo_active", now=NOW))

    def test_fast_four_below_threshold(self):
        self.assertFalse(detect_bruteforce_fast(failed_rows(4), "demo_active", now=NOW))

    def test_fast_spread_over_window(self):
        self.assertFalse(detect_bruteforce_fast(failed_rows(spacing=2), "demo_active", now=NOW))

    def test_old_failures_excluded(self):
        self.assertFalse(detect_bruteforce(failed_rows(), "demo_active", now=NOW + timedelta(minutes=11)))

    def test_ip_multiple_accounts(self):
        rows = failed_rows()
        rows[-1]["user"] = "demo_other"
        self.assertTrue(detect_bruteforce_ip(rows, "192.0.2.20", now=NOW))

    def test_single_account_not_ip_spray(self):
        self.assertFalse(detect_bruteforce_ip(failed_rows(), "192.0.2.20", now=NOW))

    def test_retired_access_after_date(self):
        person = {"user": "demo_retired", "퇴사일시": "2026-10-25T00:00:00"}
        self.assertTrue(detect_offboarded_access({"user": "demo_retired", "time": "2026-10-26 10:00:00"}, person))
        self.assertFalse(detect_offboarded_access({"user": "demo_retired", "time": "2026-10-24 10:00:00"}, person))

    def test_allowed_action(self):
        self.assertFalse(detect_unauthorized_access({"user": "demo", "action": "view"}, {"demo": ["reader"]}, {"reader": ["view"]}))

    def test_disallowed_action(self):
        self.assertTrue(detect_unauthorized_access({"user": "demo", "action": "change"}, {"demo": ["reader"]}, {"reader": ["view"]}))

    def test_injection_pattern(self):
        self.assertTrue(detect_login_injection("demo_user' --"))

    def test_normal_or_single_marker_input(self):
        self.assertFalse(detect_login_injection("demo_active"))
        self.assertFalse(detect_login_injection("o'example"))

    def test_score_cap(self):
        self.assertEqual(calculate_risk_score(["a", "b"], {"a": 80, "b": 70}), 100)


class PipelineReplay(unittest.TestCase):
    def test_four_scenarios(self):
        for name in ["bruteforce", "offboarded", "unauthorized", "sql_injection"]:
            with self.subTest(scenario=name):
                validate(execute_case(name))

    def test_normal_control(self):
        validate(execute_case("normal"))

    def test_different_accesses_not_merged(self):
        result = execute_case("separate_accesses")
        validate(result)
        self.assertEqual(sorted(row["risk_score"] for row in result["detections"]), [15, 80])

    def test_repeat_does_not_duplicate(self):
        result = execute_case("offboarded", repeat=2)
        validate(result)
        self.assertEqual(len(result["detections"]), 1)
        self.assertEqual(result["detections"][0]["risk_score"], 85)


if __name__ == "__main__":
    unittest.main()
