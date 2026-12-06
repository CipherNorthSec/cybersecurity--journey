
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from security_log_analyzer import (
    process_logs,
    analyze_events,
    generate_report,
    contains_control_character
)


def make_event(timestamp, username, event, ip):
    return {
        "timestamp": timestamp,
        "username": username,
        "event": event,
        "ip": ip
    }


class TestSecurityLogAnalyzerHardening(unittest.TestCase):

    # ==================================================
    # EXISTING HARDENING TESTS
    # ==================================================

    def test_equivalent_ipv6_addresses_are_normalized(self):

        log_content = (
            "2026-01-01 10:00:00|user=alice|event=login_failed|"
            "ip=2001:0db8:0000:0000:0000:0000:0000:0001\n"
            "2026-01-01 10:01:00|user=bob|event=login_failed|"
            "ip=2001:db8::1\n"
        )

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "ipv6_test.log"
            log_path.write_text(log_content, encoding="utf-8")

            valid_events, invalid_records = process_logs(log_path)

        results = analyze_events(valid_events, invalid_records)

        self.assertEqual(len(valid_events), 2)
        self.assertEqual(invalid_records, [])
        self.assertEqual(
            results["failed_attempts_by_ip"],
            {"2001:db8::1": 2}
        )

    def test_report_generation_does_not_mutate_alert_history(self):

        original_history = []

        results = {
            "total_events": 1,
            "successful_logins": 1,
            "failed_logins": 0,
            "invalid_records": 0,
            "failed_attempts_by_user": {},
            "failed_attempts_by_ip": {},
            "successful_after_failures": {
                "alice": {
                    "timestamp": "2026-01-01 10:00:00",
                    "ip": "192.168.1.10",
                    "failures": 3
                }
            },
            "successful_after_failures_history": original_history,
            "accounts_targeted_by_ip": {},
            "invalid_record_details": []
        }

        with redirect_stdout(StringIO()):
            generate_report(results)

        self.assertEqual(original_history, [])
        self.assertEqual(
            results["successful_after_failures_history"],
            []
        )

    def test_expired_failures_do_not_trigger_success_alert(self):

        valid_events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.168.1.10"),
            make_event("2026-01-01 10:01:00", "alice", "login_failed", "192.168.1.10"),
            make_event("2026-01-01 10:02:00", "alice", "login_failed", "192.168.1.10"),
            make_event("2026-01-01 10:13:00", "alice", "login_success", "192.168.1.10")
        ]

        results = analyze_events(valid_events, [])

        self.assertEqual(results["failed_logins"], 3)
        self.assertEqual(results["successful_logins"], 1)
        self.assertEqual(
            results["successful_after_failures_history"],
            []
        )
        self.assertEqual(
            results["successful_after_failures"],
            {}
        )

    def test_permission_error_is_not_silently_suppressed(self):

        with patch(
            "builtins.open",
            side_effect=PermissionError("Access denied")
        ):
            with self.assertRaises(PermissionError):
                process_logs("restricted.log")

    def test_username_with_embedded_tab_is_rejected(self):

        log_content = (
            "2026-01-01 10:00:00|user=ali\tce|"
            "event=login_success|ip=192.0.2.10\n"
        )

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "control_test.log"
            log_path.write_text(log_content, encoding="utf-8")

            valid_events, invalid_records = process_logs(log_path)

        self.assertEqual(valid_events, [])
        self.assertEqual(len(invalid_records), 1)
        self.assertEqual(
            invalid_records[0][1],
            "Username contains a control character"
        )

    def test_username_with_terminal_escape_character_is_rejected(self):

        log_content = (
            "2026-01-01 10:00:00|user=alice\x1b[31m|"
            "event=login_success|ip=192.0.2.10\n"
        )

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "escape_test.log"
            log_path.write_text(log_content, encoding="utf-8")

            valid_events, invalid_records = process_logs(log_path)

        self.assertEqual(valid_events, [])
        self.assertEqual(len(invalid_records), 1)
        self.assertEqual(
            invalid_records[0][1],
            "Username contains a control character"
        )

    def test_legitimate_unicode_and_punctuation_in_username_are_preserved(self):

        expected_username = "José O'Connor-東京"

        log_content = (
            "2026-01-01 10:00:00|user="
            + expected_username
            + "|event=login_success|ip=192.0.2.10\n"
        )

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "unicode_test.log"
            log_path.write_text(log_content, encoding="utf-8")

            valid_events, invalid_records = process_logs(log_path)

        self.assertEqual(len(valid_events), 1)
        self.assertEqual(invalid_records, [])
        self.assertEqual(
            valid_events[0]["username"],
            expected_username
        )

    # ==================================================
    # NEW UNICODE VALIDATION TEST
    # ==================================================

    def test_legitimate_unicode_format_characters_are_not_control_characters(self):

        self.assertFalse(contains_control_character("José"))
        self.assertFalse(contains_control_character("李明"))
        self.assertFalse(contains_control_character("محمد"))
        self.assertFalse(contains_control_character("user\u200dname"))

        self.assertTrue(contains_control_character("user\tname"))
        self.assertTrue(contains_control_character("user\nname"))
        self.assertTrue(contains_control_character("user\x1bname"))

    # ==================================================
    # RULE 001: FAILED LOGINS BY USER
    # ==================================================

    def test_rule_001_detects_three_failures_within_window(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:04:00", "alice", "login_failed", "192.0.2.2"),
            make_event("2026-01-01 10:09:00", "alice", "login_failed", "192.0.2.3")
        ]

        results = analyze_events(events, [])

        alerts = results["failed_login_alerts_by_user"]

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username"], "alice")
        self.assertEqual(alerts[0]["failures"], 3)
        self.assertEqual(alerts[0]["timestamp"], "2026-01-01 10:09:00")

    def test_rule_001_does_not_detect_failures_outside_window(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:05:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:10:01", "alice", "login_failed", "192.0.2.1")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            results["failed_login_alerts_by_user"],
            []
        )

    def test_rule_001_includes_exact_ten_minute_boundary(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:05:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:10:00", "alice", "login_failed", "192.0.2.1")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            len(results["failed_login_alerts_by_user"]),
            1
        )

    def test_rule_001_counts_failures_across_different_ips(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:01:00", "alice", "login_failed", "192.0.2.2"),
            make_event("2026-01-01 10:02:00", "alice", "login_failed", "192.0.2.3")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            len(results["failed_login_alerts_by_user"]),
            1
        )

    # ==================================================
    # RULE 002: FAILED LOGINS BY IP
    # ==================================================

    def test_rule_002_detects_three_failures_from_one_ip(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:02:00", "bob", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:04:00", "charlie", "login_failed", "192.0.2.10")
        ]

        results = analyze_events(events, [])

        alerts = results["failed_login_alerts_by_ip"]

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "192.0.2.10")
        self.assertEqual(alerts[0]["failures"], 3)

    def test_rule_002_does_not_combine_different_ips(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:01:00", "bob", "login_failed", "192.0.2.2"),
            make_event("2026-01-01 10:02:00", "charlie", "login_failed", "192.0.2.3")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            results["failed_login_alerts_by_ip"],
            []
        )

    # ==================================================
    # RULE 004: PASSWORD SPRAYING
    # ==================================================

    def test_rule_004_detects_three_distinct_accounts_within_window(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:04:00", "bob", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:09:00", "charlie", "login_failed", "192.0.2.10")
        ]

        results = analyze_events(events, [])

        alerts = results["password_spraying_alerts_by_ip"]

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "192.0.2.10")
        self.assertEqual(
            set(alerts[0]["accounts"]),
            {"alice", "bob", "charlie"}
        )

    def test_rule_004_repeated_failures_against_one_account_do_not_count_as_spraying(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:01:00", "alice", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:02:00", "alice", "login_failed", "192.0.2.10")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            results["password_spraying_alerts_by_ip"],
            []
        )

    def test_rule_004_does_not_combine_accounts_outside_window(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:05:00", "bob", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:10:01", "charlie", "login_failed", "192.0.2.10")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            results["password_spraying_alerts_by_ip"],
            []
        )

    def test_rule_004_includes_exact_ten_minute_boundary(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:05:00", "bob", "login_failed", "192.0.2.10"),
            make_event("2026-01-01 10:10:00", "charlie", "login_failed", "192.0.2.10")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            len(results["password_spraying_alerts_by_ip"]),
            1
        )

    # ==================================================
    # CHRONOLOGY AND CUMULATIVE STATISTICS
    # ==================================================

    def test_detection_uses_chronological_order(self):

        events = [
            make_event("2026-01-01 10:09:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.2"),
            make_event("2026-01-01 10:04:00", "alice", "login_failed", "192.0.2.3")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            len(results["failed_login_alerts_by_user"]),
            1
        )

    def test_cumulative_statistics_are_preserved_separately(self):

        events = [
            make_event("2026-01-01 10:00:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:05:00", "alice", "login_failed", "192.0.2.1"),
            make_event("2026-01-01 10:10:01", "alice", "login_failed", "192.0.2.1")
        ]

        results = analyze_events(events, [])

        self.assertEqual(
            results["failed_attempts_by_user"],
            {"alice": 3}
        )
        self.assertEqual(
            results["failed_attempts_by_ip"],
            {"192.0.2.1": 3}
        )
        self.assertEqual(results["failed_logins"], 3)

        self.assertEqual(
            results["failed_login_alerts_by_user"],
            []
        )

    def test_dangerous_unicode_formatting_characters_are_rejected(self):

        self.assertTrue(
            contains_control_character("admin\u202Etxt")
        )

        self.assertTrue(
            contains_control_character("user\u2066name")
        )

        self.assertFalse(
            contains_control_character("user\u200Dname")
        )


if __name__ == "__main__":
    unittest.main()