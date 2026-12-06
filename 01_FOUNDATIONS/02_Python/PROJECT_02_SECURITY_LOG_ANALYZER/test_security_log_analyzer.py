
import unittest
import tempfile
import os
from io import StringIO
from contextlib import redirect_stdout

from security_log_analyzer import (
    process_logs,
    analyze_events,
    generate_report,
    contains_control_character
)


class TestCipherNorth(unittest.TestCase):

    # ==================================================
    # LOG VALIDATION TESTS
    # ==================================================

    def test_valid_log_records(self):
        lines = [
            "2026-11-18 08:00:00|user=alice|event=login_success|ip=192.0.2.10",
            "2026-11-18 08:01:00|user=bob|event=login_failed|ip=192.0.2.20"
        ]

        valid, invalid = process_logs_from_lines(lines)

        self.assertEqual(len(valid), 2)
        self.assertEqual(len(invalid), 0)

    def test_incorrect_field_count(self):
        lines = [
            "2026-11-18 08:00:00|user=alice|event=login_success"
        ]

        valid, invalid = process_logs_from_lines(lines)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(invalid), 1)

    def test_invalid_username_field(self):
        lines = [
            "2026-11-18 08:00:00|username=alice|event=login_success|ip=192.0.2.10"
        ]

        valid, invalid = process_logs_from_lines(lines)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(invalid), 1)

    def test_invalid_timestamp(self):
        lines = [
            "not-a-timestamp|user=alice|event=login_success|ip=192.0.2.10"
        ]

        valid, invalid = process_logs_from_lines(lines)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(invalid), 1)

    def test_invalid_ip_address(self):
        lines = [
            "2026-11-18 08:00:00|user=alice|event=login_success|ip=not-an-ip"
        ]

        valid, invalid = process_logs_from_lines(lines)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(invalid), 1)

    def test_unsupported_event(self):
        lines = [
            "2026-11-18 08:00:00|user=alice|event=unknown_event|ip=192.0.2.10"
        ]

        valid, invalid = process_logs_from_lines(lines)

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(invalid), 1)

    def test_blank_lines_are_ignored(self):
        lines = [
            "",
            "   ",
            "2026-11-18 08:00:00|user=alice|event=login_success|ip=192.0.2.10"
        ]

        valid, invalid = process_logs_from_lines(lines)

        self.assertEqual(len(valid), 1)
        self.assertEqual(len(invalid), 0)

    # ==================================================
    # DETECTION RULE 001 AND 002 DATA TESTS
    # ==================================================

    def test_repeated_failed_logins(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.10"),
            make_event("alice", "login_failed", "192.0.2.10"),
            make_event("alice", "login_failed", "192.0.2.10")
        ]

        results = analyze_events(events, [])

        self.assertEqual(results["failed_attempts_by_user"]["alice"], 3)
        self.assertEqual(results["failed_attempts_by_ip"]["192.0.2.10"], 3)

    def test_rule_002_counts_failures_from_different_users_on_same_ip(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.50"),
            make_event("bob", "login_failed", "192.0.2.50"),
            make_event("charlie", "login_failed", "192.0.2.50")
        ]

        results = analyze_events(events, [])

        self.assertEqual(results["failed_attempts_by_ip"]["192.0.2.50"], 3)

    def test_rule_002_keeps_different_ip_counters_separate(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.50"),
            make_event("bob", "login_failed", "192.0.2.50"),
            make_event("charlie", "login_failed", "192.0.2.60"),
            make_event("david", "login_failed", "192.0.2.60")
        ]

        results = analyze_events(events, [])

        self.assertEqual(results["failed_attempts_by_ip"]["192.0.2.50"], 2)
        self.assertEqual(results["failed_attempts_by_ip"]["192.0.2.60"], 2)

    # ==================================================
    # DETECTION RULE 003 TESTS
    # ==================================================

    def test_success_after_repeated_failures(self):
        events = [
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:00:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:02:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:05:00"),
            make_event("bob", "login_success", "192.0.2.20", "2026-11-18 08:08:00")
        ]

        results = analyze_events(events, [])

        self.assertIn("bob", results["successful_after_failures"])
        self.assertEqual(results["successful_after_failures"]["bob"]["failures"], 3)

    def test_failures_outside_rolling_window_do_not_trigger_alert(self):
        events = [
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 07:59:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:00:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:01:00"),
            make_event("bob", "login_success", "192.0.2.20", "2026-11-18 08:10:00")
        ]

        results = analyze_events(events, [])

        self.assertNotIn("bob", results["successful_after_failures"])

    def test_failure_exactly_ten_minutes_before_success_counts(self):
        events = [
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:00:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:05:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:09:00"),
            make_event("bob", "login_success", "192.0.2.20", "2026-11-18 08:10:00")
        ]

        results = analyze_events(events, [])

        self.assertIn("bob", results["successful_after_failures"])
        self.assertEqual(results["successful_after_failures"]["bob"]["failures"], 3)

    def test_all_qualifying_failures_are_counted(self):
        events = [
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:00:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:02:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:04:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:06:00"),
            make_event("bob", "login_success", "192.0.2.20", "2026-11-18 08:08:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(results["successful_after_failures"]["bob"]["failures"], 4)

    def test_failures_from_different_users_are_not_combined(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:00:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:01:00"),
            make_event("bob", "login_failed", "192.0.2.20", "2026-11-18 08:02:00"),
            make_event("alice", "login_success", "192.0.2.10", "2026-11-18 08:03:00"),
            make_event("bob", "login_success", "192.0.2.20", "2026-11-18 08:04:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["successful_after_failures_history"]), 0)

    def test_failures_from_different_ips_count_for_same_user(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:00:00"),
            make_event("alice", "login_failed", "192.0.2.20", "2026-11-18 08:01:00"),
            make_event("alice", "login_failed", "192.0.2.30", "2026-11-18 08:02:00"),
            make_event("alice", "login_success", "192.0.2.40", "2026-11-18 08:03:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["successful_after_failures_history"]), 1)
        self.assertEqual(results["successful_after_failures_history"][0]["failures"], 3)

    def test_successful_login_does_not_erase_cumulative_failure_history(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:00:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:01:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:02:00"),
            make_event("alice", "login_success", "192.0.2.10", "2026-11-18 08:03:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(results["failed_attempts_by_user"]["alice"], 3)
        self.assertEqual(results["successful_logins"], 1)

    def test_separate_attack_sequences_create_separate_alerts(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:00:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:01:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:02:00"),
            make_event("alice", "login_success", "192.0.2.10", "2026-11-18 08:03:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:20:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:21:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:22:00"),
            make_event("alice", "login_success", "192.0.2.10", "2026-11-18 08:23:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["successful_after_failures_history"]), 2)
        self.assertEqual(results["successful_after_failures_history"][0]["timestamp"], "2026-11-18 08:03:00")
        self.assertEqual(results["successful_after_failures_history"][1]["timestamp"], "2026-11-18 08:23:00")

    # ==================================================
    # DETECTION RULE 004 TESTS
    # ==================================================

    def test_multiple_accounts_targeted_by_one_ip(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.99"),
            make_event("bob", "login_failed", "192.0.2.99"),
            make_event("charlie", "login_failed", "192.0.2.99")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["accounts_targeted_by_ip"]["192.0.2.99"]), 3)

    def test_rule_004_repeated_attempts_count_as_one_targeted_account(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.70"),
            make_event("alice", "login_failed", "192.0.2.70"),
            make_event("alice", "login_failed", "192.0.2.70"),
            make_event("alice", "login_failed", "192.0.2.70")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["accounts_targeted_by_ip"]["192.0.2.70"]), 1)
        self.assertIn("alice", results["accounts_targeted_by_ip"]["192.0.2.70"])

    def test_rule_004_tracks_multiple_ips_independently(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.80"),
            make_event("bob", "login_failed", "192.0.2.80"),
            make_event("charlie", "login_failed", "192.0.2.80"),
            make_event("david", "login_failed", "192.0.2.90"),
            make_event("eve", "login_failed", "192.0.2.90"),
            make_event("frank", "login_failed", "192.0.2.90")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["accounts_targeted_by_ip"]["192.0.2.80"]), 3)
        self.assertEqual(len(results["accounts_targeted_by_ip"]["192.0.2.90"]), 3)

    # ==================================================
    # EVENT ORDERING AND TIMESTAMP EDGE CASES
    # ==================================================

    def test_unsorted_events_are_processed_chronologically(self):
        events = [
            make_event("alice", "login_success", "192.0.2.10", "2026-11-18 08:03:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:02:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:00:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:01:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["successful_after_failures_history"]), 1)
        self.assertEqual(results["successful_after_failures_history"][0]["failures"], 3)

    def test_failure_one_second_outside_rolling_window_does_not_count(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 07:59:59"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:00:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:01:00"),
            make_event("alice", "login_success", "192.0.2.10", "2026-11-18 08:10:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["successful_after_failures_history"]), 0)

    def test_same_timestamp_failure_and_success_follow_input_order(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:00:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:01:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:02:00"),
            make_event("alice", "login_failed", "192.0.2.10", "2026-11-18 08:03:00"),
            make_event("alice", "login_success", "192.0.2.10", "2026-11-18 08:03:00")
        ]

        results = analyze_events(events, [])

        self.assertEqual(len(results["successful_after_failures_history"]), 1)
        self.assertEqual(results["successful_after_failures_history"][0]["failures"], 4)

    # ==================================================
    # INVESTIGATION REPORT TESTS
    # ==================================================

    def test_rule_002_report_displays_suspicious_ip_warning(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.50"),
            make_event("bob", "login_failed", "192.0.2.50"),
            make_event("charlie", "login_failed", "192.0.2.50")
        ]

        results = analyze_events(events, [])
        output = capture_report(results)

        self.assertIn("WARNING: 192.0.2.50 generated 3 failed attempts!", output)
        self.assertIn("IP addresses flagged: 1", output)

    def test_rule_002_report_does_not_flag_ip_below_threshold(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.50"),
            make_event("bob", "login_failed", "192.0.2.50")
        ]

        results = analyze_events(events, [])
        output = capture_report(results)

        self.assertNotIn("WARNING: 192.0.2.50 generated", output)
        self.assertIn("No suspicious IP addresses detected.", output)
        self.assertIn("IP addresses flagged: 0", output)

    def test_rule_004_report_displays_password_spraying_warning(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.70"),
            make_event("bob", "login_failed", "192.0.2.70"),
            make_event("charlie", "login_failed", "192.0.2.70")
        ]

        results = analyze_events(events, [])
        output = capture_report(results)

        self.assertIn("WARNING: 192.0.2.70 targeted 3 accounts!", output)
        self.assertIn("Accounts: alice, bob, charlie", output)
        self.assertIn("IP addresses flagged: 1", output)

    def test_rule_004_report_does_not_flag_fewer_than_three_accounts(self):
        events = [
            make_event("alice", "login_failed", "192.0.2.70"),
            make_event("bob", "login_failed", "192.0.2.70"),
            make_event("alice", "login_failed", "192.0.2.70")
        ]

        results = analyze_events(events, [])
        output = capture_report(results)

        self.assertNotIn("WARNING: 192.0.2.70 targeted", output)
        self.assertIn("No IP addresses targeted enough accounts to trigger an alert.", output)
        self.assertIn("IP addresses flagged: 0", output)

    # ==================================================
    # EDGE CASES: EMPTY, INVALID, AND UNEVENTFUL LOGS
    # ==================================================

    def test_empty_log_file_is_processed_safely(self):
        valid_events, invalid_records = process_logs_from_lines([])

        results = analyze_events(valid_events, invalid_records)

        self.assertEqual(valid_events, [])
        self.assertEqual(invalid_records, [])
        self.assertEqual(results["successful_after_failures_history"], [])
        self.assertEqual(results["successful_after_failures"], {})

    def test_all_invalid_records_are_processed_safely(self):
        lines = [
            "this is not a valid log record",
            "2026-11-18 08:00:00|user=alice|event=unknown_event|ip=192.0.2.10",
            "2026-11-18 08:01:00|user=bob|event=login_failed|ip=invalid_ip"
        ]

        valid_events, invalid_records = process_logs_from_lines(lines)
        results = analyze_events(valid_events, invalid_records)

        self.assertEqual(valid_events, [])
        self.assertEqual(len(invalid_records), 3)
        self.assertEqual(results["invalid_records"], 3)
        self.assertEqual(results["successful_after_failures_history"], [])
        self.assertEqual(results["successful_after_failures"], {})

    def test_valid_events_without_suspicious_activity_create_no_alerts(self):
        events = [
            make_event("alice", "login_success", "192.0.2.10"),
            make_event("bob", "login_success", "192.0.2.20"),
            make_event("charlie", "login_failed", "192.0.2.30")
        ]

        results = analyze_events(events, [])

        self.assertEqual(results["successful_after_failures_history"], [])
        self.assertEqual(results["successful_after_failures"], {})
        self.assertEqual(results["failed_attempts_by_user"]["charlie"], 1)

    # ==================================================
    # UNICODE SECURITY TESTS
    # ==================================================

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


# ==================================================
# TEST HELPERS
# ==================================================

def process_logs_from_lines(lines):
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        delete=False
    ) as temporary_file:

        temporary_file.write("\n".join(lines))
        temporary_path = temporary_file.name

    try:
        return process_logs(temporary_path)
    finally:
        os.unlink(temporary_path)


def make_event(
    username,
    event,
    ip_address,
    timestamp="2026-11-18 08:00:00"
):
    return {
        "timestamp": timestamp,
        "username": username,
        "event": event,
        "ip": ip_address
    }


def capture_report(results):
    output = StringIO()

    with redirect_stdout(output):
        generate_report(results)

    return output.getvalue()


if __name__ == "__main__":
    unittest.main(verbosity=2)
