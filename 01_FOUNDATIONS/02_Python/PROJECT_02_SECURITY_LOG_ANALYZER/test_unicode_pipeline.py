
import os
import tempfile
import unittest

from security_log_analyzer import process_logs


class TestUnicodeUsernamePipeline(unittest.TestCase):

    def process_test_record(self, username):

        log_record = (
            "2026-11-18 08:00:00"
            f"|user={username}"
            "|event=login_success"
            "|ip=192.0.2.10"
        )

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            delete=False
        ) as temporary_file:

            temporary_file.write(log_record)
            temporary_path = temporary_file.name

        try:
            return process_logs(temporary_path)
        finally:
            os.unlink(temporary_path)

    def test_right_to_left_override_is_rejected(self):

        valid, invalid = self.process_test_record(
            "admin\u202Etxt"
        )

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(invalid), 1)
        self.assertIn(
            "control character",
            invalid[0][1]
        )

    def test_left_to_right_isolate_is_rejected(self):

        valid, invalid = self.process_test_record(
            "user\u2066name"
        )

        self.assertEqual(len(valid), 0)
        self.assertEqual(len(invalid), 1)
        self.assertIn(
            "control character",
            invalid[0][1]
        )

    def test_legitimate_zero_width_joiner_is_accepted(self):

        valid, invalid = self.process_test_record(
            "user\u200Dname"
        )

        self.assertEqual(len(valid), 1)
        self.assertEqual(len(invalid), 0)
        self.assertEqual(
            valid[0]["username"],
            "user\u200Dname"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
