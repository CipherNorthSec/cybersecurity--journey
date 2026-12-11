
import socket
import unittest
from unittest.mock import patch

from src.dns_diagnostics import resolve_hostname


class TestDNSDiagnostics(unittest.TestCase):

    @patch("src.dns_diagnostics.socket.getaddrinfo")
    def test_successful_ipv4_resolution(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.0.2.10", 0),
            )
        ]

        result = resolve_hostname("example.test")

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["hostname"], "example.test")
        self.assertEqual(len(result["addresses"]), 1)
        self.assertEqual(
            result["addresses"][0]["address"],
            "192.0.2.10",
        )
        self.assertEqual(
            result["addresses"][0]["type"],
            "IPv4",
        )

    @patch("src.dns_diagnostics.socket.getaddrinfo")
    def test_successful_ipv6_resolution(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2001:db8::10", 0, 0, 0),
            )
        ]

        result = resolve_hostname("example.test")

        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["addresses"][0]["type"],
            "IPv6",
        )

    @patch("src.dns_diagnostics.socket.getaddrinfo")
    def test_removes_duplicate_addresses(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.0.2.10", 0),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.0.2.10", 0),
            ),
        ]

        result = resolve_hostname("example.test")

        self.assertEqual(len(result["addresses"]), 1)

    @patch("src.dns_diagnostics.socket.getaddrinfo")
    def test_handles_dns_resolution_failure(self, mock_getaddrinfo):
        mock_getaddrinfo.side_effect = socket.gaierror(
            "Name or service not known"
        )

        result = resolve_hostname("missing.example.test")

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["addresses"], [])
        self.assertIsNotNone(result["error"])

    @patch("src.dns_diagnostics.socket.getaddrinfo")
    def test_handles_no_returned_addresses(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = []

        result = resolve_hostname("empty.example.test")

        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["addresses"], [])

    def test_rejects_empty_hostname(self):
        result = resolve_hostname("")

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["addresses"], [])

    def test_rejects_whitespace_hostname(self):
        result = resolve_hostname("   ")

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["addresses"], [])

    def test_rejects_non_string_hostname(self):
        result = resolve_hostname(None)

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["addresses"], [])


if __name__ == "__main__":
    unittest.main()
