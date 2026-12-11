
import subprocess
import unittest
from unittest.mock import patch, MagicMock

from src.connectivity import (
    test_gateway_connectivity,
    test_tcp_connectivity,
)


class TestGatewayConnectivity(unittest.TestCase):

    @patch("src.connectivity.shutil.which", return_value="/usr/bin/ping")
    @patch("src.connectivity.subprocess.run")
    def test_successful_gateway_ping(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(returncode=0)

        result = test_gateway_connectivity("192.0.2.1")

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["gateway"], "192.0.2.1")

    @patch("src.connectivity.shutil.which", return_value="/usr/bin/ping")
    @patch("src.connectivity.subprocess.run")
    def test_unsuccessful_gateway_ping(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(returncode=1)

        result = test_gateway_connectivity("192.0.2.1")

        self.assertEqual(result["status"], "unreachable")

    @patch("src.connectivity.shutil.which", return_value=None)
    def test_handles_missing_ping_utility(self, mock_which):
        result = test_gateway_connectivity("192.0.2.1")

        self.assertEqual(result["status"], "error")
        self.assertIn("not available", result["message"])

    def test_rejects_invalid_gateway(self):
        result = test_gateway_connectivity("not-an-ip")

        self.assertEqual(result["status"], "error")

    def test_rejects_invalid_gateway_timeout(self):
        result = test_gateway_connectivity("192.0.2.1", timeout=0)

        self.assertEqual(result["status"], "error")

    @patch("src.connectivity.shutil.which", return_value="/usr/bin/ping")
    @patch("src.connectivity.subprocess.run")
    def test_handles_ping_timeout(self, mock_run, mock_which):
        mock_run.side_effect = subprocess.TimeoutExpired(
            cmd="ping",
            timeout=4,
        )

        result = test_gateway_connectivity("192.0.2.1")

        self.assertEqual(result["status"], "timeout")


class TestTCPConnectivity(unittest.TestCase):

    @patch("src.connectivity.socket.create_connection")
    def test_successful_tcp_connection(self, mock_connection):
        mock_connection.return_value.__enter__.return_value = MagicMock()

        result = test_tcp_connectivity("example.test", 443)

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["host"], "example.test")
        self.assertEqual(result["port"], 443)
        self.assertIn("latency_ms", result)

    @patch("src.connectivity.socket.create_connection")
    def test_handles_connection_refused(self, mock_connection):
        mock_connection.side_effect = ConnectionRefusedError()

        result = test_tcp_connectivity("example.test", 443)

        self.assertEqual(result["status"], "refused")

    @patch("src.connectivity.socket.create_connection")
    def test_handles_connection_timeout(self, mock_connection):
        mock_connection.side_effect = TimeoutError()

        result = test_tcp_connectivity("example.test", 443)

        self.assertEqual(result["status"], "timeout")

    @patch("src.connectivity.socket.create_connection")
    def test_handles_general_socket_error(self, mock_connection):
        mock_connection.side_effect = OSError("Network unreachable")

        result = test_tcp_connectivity("example.test", 443)

        self.assertEqual(result["status"], "error")

    def test_rejects_empty_hostname(self):
        result = test_tcp_connectivity("", 443)

        self.assertEqual(result["status"], "error")

    def test_rejects_invalid_port(self):
        result = test_tcp_connectivity("example.test", 70000)

        self.assertEqual(result["status"], "error")

    def test_rejects_non_integer_port(self):
        result = test_tcp_connectivity("example.test", "443")

        self.assertEqual(result["status"], "error")

    def test_rejects_invalid_timeout(self):
        result = test_tcp_connectivity("example.test", 443, timeout=0)

        self.assertEqual(result["status"], "error")


if __name__ == "__main__":
    unittest.main()
