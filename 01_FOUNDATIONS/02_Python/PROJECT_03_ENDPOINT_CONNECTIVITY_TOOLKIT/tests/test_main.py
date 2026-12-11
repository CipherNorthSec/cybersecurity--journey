import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src.main import main


class TestMainCLI(unittest.TestCase):

    def setUp(self):
        self.network_configuration = {
            "interfaces": {
                "status": "success",
                "interfaces": [],
            },
            "default_gateway": {
                "status": "not_found",
                "message": "No default gateway was found.",
            },
        }

    @patch("src.main.generate_report", return_value="Test diagnostic report")
    @patch("src.main.resolve_hostname")
    @patch("src.main.test_tcp_connectivity")
    @patch("src.main.collect_network_configuration")
    def test_runs_requested_dns_and_tcp_checks(
        self,
        mock_config,
        mock_tcp,
        mock_dns,
        mock_report,
    ):
        mock_config.return_value = self.network_configuration
        mock_dns.return_value = {"status": "success"}
        mock_tcp.return_value = {"status": "success"}

        with patch(
            "sys.argv",
            ["src.main", "--dns", "example.test",
             "--tcp", "example.test", "443"],
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                result = main()

        self.assertEqual(result, 0)
        mock_dns.assert_called_once_with("example.test")
        mock_tcp.assert_called_once_with("example.test", 443)
        self.assertIn("Test diagnostic report", output.getvalue())

    @patch("src.main.test_tcp_connectivity")
    @patch("src.main.collect_network_configuration")
    def test_invalid_tcp_port_returns_error(
        self,
        mock_config,
        mock_tcp,
    ):
        mock_config.return_value = self.network_configuration

        with patch(
            "sys.argv",
            ["src.main", "--tcp", "example.test", "invalid"],
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                result = main()

        self.assertEqual(result, 2)
        self.assertIn("Ports must be integers", output.getvalue())
        mock_tcp.assert_not_called()

    @patch("src.main.generate_report", return_value="Test report")
    @patch("src.main.test_gateway_connectivity")
    @patch("src.main.collect_network_configuration")
    def test_gateway_check_skips_when_no_gateway_exists(
        self,
        mock_config,
        mock_gateway,
        mock_report,
    ):
        mock_config.return_value = self.network_configuration

        with patch(
            "sys.argv",
            ["src.main", "--check-gateway"],
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                result = main()

        self.assertEqual(result, 0)
        mock_gateway.assert_not_called()

        diagnostics = mock_report.call_args.args[0]
        self.assertEqual(
            diagnostics["gateway_connectivity"]["status"],
            "not_run",
        )

    @patch("src.main.generate_report", return_value="Test report")
    @patch("src.main.test_gateway_connectivity")
    @patch("src.main.collect_network_configuration")
    def test_gateway_check_runs_when_gateway_exists(
        self,
        mock_config,
        mock_gateway,
        mock_report,
    ):
        configuration = {
            **self.network_configuration,
            "default_gateway": {
                "status": "success",
                "gateway": "192.0.2.1",
                "interface": "eth0",
            },
        }

        mock_config.return_value = configuration
        mock_gateway.return_value = {"status": "success"}

        with patch(
            "sys.argv",
            ["src.main", "--check-gateway"],
        ):
            with redirect_stdout(io.StringIO()):
                result = main()

        self.assertEqual(result, 0)
        mock_gateway.assert_called_once_with("192.0.2.1")

    @patch("src.main.generate_report", return_value="Test report")
    @patch("src.main.collect_network_configuration")
    def test_saves_report_to_requested_file(
        self,
        mock_config,
        mock_report,
    ):
        mock_config.return_value = self.network_configuration

        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "report.md"

            with patch(
                "sys.argv",
                ["src.main", "--output", str(output_path)],
            ):
                output = io.StringIO()
                with redirect_stdout(output):
                    result = main()

            self.assertEqual(result, 0)
            self.assertTrue(output_path.exists())
            self.assertEqual(
                output_path.read_text(encoding="utf-8"),
                "Test report",
            )

    @patch("src.main.Path.write_text", side_effect=OSError("Permission denied"))
    @patch("src.main.generate_report", return_value="Test report")
    @patch("src.main.collect_network_configuration")
    def test_handles_report_write_error(
        self,
        mock_config,
        mock_report,
        mock_write,
    ):
        mock_config.return_value = self.network_configuration

        with patch(
            "sys.argv",
            ["src.main", "--output", "/restricted/report.md"],
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                result = main()

        self.assertEqual(result, 1)
        self.assertIn("Unable to save report", output.getvalue())


if __name__ == "__main__":
    unittest.main()
