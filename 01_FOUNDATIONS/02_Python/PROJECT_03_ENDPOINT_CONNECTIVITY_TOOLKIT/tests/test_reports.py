import unittest

from src.report_generator import generate_report


class TestReportGenerator(unittest.TestCase):

    def test_includes_network_interface_information(self):
        diagnostics = {
            "network_configuration": {
                "interfaces": {
                    "status": "success",
                    "interfaces": [
                        {
                            "name": "eth0",
                            "state": "UP",
                            "addresses": [
                                {
                                    "family": "inet",
                                    "address": "192.0.2.10",
                                }
                            ],
                        }
                    ],
                },
                "default_gateway": {
                    "status": "success",
                    "gateway": "192.0.2.1",
                    "interface": "eth0",
                },
            }
        }

        report = generate_report(diagnostics)

        self.assertIn("Interface: eth0", report)
        self.assertIn("192.0.2.10", report)
        self.assertIn("192.0.2.1", report)

    def test_includes_dns_results(self):
        diagnostics = {
            "dns": {
                "status": "success",
                "hostname": "example.test",
                "addresses": [
                    {
                        "type": "IPv4",
                        "address": "192.0.2.20",
                    }
                ],
            }
        }

        report = generate_report(diagnostics)

        self.assertIn("Hostname: example.test", report)
        self.assertIn("192.0.2.20", report)

    def test_includes_multiple_tcp_results(self):
        diagnostics = {
            "tcp_connectivity": [
                {
                    "status": "success",
                    "host": "example.test",
                    "port": 443,
                    "latency_ms": 12.5,
                    "message": "Connection established.",
                },
                {
                    "status": "refused",
                    "host": "example.test",
                    "port": 22,
                    "message": "Connection refused.",
                },
            ]
        }

        report = generate_report(diagnostics)

        self.assertIn("example.test:443", report)
        self.assertIn("example.test:22", report)
        self.assertIn("12.5 ms", report)
        self.assertIn("Connection refused.", report)

    def test_handles_missing_diagnostic_results(self):
        report = generate_report({})

        self.assertIn("No interface information was available.", report)
        self.assertIn("No DNS diagnostic results were available.", report)
        self.assertIn("No TCP connectivity results were available.", report)

    def test_handles_invalid_network_configuration(self):
        diagnostics = {
            "network_configuration": "invalid"
        }

        report = generate_report(diagnostics)

        self.assertIn("No interface information was available.", report)

    def test_counts_successful_and_unsuccessful_checks(self):
        diagnostics = {
            "gateway_connectivity": {
                "status": "success"
            },
            "dns": [
                {"status": "success"}
            ],
            "tcp_connectivity": [
                {"status": "refused"},
                {"status": "timeout"},
            ],
        }

        report = generate_report(diagnostics)

        self.assertIn("- Checks recorded: 4", report)
        self.assertIn("- Successful checks: 2", report)
        self.assertIn(
            "- Checks requiring further investigation: 2",
            report,
        )

    def test_includes_error_information(self):
        diagnostics = {
            "dns": {
                "status": "error",
                "hostname": "example.test",
                "addresses": [],
                "error": "Temporary name resolution failure",
            }
        }

        report = generate_report(diagnostics)

        self.assertIn("Temporary name resolution failure", report)

    def test_includes_interpretation_warning(self):
        report = generate_report({})

        self.assertIn(
            "does not independently establish the cause",
            report,
        )

    def test_includes_privacy_notice(self):
        report = generate_report({})

        self.assertIn("Privacy Notice", report)
        self.assertIn("local IP addresses", report)

    def test_rejects_non_dictionary_input(self):
        with self.assertRaises(TypeError):
            generate_report("invalid input")


if __name__ == "__main__":
    unittest.main()
