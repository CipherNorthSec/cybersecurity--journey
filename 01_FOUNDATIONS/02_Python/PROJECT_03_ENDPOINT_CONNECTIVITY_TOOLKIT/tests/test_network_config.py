
import unittest
from unittest.mock import patch, MagicMock

from src.network_config import (
    get_network_interfaces,
    get_default_gateway,
    collect_network_configuration,
)


class TestNetworkInterfaces(unittest.TestCase):

    @patch("src.network_config._run_ip_command")
    def test_collects_interface_addresses(self, mock_command):
        mock_command.return_value = (
            [
                {
                    "ifname": "eth0",
                    "operstate": "UP",
                    "addr_info": [
                        {
                            "family": "inet",
                            "local": "192.168.1.25",
                            "scope": "global",
                        },
                        {
                            "family": "inet6",
                            "local": "fe80::1234",
                            "scope": "link",
                        },
                    ],
                }
            ],
            None,
        )

        result = get_network_interfaces()

        self.assertEqual(result["status"], "success")
        self.assertEqual(len(result["interfaces"]), 1)
        self.assertEqual(
            result["interfaces"][0]["name"],
            "eth0",
        )
        self.assertEqual(
            result["interfaces"][0]["addresses"][0]["address"],
            "192.168.1.25",
        )

    @patch("src.network_config._run_ip_command")
    def test_excludes_loopback_interface(self, mock_command):
        mock_command.return_value = (
            [
                {
                    "ifname": "lo",
                    "operstate": "UNKNOWN",
                    "addr_info": [],
                }
            ],
            None,
        )

        result = get_network_interfaces()

        self.assertEqual(result["interfaces"], [])

    @patch("src.network_config._run_ip_command")
    def test_handles_command_error(self, mock_command):
        mock_command.return_value = (None, "Command unavailable")

        result = get_network_interfaces()

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["interfaces"], [])


class TestDefaultGateway(unittest.TestCase):

    @patch("src.network_config._run_ip_command")
    def test_finds_default_gateway(self, mock_command):
        mock_command.return_value = (
            [
                {
                    "dst": "default",
                    "gateway": "192.168.1.1",
                    "dev": "eth0",
                }
            ],
            None,
        )

        result = get_default_gateway()

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["gateway"], "192.168.1.1")
        self.assertEqual(result["interface"], "eth0")

    @patch("src.network_config._run_ip_command")
    def test_handles_missing_gateway(self, mock_command):
        mock_command.return_value = ([], None)

        result = get_default_gateway()

        self.assertEqual(result["status"], "not_found")

    @patch("src.network_config._run_ip_command")
    def test_handles_gateway_command_error(self, mock_command):
        mock_command.return_value = (None, "Permission denied")

        result = get_default_gateway()

        self.assertEqual(result["status"], "error")


class TestNetworkConfiguration(unittest.TestCase):

    @patch("src.network_config.get_default_gateway")
    @patch("src.network_config.get_network_interfaces")
    def test_collects_both_components(
        self,
        mock_interfaces,
        mock_gateway,
    ):
        mock_interfaces.return_value = {
            "status": "success",
            "interfaces": [],
        }

        mock_gateway.return_value = {
            "status": "success",
            "gateway": "192.168.1.1",
            "interface": "eth0",
        }

        result = collect_network_configuration()

        self.assertIn("interfaces", result)
        self.assertIn("default_gateway", result)
        self.assertEqual(
            result["default_gateway"]["gateway"],
            "192.168.1.1",
        )


if __name__ == "__main__":
    unittest.main()
