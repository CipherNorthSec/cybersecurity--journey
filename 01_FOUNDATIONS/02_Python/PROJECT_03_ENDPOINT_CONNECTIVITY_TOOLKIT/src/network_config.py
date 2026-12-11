
"""Collect local network configuration for endpoint diagnostics."""

import json
import shutil
import subprocess


def _run_ip_command(arguments):
    """Run an ip utility command and return its JSON output."""
    if shutil.which("ip") is None:
        return None, "The 'ip' utility is not installed or not available."

    try:
        result = subprocess.run(
            ["ip", "-json", *arguments],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

        if result.returncode != 0:
            return None, result.stderr.strip() or "The command failed."

        return json.loads(result.stdout), None

    except subprocess.TimeoutExpired:
        return None, "The command timed out."
    except json.JSONDecodeError:
        return None, "The command returned invalid JSON."
    except OSError as exc:
        return None, f"Unable to execute the command: {exc}"


def get_network_interfaces():
    """Return non-loopback interfaces and their assigned IP addresses."""
    data, error = _run_ip_command(["address", "show"])

    if error:
        return {"status": "error", "error": error, "interfaces": []}

    interfaces = []

    for interface in data:
        if interface.get("ifname") == "lo":
            continue

        addresses = []

        for address in interface.get("addr_info", []):
            family = address.get("family")

            if family not in ("inet", "inet6"):
                continue

            local_address = address.get("local")

            if not local_address:
                continue

            addresses.append({
                "family": family,
                "address": local_address,
                "scope": address.get("scope"),
            })

        interfaces.append({
            "name": interface.get("ifname"),
            "state": interface.get("operstate", "UNKNOWN"),
            "addresses": addresses,
        })

    return {
        "status": "success",
        "interfaces": interfaces,
    }


def get_default_gateway():
    """Return the configured default gateway, if available."""
    data, error = _run_ip_command(["route", "show", "default"])

    if error:
        return {"status": "error", "error": error}

    for route in data:
        if route.get("dst", "default") == "default":
            return {
                "status": "success",
                "gateway": route.get("gateway"),
                "interface": route.get("dev"),
            }

    return {
        "status": "not_found",
        "message": "No default gateway was found.",
    }


def collect_network_configuration():
    """Collect interface and default gateway information."""
    return {
        "interfaces": get_network_interfaces(),
        "default_gateway": get_default_gateway(),
    }
