
"""Gateway and TCP connectivity diagnostics."""

import ipaddress
import math
import shutil
import socket
import subprocess
import time


def test_gateway_connectivity(gateway, timeout=2):
    """Send one ping request to a validated gateway IP address."""

    try:
        ipaddress.ip_address(gateway)
    except (ValueError, TypeError):
        return {
            "status": "error",
            "gateway": gateway,
            "message": "A valid gateway IP address is required.",
        }

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or not 0 < timeout <= 30
    ):
        return {
            "status": "error",
            "gateway": gateway,
            "message": "Timeout must be greater than 0 and no more than 30 seconds.",
        }

    if shutil.which("ping") is None:
        return {
            "status": "error",
            "gateway": gateway,
            "message": "The ping utility is not available.",
        }

    try:
        result = subprocess.run(
            [
                "ping",
                "-c", "1",
                "-W", str(timeout),
                gateway,
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
            check=False,
        )

        if result.returncode == 0:
            return {
                "status": "success",
                "gateway": gateway,
                "message": "The gateway responded to the ping request.",
            }

        return {
            "status": "unreachable",
            "gateway": gateway,
            "message": "The gateway did not respond successfully to the ping request.",
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "gateway": gateway,
            "message": "The ping command exceeded its execution timeout.",
        }

    except OSError as exc:
        return {
            "status": "error",
            "gateway": gateway,
            "message": str(exc),
        }


def test_tcp_connectivity(host, port, timeout=5):
    """Test a TCP connection to one explicitly selected host and port."""

    if not isinstance(host, str) or not host.strip():
        return {
            "status": "error",
            "host": host,
            "port": port,
            "message": "A valid hostname or IP address is required.",
        }

    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not 1 <= port <= 65535
    ):
        return {
            "status": "error",
            "host": host,
            "port": port,
            "message": "Port must be an integer between 1 and 65535.",
        }

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or not 0 < timeout <= 30
    ):
        return {
            "status": "error",
            "host": host,
            "port": port,
            "message": "Timeout must be greater than 0 and no more than 30 seconds.",
        }

    host = host.strip()
    start_time = time.monotonic()

    try:
        with socket.create_connection(
            (host, port),
            timeout=timeout,
        ):
            elapsed = round(
                (time.monotonic() - start_time) * 1000,
                2,
            )

        return {
            "status": "success",
            "host": host,
            "port": port,
            "latency_ms": elapsed,
            "message": "TCP connection established successfully.",
        }

    except ConnectionRefusedError:
        return {
            "status": "refused",
            "host": host,
            "port": port,
            "message": "The connection was actively refused.",
        }

    except (socket.timeout, TimeoutError):
        return {
            "status": "timeout",
            "host": host,
            "port": port,
            "message": "The TCP connection attempt timed out.",
        }

    except OSError as exc:
        return {
            "status": "error",
            "host": host,
            "port": port,
            "message": str(exc),
        }
