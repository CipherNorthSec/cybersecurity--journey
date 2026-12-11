
"""DNS resolution diagnostics for endpoint connectivity."""

import socket


def resolve_hostname(hostname):
    """
    Resolve a hostname and return its discovered IP addresses.

    This function performs DNS resolution using the system's
    configured name resolution facilities.
    """
    if not isinstance(hostname, str) or not hostname.strip():
        return {
            "status": "error",
            "hostname": hostname,
            "addresses": [],
            "error": "A valid hostname must be provided.",
        }

    hostname = hostname.strip()

    try:
        results = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM,
        )

        addresses = []
        seen = set()

        for result in results:
            family = result[0]
            address = result[4][0]

            if address in seen:
                continue

            seen.add(address)

            if family == socket.AF_INET:
                address_type = "IPv4"
            elif family == socket.AF_INET6:
                address_type = "IPv6"
            else:
                address_type = "Unknown"

            addresses.append({
                "address": address,
                "type": address_type,
            })

        if not addresses:
            return {
                "status": "not_found",
                "hostname": hostname,
                "addresses": [],
                "error": "No IP addresses were returned.",
            }

        return {
            "status": "success",
            "hostname": hostname,
            "addresses": addresses,
            "error": None,
        }

    except socket.gaierror as exc:
        return {
            "status": "error",
            "hostname": hostname,
            "addresses": [],
            "error": str(exc),
        }

    except OSError as exc:
        return {
            "status": "error",
            "hostname": hostname,
            "addresses": [],
            "error": str(exc),
        }
