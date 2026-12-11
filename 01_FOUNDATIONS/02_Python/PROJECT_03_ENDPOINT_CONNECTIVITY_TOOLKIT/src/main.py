"""Command-line entry point for the endpoint connectivity toolkit."""

import argparse
from pathlib import Path

from src.network_config import collect_network_configuration
from src.dns_diagnostics import resolve_hostname
from src.connectivity import (
    test_gateway_connectivity,
    test_tcp_connectivity,
)
from src.report_generator import generate_report


def parse_arguments():
    """Parse command-line options."""
    parser = argparse.ArgumentParser(
        description="Endpoint Connectivity Troubleshooting Toolkit"
    )

    parser.add_argument(
        "--dns",
        action="append",
        metavar="HOSTNAME",
        help="Hostname to resolve. May be supplied more than once.",
    )

    parser.add_argument(
        "--tcp",
        action="append",
        nargs=2,
        metavar=("HOST", "PORT"),
        help="Explicit TCP target and port. May be supplied more than once.",
    )

    parser.add_argument(
        "--check-gateway",
        action="store_true",
        help="Send a ping request to the configured default gateway.",
    )

    parser.add_argument(
        "--output",
        metavar="FILE",
        help="Save the Markdown report to a file instead of printing it.",
    )

    return parser.parse_args()


def main():
    """Collect diagnostic results and generate a report."""
    args = parse_arguments()

    diagnostics = {
        "network_configuration": collect_network_configuration(),
    }

    # Run DNS checks only for explicitly supplied hostnames.
    if args.dns:
        diagnostics["dns"] = [
            resolve_hostname(hostname)
            for hostname in args.dns
        ]

    # Run TCP checks only for explicitly supplied targets.
    if args.tcp:
        tcp_results = []

        for host, port_text in args.tcp:
            try:
                port = int(port_text)
            except ValueError:
                print(
                    f"Invalid port for {host}: {port_text}. "
                    "Ports must be integers."
                )
                return 2

            tcp_results.append(
                test_tcp_connectivity(host, port)
            )

        diagnostics["tcp_connectivity"] = tcp_results

    # Gateway testing is opt-in.
    if args.check_gateway:
        gateway_info = diagnostics[
            "network_configuration"
        ].get("default_gateway", {})

        gateway_address = (
            gateway_info.get("gateway")
            if isinstance(gateway_info, dict)
            else None
        )

        if gateway_address:
            diagnostics["gateway_connectivity"] = (
                test_gateway_connectivity(gateway_address)
            )
        else:
            diagnostics["gateway_connectivity"] = {
                "status": "not_run",
                "gateway": None,
                "message": (
                    "Gateway testing was requested, but no "
                    "default gateway was available."
                ),
            }

    report = generate_report(diagnostics)

    if args.output:
        try:
            output_path = Path(args.output)
            output_path.write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"Unable to save report: {exc}")
            return 1

        print(f"Diagnostic report saved to: {output_path}")
    else:
        print(report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
