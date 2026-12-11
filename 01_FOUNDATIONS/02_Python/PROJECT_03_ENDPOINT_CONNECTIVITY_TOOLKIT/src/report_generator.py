
"""Generate readable Markdown reports from diagnostic results."""


def _format_value(value):
    """Return a safe, readable representation of a value."""
    if value is None:
        return "Not available"

    return str(value).replace("\n", " ").replace("\r", " ")


def _format_status(result):
    """Extract a diagnostic status safely."""
    if not isinstance(result, dict):
        return "Not available"

    return _format_value(result.get("status", "unknown"))


def generate_report(diagnostics):
    """
    Generate a Markdown report from collected diagnostic results.

    Expected top-level keys:
        network_configuration
        dns
        gateway_connectivity
        tcp_connectivity
    """
    if not isinstance(diagnostics, dict):
        raise TypeError("Diagnostics must be provided as a dictionary.")

    lines = [
        "# Endpoint Connectivity Diagnostic Report",
        "",
        "## 1. Network Configuration",
        "",
    ]

    network = diagnostics.get("network_configuration", {})

    if not isinstance(network, dict):
        network = {}

    interfaces_result = network.get("interfaces", {})
    interfaces = (
        interfaces_result.get("interfaces", [])
        if isinstance(interfaces_result, dict)
        else []
    )

    if interfaces:
        for interface in interfaces:
            if not isinstance(interface, dict):
                continue

            lines.extend([
                f"### Interface: {_format_value(interface.get('name'))}",
                f"- State: {_format_value(interface.get('state'))}",
            ])

            addresses = interface.get("addresses", [])

            if isinstance(addresses, list):
                for address in addresses:
                    if not isinstance(address, dict):
                        continue

                    lines.append(
                        f"- { _format_value(address.get('type', address.get('family'))) }: "
                        f"{_format_value(address.get('address'))}"
                    )

            lines.append("")
    else:
        lines.extend([
            "No interface information was available.",
            "",
        ])

    gateway = network.get("default_gateway", {})

    lines.extend([
        "### Default Gateway",
        f"- Status: {_format_status(gateway)}",
    ])

    if isinstance(gateway, dict):
        lines.append(
            f"- Gateway: {_format_value(gateway.get('gateway'))}"
        )
        lines.append(
            f"- Interface: {_format_value(gateway.get('interface'))}"
        )

    lines.extend([
        "",
        "## 2. DNS Diagnostics",
        "",
    ])

    dns_results = diagnostics.get("dns", [])

    if isinstance(dns_results, dict):
        dns_results = [dns_results]

    if isinstance(dns_results, list) and dns_results:
        for result in dns_results:
            if not isinstance(result, dict):
                continue

            lines.extend([
                f"### Hostname: {_format_value(result.get('hostname'))}",
                f"- Status: {_format_status(result)}",
            ])

            addresses = result.get("addresses", [])

            if isinstance(addresses, list):
                for address in addresses:
                    if not isinstance(address, dict):
                        continue

                    lines.append(
                        f"- {_format_value(address.get('type'))}: "
                        f"{_format_value(address.get('address'))}"
                    )

            if result.get("error"):
                lines.append(
                    f"- Error: {_format_value(result['error'])}"
                )

            lines.append("")
    else:
        lines.extend([
            "No DNS diagnostic results were available.",
            "",
        ])

    lines.extend([
        "## 3. Gateway Connectivity",
        "",
    ])

    gateway_check = diagnostics.get("gateway_connectivity")

    if isinstance(gateway_check, dict):
        lines.append(f"- Status: {_format_status(gateway_check)}")
        lines.append(
            f"- Gateway: {_format_value(gateway_check.get('gateway'))}"
        )
        lines.append(
            f"- Finding: {_format_value(gateway_check.get('message'))}"
        )
    else:
        lines.append("- Status: not_run")
        lines.append("- Finding: Gateway connectivity testing was not requested.")

    lines.extend([
        "",
        "## 4. TCP Connectivity",
        "",
    ])

    tcp_results = diagnostics.get("tcp_connectivity", [])

    if isinstance(tcp_results, dict):
        tcp_results = [tcp_results]

    if isinstance(tcp_results, list) and tcp_results:
        for result in tcp_results:
            if not isinstance(result, dict):
                continue

            lines.extend([
                f"### Target: {_format_value(result.get('host'))}:"
                f"{_format_value(result.get('port'))}",
                f"- Status: {_format_status(result)}",
                f"- Finding: {_format_value(result.get('message'))}",
            ])

            if "latency_ms" in result:
                lines.append(
                    f"- Connection time: {_format_value(result['latency_ms'])} ms"
                )

            lines.append("")
    else:
        lines.extend([
            "No TCP connectivity results were available.",
            "",
        ])

    statuses = []

    results_to_count = [
        gateway_check,
        *(
            dns_results if isinstance(dns_results, list) else []
        ),
        *(
            tcp_results if isinstance(tcp_results, list) else []
        ),
    ]

    for result in results_to_count:
        if not isinstance(result, dict):
            continue

        status = result.get("status")

        if status and status not in ("not_run", "unknown"):
            statuses.append(status)

    successful = statuses.count("success")
    unsuccessful = len(statuses) - successful

    lines.extend([
        "## 5. Diagnostic Summary",
        "",
        f"- Checks recorded: {len(statuses)}",
        f"- Successful checks: {successful}",
        f"- Checks requiring further investigation: {unsuccessful}",
        "",
        "## Interpretation",
        "",
        "These results represent observations from the diagnostic checks. "
        "An unsuccessful check does not independently establish the cause "
        "of a connectivity problem. Further investigation may be required.",
        "",
        "## Privacy Notice",
        "",
        "Review this report before sharing it. It may contain local IP "
        "addresses, hostnames, and network configuration details.",
        "",
    ])

    return "\n".join(lines)
