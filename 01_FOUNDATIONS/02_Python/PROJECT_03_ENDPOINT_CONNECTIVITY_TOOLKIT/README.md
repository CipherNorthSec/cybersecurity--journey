
# CN-003: Endpoint Connectivity Troubleshooting Toolkit

## Project Overview

The Endpoint Connectivity Troubleshooting Toolkit is a Python-based diagnostic utility designed to investigate common network connectivity problems on an individual endpoint.

It collects local network configuration information, performs targeted DNS and connectivity checks, and generates a structured Markdown report of its findings.

The toolkit is designed to help troubleshoot situations where a device appears to be connected to a network but cannot reliably reach network services.

## Objectives

- Collect local network interface and default gateway information.
- Investigate hostname resolution using the operating system's configured name-resolution facilities.
- Test connectivity to the configured default gateway when explicitly requested.
- Test TCP connectivity to explicitly selected hosts and ports.
- Generate readable Markdown diagnostic reports.
- Provide automated tests that do not depend on external network availability.

## Features

### Network Configuration

Collects information about local network interfaces, including:

- Interface names and operational states.
- Assigned IPv4 and IPv6 addresses.
- Default gateway address and associated interface, when available.

The toolkit uses Linux networking utilities to retrieve this information.

### DNS Diagnostics

Resolves explicitly supplied hostnames using Python's socket facilities.

The results include:

- Resolution status.
- Resolved IP addresses.
- Address families, including IPv4 and IPv6.

Hostname resolution uses the operating system's configured name-resolution facilities. Results should not be interpreted as proof that a particular DNS server was queried.

### Gateway Connectivity

When the `--check-gateway` option is supplied, the toolkit attempts to test connectivity to the configured default gateway using a single ICMP ping request.

Possible outcomes include successful connectivity, an unreachable response, a timeout, or an error.

A failed ping does not necessarily mean the gateway is unavailable because ICMP traffic may be filtered or blocked.

### TCP Connectivity

Tests connectivity to explicitly selected host and port combinations.

The toolkit uses Python's socket connection facilities and records the outcome and elapsed connection time when available.

TCP tests are only performed for targets supplied by the user.

### Diagnostic Reports

Generates a structured Markdown report containing:

- Local network configuration.
- DNS diagnostic results.
- Gateway connectivity results.
- TCP connectivity results.
- A diagnostic summary.
- Interpretation guidance.
- A privacy notice.

The summary counts DNS, gateway-connectivity, and TCP checks. Network configuration collection is documented separately.

## Project Structure

```text
PROJECT_03_ENDPOINT_CONNECTIVITY_TOOLKIT/
├── README.md
├── INVESTIGATION_REPORT.md
├── src/
│   ├── __init__.py
│   ├── main.py
│   ├── network_config.py
│   ├── dns_diagnostics.py
│   ├── connectivity.py
│   └── report_generator.py
├── tests/
│   ├── test_main.py
│   ├── test_dns.py
│   ├── test_connectivity.py
│   ├── test_network_config.py
│   └── test_reports.py
├── sample_data/
└── evidence/
```

## Usage

Run commands from the repository root.

### Display available options

```bash
python3 -m src.main --help
```

### Collect local network configuration and resolve a hostname

```bash
python3 -m src.main --dns example.com
```

### Resolve multiple hostnames

```bash
python3 -m src.main --dns example.com --dns localhost
```

### Test an explicitly selected TCP service

```bash
python3 -m src.main --tcp example.com 443
```

### Test the configured default gateway

```bash
python3 -m src.main --check-gateway
```

### Combine diagnostic checks

```bash
python3 -m src.main --dns example.com --tcp example.com 443 --check-gateway
```

### Save a diagnostic report

```bash
python3 -m src.main --dns example.com --output diagnostic-report.md
```

## Testing

The project uses Python's built-in `unittest` framework.

Run the complete test suite from the project directory:

```bash
python3 -m unittest discover -s tests -v
```

The current automated test suite contains **45 tests**, covering:

- DNS resolution success and failure conditions.
- IPv4 and IPv6 address handling.
- Gateway connectivity outcomes and error handling.
- TCP connection success, refusal, timeout, and input validation.
- Network interface and default gateway collection.
- Diagnostic report generation and summary calculations.
- Command-line argument handling and execution.
- Report file creation and write-error handling.

Network-dependent functionality is mocked where appropriate so automated tests remain reproducible without requiring external network access.

## Safety and Privacy

The toolkit is designed for controlled diagnostics on an individual endpoint.

- It does not make destructive network or system configuration changes.
- It does not perform arbitrary network scanning.
- TCP tests are restricted to explicitly supplied targets.
- It does not intentionally collect passwords, authentication tokens, or other authentication secrets.
- Diagnostic failures are treated as findings requiring further investigation, not definitive proof of a network fault.
- Generated reports may contain local IP addresses, hostnames, interface names, and network configuration details. Review reports before sharing them.

## Limitations

- The network configuration module depends on Linux networking utilities, particularly `ip`.
- Gateway connectivity testing depends on the availability of the `ping` utility.
- ICMP filtering may affect gateway test results.
- Hostname resolution reflects the operating system's configured name-resolution behavior.
- A successful TCP connection confirms that a connection was established to the selected endpoint; it does not establish that the application or service is functioning correctly.
- The toolkit provides diagnostic observations rather than automatic root-cause identification.

## Expected Deliverables

1. Functional Python diagnostic modules.
2. Automated test suite.
3. Sample diagnostic data where appropriate.
4. Technical investigation report.
5. Execution and test evidence.

## Project Status

**Status:** Implementation, testing, technical investigation, and evidence documentation complete; final publication review pending.

- Diagnostic modules implemented.
- Command-line interface implemented.
- Markdown report generation implemented.
- Automated test suite: 45 tests passing.
- CLI smoke test completed successfully.
- Technical investigation report completed.
- Execution and test evidence documented.
- Final privacy and repository review pending.
