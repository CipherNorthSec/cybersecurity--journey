# CipherNorth Security Log Analyzer

A Python-based security analysis tool that parses authentication logs, validates records, and identifies potentially suspicious login activity through chronological analysis and configurable detection rules.

The project demonstrates practical Python development, defensive input validation, event processing, automated testing, and performance benchmarking.

## Features

### Log Processing and Validation

- Parses pipe-separated authentication log records.
- Validates required fields, timestamps, usernames, event types, and IP addresses.
- Supports IPv4 and IPv6 address normalization.
- Handles malformed records without terminating the entire processing pipeline.
- Processes log files line by line during initial parsing.
- Preserves invalid-record information for reporting.

### Security Detection

- Detects repeated failed login attempts against individual accounts.
- Detects repeated failed login attempts originating from individual IP addresses.
- Identifies successful logins following repeated authentication failures.
- Detects potential password spraying against multiple accounts from one IP address.
- Uses rolling ten-minute detection windows.
- Processes events chronologically, including deliberately out-of-order input timestamps.

### Defensive Engineering

- Input validation and exception handling.
- Unicode-aware processing.
- Protection against terminal-control characters in usernames.
- Automated regression and hardening tests.
- Synthetic performance and memory benchmarking.

## Requirements

- Python 3.10 or later
- No external dependencies

## Usage

Run the analyzer using the default test log:

```bash
python3 security_log_analyzer.py
```

Specify a log file:

```bash
python3 security_log_analyzer.py sample.logs.txt
```

Run the automated test suite:

```bash
python3 -m unittest discover -s . -p 'test*.py' -v
```

## Log Format

Each record must contain four pipe-separated fields:

```text
YYYY-MM-DD HH:MM:SS|user=username|event=login_failed|ip=192.0.2.10
```

Supported events:

- `login_success`
- `login_failed`

## Detection Rules

| Rule | Description |
|---|---|
| 001 | Repeated failed login attempts against one user within a rolling time window |
| 002 | Repeated failed login attempts from one IP address within a rolling time window |
| 003 | Successful login following repeated failed attempts against the same user |
| 004 | One IP address targeting multiple distinct accounts within a rolling time window |

Detection thresholds and relevant settings are configurable in the source code.
## Investigation Report

For the full technical investigation, including detection methodology, validation, testing, performance evaluation, limitations, and supporting evidence, see [INVESTIGATION_REPORT.md](INVESTIGATION_REPORT.md).

### Supporting Evidence

- [Analyzer Execution](evidence/CN-002_Analyzer_Execution.png)
- [Automated Test Results](evidence/CN-002_Test_Results.png)
## Testing

The project currently has **56 automated tests**, all passing in the recorded regression run.

Latest verification (December 6, 2026):

- Tests passed: 56
- Failures: 0
- Errors: 0
- Execution time: 0.075 seconds
- Result: OK

Test coverage includes:

- Valid and malformed log records
- Timestamp parsing and validation
- IPv4 and IPv6 handling
- Unsupported event types
- Blank and malformed lines
- Authentication failure detection
- Successful logins following repeated failures
- Multiple accounts targeted by one IP
- Input hardening and exception handling
- Unicode processing
- Terminal-control character handling

The test suite is divided across:

- `test_security_log_analyzer.py`
- `test_security_log_analyzer_hardening.py`
- `test_unicode_pipeline.py`

## Performance Benchmarking

The project includes a synthetic benchmark script:

```bash
python3 benchmark_security_log_analyzer.py
```

The benchmark measures:

- Synthetic log generation time
- Log processing time
- Security analysis time
- Total execution time
- Python-tracked peak memory allocations

Each scenario uses three timing runs, with median processing, analysis, and total execution times reported.

### Standard Scale Results

| Events | Log Size | Median Processing | Median Analysis | Median Total |
|---:|---:|---:|---:|---:|
| 10,000 | 0.67 MB | 0.362 s | 0.125 s | 0.487 s |
| 50,000 | 3.37 MB | 1.632 s | 0.602 s | 2.219 s |
| 100,000 | 6.75 MB | 3.340 s | 1.151 s | 4.468 s |
| 250,000 | 16.87 MB | 7.852 s | 3.022 s | 10.785 s |
| 500,000 | 33.74 MB | 15.762 s | 6.150 s | 21.912 s |
| 1,000,000 | 67.49 MB | 33.486 s | 12.723 s | 45.954 s |

### High-Cardinality Results

A separate scenario tested 100,000 events with substantially more unique identities.

| Measurement | Result |
|---|---:|
| Events | 100,000 |
| Distinct usernames | 25,000 |
| Distinct IP addresses | 20,000 |
| Log size | 6.83 MB |
| Median processing | 3.356 s |
| Median analysis | 1.603 s |
| Median total | 4.959 s |
| Processing memory peak | 37.28 MB |
| Analysis memory peak | 103.28 MB |

### Memory Measurements

| Events / Scenario | Processing Peak | Analysis Peak |
|---|---:|---:|
| 10,000 | 3.83 MB | 5.42 MB |
| 50,000 | 18.70 MB | 20.99 MB |
| 100,000 standard | 37.20 MB | 39.87 MB |
| 250,000 | 92.86 MB | 98.45 MB |
| 500,000 | 185.66 MB | 196.97 MB |
| 1,000,000 | 371.30 MB | 394.06 MB |
| 100,000 high-cardinality | 37.28 MB | 103.28 MB |

**Benchmark interpretation:**

- The analyzer successfully processed one million synthetic authentication events.
- Standard workload timings increased consistently as event volume increased.
- High-cardinality testing showed substantially higher analysis memory usage than the standard 100,000-event scenario.
- These results provide a baseline for future performance profiling and optimization.

**Benchmark limitations:**

- Results are specific to the hardware, operating environment, Python version, and synthetic workload used during testing.
- Synthetic logs do not represent every characteristic of real authentication logs.
- `tracemalloc` measures Python-tracked memory allocations, not total operating-system memory consumption.
- The reported analysis peak includes memory retained from the parsed event list; it is not an isolated measurement of additional analysis memory.
- These measurements do not establish a formal time-complexity guarantee or production capacity.

## Limitations

- Detection thresholds are configurable in the source code.
- Detection results are indicators of potentially suspicious activity, not proof of an attack.
- Rule 003 evaluates authentication history within the applicable rolling detection window.
- The analyzer currently processes events in memory and does not provide persistent storage.
- Performance results should not be treated as universal production benchmarks.

## Project Purpose

CipherNorth demonstrates practical Python programming, defensive input validation, authentication log analysis, chronological event processing, automated testing, and performance measurement.

The project is intended to demonstrate both functional cybersecurity capabilities and an evidence-based engineering approach.

**Author:** CipherNorthSec
