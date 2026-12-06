
# CipherNorth Security Log Analyzer
## Technical Investigation Report

**Project ID:** CN-002
**Project Category:** Cybersecurity / Python / Security Monitoring
**Author:** CipherNorth
**Report Type:** Technical Investigation and Detection Analysis
**Status:** Implemented and Tested

---

## 1. Executive Summary

The CipherNorth Security Log Analyzer is a Python-based security investigation tool designed to examine authentication logs, identify suspicious login activity, and produce structured investigation findings.

The analyzer processes authentication events chronologically, validates incoming records, maintains rolling detection histories, and evaluates activity against four detection rules.

The project focuses on identifying patterns associated with:

- Repeated failed authentication attempts against individual accounts.
- Repeated failed authentication attempts originating from individual IP addresses.
- Successful authentication following repeated failures.
- Potential password-spraying activity involving multiple accounts.

The analyzer also preserves historical investigation statistics, identifies malformed records, and produces a readable report containing detection findings and supporting information.

The implementation is supported by an automated regression suite containing 56 tests, all of which passed during the recorded verification run.

## 2. Investigation Objectives

The primary objectives of this project were to:

1. Develop a reusable Python tool for analyzing authentication logs.
2. Identify suspicious authentication patterns using configurable detection thresholds.
3. Implement rolling time-window analysis rather than relying exclusively on lifetime event totals.
4. Process events chronologically, including logs containing out-of-order timestamps.
5. Handle malformed records without unnecessarily terminating an investigation.
6. Maintain account-level and IP-level investigation statistics.
7. Produce readable findings that support further security investigation.
8. Verify implementation reliability through automated testing.

The project was designed as a defensive security monitoring and investigation exercise. Its findings identify activity requiring review; they do not independently establish malicious intent or confirm account compromise.

---

## 3. Log Format and Data Validation

The analyzer processes pipe-delimited authentication records containing the following fields:

- Timestamp
- Username
- IP address
- Authentication event type

Supported authentication event types include:

- `login_success`
- `login_failed`

The log-processing component validates records before they are passed to the analysis engine.

Malformed records are tracked separately, allowing the investigation to continue when individual entries cannot be processed.

Invalid-record reporting includes available line-number and validation-reason information.

The analyzer also incorporates defensive handling for malformed input and timestamp-processing errors.

## 4. Detection Methodology

### 4.1 Rolling Detection Window

The analyzer uses a configurable rolling detection window:

**Detection window:** 10 minutes

Rather than counting every event in the log, the detection engine maintains timestamped histories and removes expired events as newer events are processed.

An event expires when it is more than ten minutes older than the event currently being evaluated.

Events are sorted chronologically before analysis. Python's stable sorting preserves the original input order when timestamps are identical.

### 4.2 Detection Rule 001 — Repeated Failed Logins by User

**Threshold:** 3 failed attempts
**Window:** 10 minutes

This rule identifies repeated failed authentication attempts against an individual username.

Each username maintains a separate rolling history of failed-login timestamps.

An alert is generated when the number of failures crosses the configured threshold within the detection window.

The resulting finding includes:

- Username
- Number of failures
- Last observed source IP
- Alert timestamp

### 4.3 Detection Rule 002 — Repeated Failed Logins by IP

**Threshold:** 3 failed attempts
**Window:** 10 minutes

This rule identifies repeated failed authentication attempts originating from the same IP address.

Each IP address maintains an independent rolling history.

An alert is generated when the number of failures crosses the configured threshold.

The resulting finding includes:

- Source IP address
- Number of failures
- Alert timestamp

### 4.4 Detection Rule 003 — Successful Login After Repeated Failures

**Threshold:** At least 3 recent failed attempts
**Window:** 10 minutes

This rule identifies successful authentication occurring after repeated failed authentication attempts against the same username.

When a successful login event is processed, the analyzer checks that username's recent failed-login history.

If the threshold is satisfied, the event is recorded as a successful login following repeated failures.

The resulting finding includes:

- Username
- Number of preceding failed attempts
- Successful login timestamp
- IP address associated with the successful login

This correlation may warrant investigation for possible credential compromise or unauthorized access.

### 4.5 Detection Rule 004 — Multiple Accounts Targeted by One IP

**Threshold:** 3 distinct usernames
**Window:** 10 minutes

This rule identifies an IP address generating failed authentication attempts against multiple distinct accounts.

The analyzer maintains a rolling history of timestamped username and IP associations.

Distinct usernames are counted rather than total failed attempts.

An alert is generated when an IP address crosses the three-account threshold within the detection window.

The resulting finding includes:

- Source IP address
- Number of distinct accounts targeted
- List of targeted usernames
- Alert timestamp

This detection pattern may be consistent with password-spraying activity and should be reviewed alongside other available evidence.

---

## 5. Analysis Workflow

The analyzer follows a structured investigation workflow consisting of four primary stages.

### Stage 1 — Log Ingestion and Validation

Authentication records are read and evaluated for structural and data validity.

Valid events are separated from invalid records. Invalid entries are retained for reporting rather than silently discarded.

### Stage 2 — Chronological Event Processing

Valid events are sorted by timestamp before analysis.

The analyzer maintains separate rolling histories for:

- Failed authentication attempts by username.
- Failed authentication attempts by IP address.
- Distinct usernames targeted by individual IP addresses.

Expired entries are removed from these histories as the investigation advances.

### Stage 3 — Detection and Correlation

Each valid authentication event is evaluated against the applicable detection logic.

The analyzer evaluates failed-login thresholds and checks successful authentication events for preceding failures.

Alerts are generated when configured detection conditions are met.

### Stage 4 — Investigation Reporting

The results are passed to the report-generation component.

The report includes investigation totals, invalid-record information, detection findings, and historical account and IP statistics.

The program returns its structured investigation results after generating the report.

## 6. Investigation Output and Interpretation

The analyzer produces several categories of investigative information.

### 6.1 Investigation Summary

The summary reports:

- Total valid events processed.
- Successful login count.
- Failed login count.
- Invalid record count.

### 6.2 Detection Findings

Each detection rule has a separate reporting section.

Findings include the relevant username or IP address, observed activity, timestamps, and other supporting details available to that rule.

### 6.3 Historical Statistics

The analyzer also provides historical statistics independently of its threshold alerts.

These include:

- Failed authentication attempts grouped by username.
- Failed authentication attempts grouped by IP address.
- Distinct accounts targeted by each IP address.

Historical totals provide additional context when reviewing individual detection findings.

### 6.4 Interpretation Considerations

Detection alerts represent suspicious authentication patterns, not definitive proof of malicious activity.

Legitimate users may generate repeated failed attempts, and shared networks may cause multiple users to appear under the same IP address.

Findings should therefore be evaluated alongside additional evidence, including account activity, network context, endpoint telemetry, and authentication policies.

---

## 7. Testing and Verification

The analyzer is supported by an automated regression test suite.

**Recorded verification result:**

- Total automated tests: 56
- Passed: 56
- Failed: 0
- Errors: 0

The recorded test execution completed successfully.

### 7.1 Testing Coverage

The test suite covers multiple aspects of the analyzer, including:

- Valid and malformed authentication records.
- Timestamp parsing and validation.
- Chronological event processing.
- Rolling detection-window behavior.
- Repeated failed authentication attempts.
- IPv4 and IPv6 address handling.
- Unicode-aware input validation.
- Terminal-control character handling.
- Multiple-account targeting.
- Detection threshold behavior.
- Defensive error handling.

### 7.2 Regression Testing

The project uses Python's built-in `unittest` framework.

The recorded verification command was:

```bash
python3 -m unittest discover -s . -p 'test*.py' -v
```

All 56 tests passed in the recorded run.

## 8. Performance Evaluation

The project includes a separate benchmark script:

`benchmark_security_log_analyzer.py`

The benchmark documentation records performance measurements at different event volumes, including datasets ranging from 10,000 to 1,000,000 events.

The project also documents high-cardinality testing and memory measurements.

These benchmark results are historical recorded measurements and should not be interpreted as results from a new benchmark execution performed during preparation of this report.

Performance measurements provide an additional basis for evaluating the analyzer's behavior as input volume increases.

## 9. Limitations and Future Improvements

Although the analyzer implements several useful authentication-detection capabilities, it has limitations.

### 9.1 Detection Limitations

The current detection rules use fixed thresholds and a fixed ten-minute window.

These values may not be appropriate for every environment, account type, or authentication policy.

Future versions could support configurable detection profiles and environment-specific thresholds.

### 9.2 Contextual Analysis

The analyzer identifies suspicious patterns but does not independently establish whether an event is malicious.

Future improvements could incorporate:

- Known trusted IP ranges.
- Account-specific authentication baselines.
- Geographic login context.
- Authentication device information.
- Integration with additional security telemetry.

### 9.3 Reporting Improvements

Future reporting enhancements could include:

- Machine-readable JSON output.
- Exportable investigation summaries.
- Severity classification.
- Alert deduplication and correlation.
- Improved integration with security monitoring platforms.

### 9.4 Operational Improvements

Potential future development includes:

- Configurable detection thresholds.
- More flexible input formats.
- Additional authentication event types.
- Larger-scale performance testing.
- Integration with centralized logging systems.

---

## 10. Supporting Evidence

The following screenshots are maintained in the project's `evidence/` directory.

### 10.1 Analyzer Execution

**File:** `evidence/CN-002_Analyzer_Execution.png`

This screenshot documents the analyzer's execution and demonstrates its investigation-report output.

### 10.2 Automated Test Results

**File:** `evidence/CN-002_Test_Results.png`

This screenshot documents the automated regression test execution and its successful results.

Together, these screenshots provide visual supporting evidence of the implemented analyzer and its recorded verification.

## 11. Conclusion

The CipherNorth Security Log Analyzer demonstrates the design and implementation of a Python-based authentication log investigation tool.

The project combines structured input validation, chronological event processing, rolling-window detection, authentication correlation, historical statistics, and automated regression testing.

Its four detection rules identify several suspicious authentication patterns while preserving supporting information for further investigation.

The project also demonstrates defensive programming practices, attention to malformed input, and the importance of testing security-related detection logic.

The implementation provides a foundation for future development toward more configurable and comprehensive security monitoring capabilities.

---

**End of Report**

*CipherNorth — Security Research and Technical Portfolio*
cat <<'EOF' >> INVESTIGATION_REPORT.md

### 7.3 Final Verification — December 6, 2026

A fresh regression test run was performed during final project documentation.

- Automated tests passed: 56
- Failures: 0
- Errors: 0
- Execution time: 0.075 seconds
- Final result: OK

All automated tests passed successfully during this verification run.
EOF
