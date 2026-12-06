# CipherNorth | Cybersecurity Portfolio

**Learn deliberately. Build responsibly. Improve continuously.**

Welcome to CipherNorth, an independent cybersecurity learning and technical development portfolio.

This repository documents the development of practical cybersecurity knowledge through structured learning, hands-on experimentation, original Python projects, defensive security investigations, and independent technical research.

CipherNorth focuses on building genuine technical capability through practical problem-solving, reproducible experimentation, careful documentation, and continuous improvement.

The objective is not simply to learn cybersecurity concepts, but to understand them, apply them, test them, and communicate the results responsibly.

---

## Technical Focus Areas

- **Defensive Security** — Analysing security events, identifying suspicious activity, and developing detection capabilities.
- **Penetration Testing** — Learning security assessment methodologies and vulnerability identification within authorised environments.
- **Digital Forensics** — Investigating digital evidence, examining audit records, and reconstructing security-related timelines.
- **Security Automation** — Developing Python-based tools to improve security analysis, validation, and investigative workflows.

## Featured Technical Projects

The following projects demonstrate the practical application of programming, defensive security concepts, investigation, and technical research.

### CN-001 — Authentication Log Reliability and Detection Research


**Disciplines:** Defensive Security | Digital Forensics | Security Automation

**Status:** Research and development in progress

An ongoing research project investigating how timestamp inconsistencies, missing information, event ordering, and variations in Linux authentication log formats can affect automated security detection and forensic event reconstruction.

**Initial technical work:**

- Python-based authentication log analysis.
- Timestamp parsing and timezone normalization.
- Exception handling and malformed timestamp validation.
- Analysis of synthetic SSH authentication records.
- Initial detection of repeated authentication failures.
- Controlled testing and documented limitations.

**Project resources:**

- [Project Documentation](07_Projects/01_Authentication_Log_Reliablity/README.md)
- [Authentication Log Analyzer](07_Projects/01_Authentication_Log_Reliablity/datasets/authentication_log_analyzer.py)
- [Initial Test Results](07_Projects/01_Authentication_Log_Reliablity/datasets/authentication_log_analyzer_results.md)

### CN-002 — CipherNorth Security Log Analyzer

**Disciplines:** Defensive Security | Security Automation

**Status:** Initial implementation and testing completed

An original Python security analysis tool designed to process authentication logs, validate records, and identify potentially suspicious login activity through chronological analysis and configurable detection rules.

**Technical capabilities:**

- Detection of repeated failed login attempts against individual accounts.
- Detection of repeated failures originating from individual IP addresses.
- Identification of successful logins following repeated authentication failures.
- Detection of potential password spraying across multiple accounts.
- Rolling ten-minute detection windows.
- Chronological event processing, including out-of-order timestamps.
- IPv4 and IPv6 normalization.
- Unicode-aware processing and defensive input validation.
- Automated regression and hardening tests.
- Performance and memory benchmarking.

**Project resources:**

- [Project Documentation](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/README.md)
- [Investigation Report](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/INVESTIGATION_REPORT.md)
- [Python Source Code](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/security_log_analyzer.py)
- [Automated Tests](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/test_security_log_analyzer.py)

### Project Frank — Account Activity Investigation

**Disciplines:** Cybersecurity | Python Development | Digital Forensics Foundations

**Status:** Functional educational prototype

A Python-based investigation prototype that examines synthetic account activity records, reconstructs an event timeline, identifies missing expected information, and generates structured incident findings.

**Technical capabilities:**

- Chronological reconstruction of account activity.
- Structured audit-record examination and validation.
- Identification of missing expected IP-address information.
- Anomaly identification.
- Evidence-based investigative reporting.
- Documentation of technical findings and limitations.

**Project resources:**

- [Project Documentation](01_FOUNDATIONS/02_Python/PROJECT_FRANK/README.md)
- [Python Source Code](01_FOUNDATIONS/02_Python/PROJECT_FRANK/project_frank.py)

---

## Technical Foundations

CipherNorth's development is built around several core technical disciplines:

| Discipline | Development Focus |
|---|---|
| Python Programming | Programming fundamentals, scripting, data processing, and security automation |
| Linux | Command-line operations, permissions, processes, system administration, and log analysis |
| Networking | Network architecture, protocols, addressing, and traffic analysis |
| Cybersecurity Fundamentals | Authentication, cryptography, vulnerabilities, threats, and risk management |
| Version Control | Git, GitHub, source control, and technical documentation |
| Digital Forensics | Evidence handling, event correlation, timeline reconstruction, and investigative reporting |

[Explore Python Development](01_FOUNDATIONS/02_Python/README.md)

## Current Development

Ongoing development includes:

- Expanding Python programming and security automation capabilities.
- Strengthening networking and Linux fundamentals.
- Developing defensive security and digital forensics projects.
- Investigating authentication log reliability and detection engineering.
- Building reproducible technical experiments.
- Improving software testing, documentation, and code quality.

New projects and research will be added as they develop.

## Development Standards

Every project aims to demonstrate:

- Clearly defined objectives and scope.
- Practical application of technical knowledge.
- Readable, maintainable, and organised implementation.
- Appropriate validation and testing.
- Reproducible methods and documented results.
- Honest reporting of limitations.
- Responsible and ethical conduct.

All security testing and practical investigations are conducted within authorised environments using synthetic data or appropriately permitted systems.

## Explore the Portfolio

The portfolio index provides a broader overview of technical projects, learning areas, research, and ongoing development.

**[Explore the Complete CipherNorth Portfolio Index](PORTFOLIO_INDEX.md)**

---

## The CipherNorth Philosophy

CipherNorth represents a commitment to developing genuine technical capability through curiosity, discipline, practical experimentation, and continuous improvement.

Progress is demonstrated through the work itself: what is built, how it is tested, what is learned, and how effectively the results are communicated.

**CipherNorth**

*Learn deliberately. Build responsibly. Improve continuously.*
