# CipherNorth | Portfolio Index

**Learn deliberately. Build responsibly. Improve continuously.**

Welcome to CipherNorth, a developing cybersecurity portfolio documenting technical education, practical investigations, original projects, and independent research.

This index provides an overview of the portfolio, its technical focus areas, and its current body of work.

---

## 1. Portfolio Overview

CipherNorth documents the development of practical cybersecurity knowledge through structured learning, independent study, technical experimentation, and original project development.

The objective is to develop the technical understanding and practical judgement required to investigate security problems, build responsible solutions, and contribute meaningfully to the cybersecurity field.

**[Return to Main Portfolio](README.md)**

## 2. Technical Focus Areas

### Penetration Testing
Developing an understanding of security assessment methodologies, vulnerability identification, and ethical testing within authorised environments.

### Defensive Security
Learning to identify suspicious activity, analyse security events, investigate threats, and develop detection capabilities.

### Digital Forensics
Building skills in digital evidence handling, forensic investigation, event reconstruction, and incident analysis.

### Security Automation
Using Python and scripting to develop tools that improve security monitoring, analysis, and repetitive workflows.

## 3. Technical Foundations

The portfolio progressively develops knowledge and practical experience across several foundational disciplines.

| Discipline | Development Focus |
|---|---|
| Python Programming | Programming fundamentals, scripting, data analysis, and security automation |
| Linux | Command-line operations, system administration, permissions, processes, and log analysis |
| Networking | Network architecture, protocols, traffic analysis, and network security |
| Cybersecurity Fundamentals | Authentication, cryptography, vulnerabilities, threats, and risk management |
| Version Control | Git, GitHub, version management, and technical documentation |

**Current learning area:**

- [Python Development](01_FOUNDATIONS/02_Python/README.md)

## 4. Project Directory

Original technical projects demonstrate the practical application of cybersecurity knowledge through independent development, controlled experimentation, investigation, testing, and documentation.

### CN-001 — Authentication Log Reliability and Detection Research

**Status:** Research and development in progress

**Disciplines:** Defensive Security, Digital Forensics, Security Automation

**Technologies:** Python, datetime, exception handling, synthetic Linux authentication logs

An ongoing research project investigating how timestamp inconsistencies, missing information, event ordering, and variations in authentication log formats can affect automated security detection and forensic event reconstruction.

**Initial technical work includes:**

- Timestamp parsing, timezone handling, and UTC normalization.
- Exception handling and validation of malformed timestamps.
- Python-based analysis of synthetic SSH authentication logs.
- Identification and counting of successful and failed login attempts.
- Initial threshold-based detection of repeated authentication failures.
- Controlled testing and documented prototype limitations.

**Project deliverables:**

- [Project Documentation](07_Projects/01_Authentication_Log_Reliablity/README.md)
- [Authentication Log Analyzer](07_Projects/01_Authentication_Log_Reliablity/datasets/authentication_log_analyzer.py)
- [Initial Test Results](07_Projects/01_Authentication_Log_Reliablity/datasets/authentication_log_analyzer_results.md)

### CN-002 — CipherNorth Security Log Analyzer

**Status:** Completed initial implementation and testing

**Disciplines:** Defensive Security, Security Automation

**Technologies:** Python, datetime, IP address validation, automated testing, performance benchmarking

An original Python security analysis tool that processes authentication logs, validates records, and identifies potentially suspicious login activity through chronological analysis and configurable detection rules.

**Technical capabilities include:**

- Detection of repeated failed login attempts against individual accounts.
- Detection of repeated failures originating from individual IP addresses.
- Identification of successful logins following repeated authentication failures.
- Detection of potential password spraying across multiple accounts.
- Rolling ten-minute detection windows and chronological event processing.
- IPv4 and IPv6 normalization, Unicode-aware processing, and defensive input validation.
- Automated regression and hardening tests, plus performance benchmarking.

**Project deliverables:**

- [Project Documentation](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/README.md)
- [Investigation Report](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/INVESTIGATION_REPORT.md)
- [Python Source Code](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/security_log_analyzer.py)
- [Automated Tests](01_FOUNDATIONS/02_Python/PROJECT_02_SECURITY_LOG_ANALYZER/test_security_log_analyzer.py)

### Project Frank — Python-Based Account Activity Investigation

**Status:** Functional educational prototype

**Disciplines:** Cybersecurity, Python Development, Digital Forensics Foundations

**Technologies:** Python 3, standard library

A Python-based investigation prototype that examines synthetic account activity records, reconstructs an event timeline, identifies missing expected information, and generates structured incident findings.

**Technical capabilities include:**

- Chronological reconstruction of account activity.
- Examination and validation of structured event records.
- Identification of missing expected IP-address information.
- Anomaly identification and evidence-based reporting.
- Documentation of investigative findings and technical limitations.

**Project deliverables:**

- [Project Documentation](01_FOUNDATIONS/02_Python/PROJECT_FRANK/README.md)
- [Python Source Code](01_FOUNDATIONS/02_Python/PROJECT_FRANK/project_frank.py)

### Next Development Areas

Future work will expand the portfolio through additional projects in digital forensics, network security, defensive detection engineering, security automation, and independent technical research.

Each project will document its objectives, methodology, implementation, testing, findings, limitations, and potential improvements.

## 5. Practical Development

The portfolio will progressively include:

- Structured learning notes and technical exercises.
- Documented cybersecurity laboratory investigations.
- Original Python scripts and security tools.
- Defensive security and digital forensics exercises.
- Technical research and experimental findings.
- Project documentation, testing, and lessons learned.
- Open-source contributions and collaborative work.

## 6. Research and Documentation

Technical documentation is an important part of this portfolio.

Research and project records will aim to explain:

- The problem being investigated.
- The technical approach and methodology.
- Implementation decisions.
- Results and observations.
- Limitations and potential improvements.
- Lessons learned.

## 7. Ethics and Professional Responsibility

All security testing and practical investigations will be conducted within authorised environments and in accordance with applicable laws and ethical guidelines.

CipherNorth prioritises:

- Responsible security research.
- Respect for privacy and confidentiality.
- Safe handling of digital evidence and information.
- Clear documentation of methods and findings.
- Honest representation of technical abilities and results.

## 8. Development Philosophy

CipherNorth is built around continuous learning, practical experimentation, and responsible technical development.

The guiding principles are:

1. Learn deliberately.
2. Practise consistently.
3. Build original work.
4. Document accurately.
5. Seek independent feedback.
6. Improve continuously.

Progress will be measured through demonstrated understanding, reproducible work, technical quality, and meaningful contributions.

---

**CipherNorth | Cybersecurity Portfolio**

*Learn deliberately. Build responsibly. Improve continuously.*