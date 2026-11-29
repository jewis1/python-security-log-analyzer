# Python Security Log Analyzer

A Python-based command-line security analysis tool developed to examine authentication records, identify suspicious failed-login patterns, and detect potential brute-force activity within configurable time windows.

## Project Overview

This project was initiated as a practical exploration of how Python programming fundamentals could be applied to cybersecurity and authentication monitoring.

What initially began as a simple failed-login detection script was gradually developed into a modular security analysis application. Throughout development, several challenges were encountered involving authentication data extraction, chronological event evaluation, configuration validation, filesystem protection, and application reliability.

Rather than relying solely on the number of failed authentication attempts, a time-based detection mechanism was implemented to distinguish isolated login failures from potentially suspicious patterns of activity.

Considerable attention was also given to debugging, exception handling, automated testing, and source-code refinement. Redundant data structures were eliminated, existing functionality was preserved, and unnecessary implementation complexity was reduced.

## Core Capabilities

- Authentication records are extracted and classified according to their event types.
- Failed-login attempts are aggregated independently by source IP address.
- Potential brute-force activity is identified through configurable threshold-based sliding-window analysis.
- Malformed records, invalid timestamps, and unrecognized authentication events are identified and excluded from analysis.
- Detection parameters and file destinations are configured through a command-line interface.
- Authentication statistics and detection results are exported into structured CSV reports when requested.
- Source authentication logs are protected against accidental report overwrites, including destinations referencing the same underlying file.
- Application behavior is evaluated through automated unit, integration, and command-line tests.

## Development Challenges & Engineering Decisions

### Authentication Data Processing

During earlier stages of development, failed-login statistics were maintained across multiple independent data structures. This introduced unnecessary redundancy and the potential for inconsistent results.

The parsing mechanism was subsequently refined so that failure counts and source IP statistics could be derived directly from collected authentication timestamps.

### Time-Based Threat Detection

A significant challenge was encountered when repeated authentication failures occurred across extended or irregular periods.

A sliding-window detection mechanism was implemented to evaluate consecutive groups of failed-login attempts within a configurable time interval. Chronological sorting was incorporated to accommodate authentication records that were not necessarily recorded in sequential order.

Duplicate brute-force alerts from the same source IP were also prevented.

### Error Handling & Application Resilience

Several failure conditions were considered throughout development, including malformed authentication records, invalid configuration values, inaccessible files, missing directories, and unsuccessful CSV exports.

Exception-handling mechanisms were incorporated so that anticipated failures could be communicated without unnecessary application termination. Invalid individual authentication records were excluded while remaining valid records continued to be processed.

### Filesystem Protection & Data Integrity

During the implementation of CSV reporting, the possibility of accidentally overwriting the original authentication log was identified.

Filesystem validation was introduced to prevent report destinations from referencing the source log, including through hard links.

This protection was subsequently strengthened so that unexpected filesystem inspection errors would prevent report generation rather than allow execution to proceed without reliable validation.

### Automated Testing & Source-Code Refinement

As additional functionality was introduced, manual verification became increasingly difficult to maintain consistently.

An automated testing infrastructure was established using pytest to evaluate individual functions, integrated application behavior, and command-line execution.

Following the implementation of the core functionality, the source code was reviewed to eliminate redundant operations, standardize documentation, preserve modularity, and improve maintainability.

## Application Architecture

The application was organized around eight core functions, with individual responsibilities assigned to configuration validation, authentication processing, threat detection, statistical reporting, CSV generation, and application coordination.

Authentication records are processed through the following sequence:

1. Command-line configuration and filesystem validation.
2. Authentication record parsing and classification.
3. Failed-login timestamp collection and statistical aggregation.
4. Chronological sorting and sliding-window evaluation.
5. Security alert generation.
6. Optional CSV report generation.

## Installation & Usage

The application was developed using Python, with its core functionality implemented entirely through standard-library modules.

No third-party dependencies are required for normal application execution. Pytest is required for automated testing.

The application may be executed using the default authentication dataset:

`python analyzer.py`

Custom detection parameters may be specified:

`python analyzer.py --threshold 3 --window 5`

An alternative authentication log may be supplied:

`python analyzer.py --file sample_logs/resilience_test.log`

A structured CSV report may be generated:

`python analyzer.py --report report.csv`

## Detection Demonstration

Under the default configuration, potential brute-force activity is identified when three or more failed authentication attempts from the same source IP occur within a five-minute window.

The primary sample authentication log was constructed to demonstrate several detection scenarios, including concentrated login failures, isolated attempts, irregular event intervals, and activity distributed across independent source IP addresses.

| Metric | Result |
|---|---:|
| Failed authentication attempts | 16 |
| Unique source IPs associated with failures | 5 |
| Potential brute-force detections | 3 |
| Detection threshold | 3 attempts |
| Detection window | 5 minutes |

A secondary authentication dataset was included to demonstrate parsing resilience when valid authentication events are accompanied by malformed records, invalid timestamps, and unrecognized event types.

## CSV Security Reporting

A structured CSV reporting mechanism was implemented to provide an exportable representation of failed-login statistics and detection outcomes.

The following fields are included:

| Field | Description |
|---|---|
| source_ip | Source IP associated with failed authentication attempts |
| failed_attempts | Total failed attempts associated with the source IP |
| brute_force_detected | Boolean indication of whether the detection criteria were satisfied |

## Automated Testing

The application's functionality was evaluated through five dedicated automated test modules.

| Testing category | Local test cases |
|---|---:|
| Configuration validation | 11 |
| Authentication parsing | 11 |
| Brute-force detection | 16 |
| CSV reporting and filesystem protection | 18 |
| Command-line execution | 17 |
| **Total** | **73** |

During the final local regression, all 73 test cases were passed in 2.04 seconds.

Particular attention was given to detection-window boundaries, chronological event sorting, independent source IP evaluation, malformed record handling, filesystem protection, and application exit statuses.

The development dependencies may be installed using:

`python -m pip install -r requirements-dev.txt`

The automated test suite may be executed using:

`python -m pytest -q`

## Technologies & Development Environment

- Python
- pytest
- Git and GitHub
- Visual Studio Code
- Windows PowerShell
- Python Standard Library: argparse, csv, datetime, pathlib

## Scope & Limitations

This application was developed as an educational cybersecurity portfolio project rather than a production-grade security monitoring platform.

Detection is limited to threshold-based analysis of supported authentication records. Real-time monitoring, distributed attack correlation, threat intelligence integration, and automated incident response have not been implemented.

Source IP values are treated as supplied by the authentication records, and filesystem protection does not eliminate all possible race conditions.

Generated alerts are intended to indicate potentially suspicious authentication activity rather than establish definitive evidence of malicious intent.

## Author

Jehad Ewis

Developed as part of an ongoing pursuit of Information Technology, Python programming, cybersecurity, and security engineering.

Through this project, practical experience was gained in translating foundational programming concepts into security-oriented functionality, evaluating engineering decisions, debugging application behavior, and maintaining software reliability through automated testing.
