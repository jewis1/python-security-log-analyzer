
# Python Security Log Analyzer

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Testing](https://img.shields.io/badge/Tests-73%20Passed-brightgreen)
![Version](https://img.shields.io/badge/Version-2.0-blue)

## Project Overview

The Python Security Log Analyzer was developed to strengthen
my understanding of Python programming and its practical
application to cybersecurity and security monitoring.

What initially began as a basic login-status evaluation
program was gradually expanded into a configurable
authentication log analysis tool capable of identifying
potential brute-force activity.

Throughout development, particular attention was given to
log parsing, timestamp validation, error handling, detection
accuracy, structured reporting, and automated testing.

## Core Capabilities

- Authentication log parsing and event classification
- Failed-login counting and source IP tracking
- Time-based brute-force detection
- Configurable detection thresholds and time windows
- Malformed authentication record handling
- Invalid timestamp and configuration validation
- Structured CSV security reporting
- Source log overwrite protection
- Automated testing and regression validation

## Development Challenges

Several challenges were encountered throughout the
development of this application.

Initially, detection was based on cumulative failed-login
counts. This approach was later expanded to evaluate
failed authentication attempts within a configurable
time window.

Additional challenges included handling invalid timestamps,
malformed records, inconsistent event ordering, filesystem
errors, and preventing generated reports from overwriting
source authentication logs.

Automated tests were introduced to validate these
behaviors and reduce the likelihood of regressions
as new functionality was implemented.

## System Architecture

The application is organized around the following
processing stages:

1. Command-line configuration and validation
2. Authentication log parsing
3. Failed-login aggregation by source IP
4. Time-based brute-force detection
5. Terminal output and optional CSV reporting

Detailed documentation:

- [System Architecture](docs/architecture.md)
- [Threat Detection Logic](docs/detection-logic.md)
- [Technical Demonstrations](docs/demonstrations.md)

## Getting Started

### Requirements

- Python 3
- Pytest for automated testing

### Default Execution

```powershell
python analyzer.py
```

The default detection configuration identifies source IPs
associated with at least three failed authentication
attempts within five minutes.

### Custom Detection Configuration

```powershell
python analyzer.py --threshold 4 --window 1
```

### Custom Authentication Log

```powershell
python analyzer.py --file sample_logs/resilience_test.log
```

### CSV Report Generation

```powershell
python analyzer.py --report docs/demo-report.csv
```

## Command-Line Arguments

| Argument | Default | Description |
|---|---|---|
| `--threshold` | 3 | Minimum failed-login attempts |
| `--window` | 5 | Detection window in minutes |
| `--file` | sample_logs/login.log | Authentication log path |
| `--report` | None | Optional CSV report destination |

## Technical Demonstration

The sample authentication dataset contains 16 failed
login attempts distributed across five source IPs.

Under the default detection configuration, three source
IPs are identified for potential brute-force activity.

![Analyzer execution](docs/screenshots/analyzer-execution.png)

Additional demonstrations covering configurable detection,
malformed record handling, CSV reporting, and automated
testing are available in the
[Technical Demonstrations](docs/demonstrations.md) documentation.

A sample generated report is also available:
[CSV Security Report](docs/demo-report.csv).

## Automated Testing

Development dependencies can be installed using:

```powershell
python -m pip install -r requirements-dev.txt
```

The complete automated test suite can be executed using:

```powershell
python -m pytest -q
```

Testing is organized across five modules:

- Configuration validation
- Authentication log parsing
- Threat detection
- CSV reporting
- Command-line functionality

All 73 automated tests passed during final
regression validation.

![Automated test results](docs/screenshots/pytest-validation.png)

## Repository Structure

```text
python-security-log-analyzer/
├── docs/
│   ├── screenshots/
│   ├── architecture.md
│   ├── detection-logic.md
│   ├── demonstrations.md
│   └── demo-report.csv
├── sample_logs/
│   ├── login.log
│   └── resilience_test.log
├── tests/
│   ├── test_cli.py
│   ├── test_config.py
│   ├── test_detection.py
│   ├── test_parsing.py
│   └── test_reporting.py
├── .gitignore
├── analyzer.py
├── README.md
└── requirements-dev.txt
```

## Project Scope

This application was developed as an educational
security engineering project focused on authentication
log analysis and rule-based threat detection.

It operates through batch processing rather than
continuous, real-time security monitoring.

Detection results indicate potentially suspicious
authentication patterns and do not independently
confirm malicious activity.

## Technologies

- Python
- Pytest
- CSV
- Git
- GitHub
- Visual Studio Code

## Author

Jehad Ewis
