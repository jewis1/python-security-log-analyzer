
# System Architecture

## Overview

The Python Security Log Analyzer is a command-line security
application designed to process authentication logs, aggregate
failed-login activity, identify potential brute-force attacks,
and generate structured security reports.

The application uses Python standard-library modules and
separates its responsibilities into configuration validation,
log parsing, threat detection, alerting, and reporting.

## Architectural Flow

```mermaid
flowchart TD
    A["Command-Line Arguments"] --> B["main()"]
    B --> C["validate_config()"]
    C --> D["Filesystem Safeguards"]
    D --> E["parse_logs()"]

    L["Authentication Log File"] --> E

    E --> F["check_login()"]
    E --> G["Aggregated Authentication Data"]

    G --> H["display_summary()"]
    H --> I["detect_brute_force()"]
    I --> J["display_alerts()"]
    J --> K{"CSV Report Requested?"}

    K -->|Yes| M["generate_csv_report()"]
    K -->|No| N["Exit Status 0"]
    M --> N

    C -.->|Configuration Error| X["Exit Status 1"]
    D -.->|Path Validation Error| X
    E -.->|Log Access Error| X
    M -.->|Export Error| X
```

## Architectural Components

| Component | Responsibility |
|---|---|
| main() | Coordinates application execution |
| validate_config() | Validates detection parameters |
| parse_logs() | Parses and aggregates authentication records |
| check_login() | Displays authentication outcomes |
| detect_brute_force() | Evaluates failed-login patterns |
| display_alerts() | Displays suspected brute-force activity |
| display_summary() | Displays failed-login statistics |
| generate_csv_report() | Exports structured detection results |

## Data Structures

The parsing layer returns three primary data structures:

- failed_count: Total number of failed authentication attempts.
- failed_by_ip: Dictionary mapping source IPs to failure counts.
- failed_times_by_ip: Dictionary mapping source IPs to lists
  of failed-login timestamps.

The detection engine returns detected_ips, a list containing
source IPs that satisfy the configured detection criteria.

## Detection Engine

Failed-login timestamps are grouped by source IP and sorted
chronologically.

The detection engine examines consecutive groups of timestamps
based on the configured threshold. If the elapsed time between
the first and last timestamp satisfies the configured detection
window, the source IP is flagged for possible brute-force activity.

Each qualifying source IP is included once in the detection results.

Default configuration:

- Failed-login threshold: 3 attempts
- Detection window: 5 minutes

## Defensive Programming

The application implements safeguards for:

- Invalid detection configurations
- Malformed authentication records
- Unrecognized authentication events
- Invalid timestamp formats
- Missing log files
- Filesystem permission errors
- Invalid report destinations
- Accidental source-log overwrites
- CSV export failures

Source-log protection uses path resolution and same-file
validation to identify report destinations that reference
the original authentication log.

## Reporting Layer

The application provides terminal-based authentication
notifications, failed-login summaries, and security alerts.

Optional CSV reports contain the following fields:

- source_ip
- failed_attempts
- brute_force_detected

## Automated Testing

The application is validated through five automated test modules:

- test_config.py
- test_parsing.py
- test_detection.py
- test_reporting.py
- test_cli.py

The verified test suite contains 73 passing automated tests.

## Architectural Scope

The analyzer operates on authentication log files using
batch processing. It is designed as a lightweight security
log analysis and threat detection project rather than a
production SIEM or continuous monitoring platform.

Detection is performed by source IP and identifies suspicious
authentication patterns rather than confirming malicious intent.
