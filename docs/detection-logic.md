
# Threat Detection Logic

## Overview

The Python Security Log Analyzer implements a configurable,
time-based detection mechanism to identify potential brute-force
authentication activity.

Rather than relying exclusively on cumulative failed-login
counts, the detection engine evaluates the temporal relationship
between failed authentication attempts originating from the
same source IP.

## Detection Configuration

| Parameter | Default | Purpose |
|---|---|---|
| Threshold | 3 attempts | Minimum number of failed logins |
| Window | 5 minutes | Maximum elapsed time between attempts |

Both parameters are configurable through the command-line
interface and validated before log processing begins.

## Detection Algorithm

```mermaid
flowchart TD
    A["Failed-login timestamps grouped by source IP"]
    A --> B{"Unprocessed source IP remaining?"}
    B -->|Yes| C["Sort timestamps chronologically"]
    C --> D{"Failure count >= threshold?"}
    D -->|No| B
    D -->|Yes| E["Select consecutive group of timestamps"]
    E --> F["Calculate elapsed time between first and last attempt"]
    F --> G{"Elapsed time <= detection window?"}
    G -->|Yes| H["Add source IP to detected_ips"]
    H --> I["Stop evaluating current IP"]
    I --> B
    G -->|No| J{"Another consecutive group available?"}
    J -->|Yes| K["Advance starting position"]
    K --> E
    J -->|No| B
    B -->|No| L["Return detected_ips"]

    classDef detection fill:#991b1b,color:#ffffff,stroke:#ef4444
    classDef output fill:#166534,color:#ffffff,stroke:#22c55e
    class H detection
    class L output
```

## Scenario A: Concentrated Authentication Failures

Source IP: 192.0.2.10

```mermaid
flowchart LR
    A["10:00<br/>Failure 1"] --> B["10:02<br/>Failure 2"]
    B --> C["10:04<br/>Failure 3"]
    C --> D["10:09<br/>Failure 4"]
    C -.-> E["3 failures in 4 minutes<br/>Threshold satisfied"]

    classDef alert fill:#991b1b,color:#ffffff,stroke:#ef4444
    class E alert
```

Result: Potential brute-force activity detected.

The first three authentication failures occur within four
minutes, satisfying the default detection configuration.

## Scenario B: Dispersed Authentication Failures

Source IP: 192.0.2.20

```mermaid
flowchart LR
    A["10:00<br/>Failure 1"] --> B["10:06<br/>Failure 2"]
    B --> C["10:12<br/>Failure 3"]
    C --> D["10:18<br/>Failure 4"]
    D -.-> E["No qualifying group<br/>Threshold not satisfied within window"]

    classDef normal fill:#166534,color:#ffffff,stroke:#22c55e
    class E normal
```

Result: No brute-force detection.

Although four failed authentication attempts occurred,
no consecutive group of three falls within five minutes.

## Detection Comparison

| Source IP | Total failures | Detection result |
|---|---|---|
| 192.0.2.10 | 4 | Detected |
| 192.0.2.20 | 4 | Not detected |

These illustrative scenarios demonstrate why time-based
detection provides additional context beyond cumulative
failed-login statistics.

## Detection Characteristics

- Authentication events are correlated by source IP.
- Failed-login timestamps are sorted before evaluation.
- Detection thresholds and time windows are configurable.
- The detection window includes its exact time boundary.
- Each qualifying source IP is reported once per execution.
- Evaluation stops after the first qualifying group for an IP.

## Detection Scope

Detection results indicate potentially suspicious authentication
activity rather than confirmed brute-force attacks. The analyzer
evaluates failed-login patterns by source IP using the configured
threshold and time window.
