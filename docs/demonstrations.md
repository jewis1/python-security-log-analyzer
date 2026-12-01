
# Technical Demonstrations

## Overview

The following demonstrations were captured during the
development and validation of the Python Security Log Analyzer.

## A. Default Execution

```powershell
python analyzer.py
```

Authentication records were processed using the default
threshold of three failed attempts within five minutes.

A total of 16 failed authentication attempts were recorded
across five source IPs, with three IPs identified for
potential brute-force activity.

![Default execution](screenshots/analyzer-execution.png)

## B. Configurable Detection

```powershell
python analyzer.py --threshold 4 --window 1
```

The threshold was increased to four failed attempts,
and the detection window was reduced to one minute.

The same authentication dataset was processed, resulting
in one potential brute-force detection.

![Configurable detection](screenshots/configurable-detection.png)

## C. Malformed Log Handling

```powershell
python analyzer.py --file sample_logs/resilience_test.log
```

Malformed records, unrecognized authentication events,
and invalid timestamps were identified and skipped.

Valid records continued to be processed, and the
application completed with an exit status of 0.

![Malformed log handling](screenshots/resilience-validation.png)

## D. CSV Reporting

```powershell
python analyzer.py --report docs/demo-report.csv
Get-Content .\docs\demo-report.csv
```

Failed-login statistics and detection results were
exported to a structured CSV report.

![CSV reporting](screenshots/csv-report.png)

[View the generated CSV report](demo-report.csv)

## E. Automated Testing

```powershell
python -m pytest -q
```

A total of 73 automated tests were executed across
five test modules covering configuration, parsing,
detection, reporting, and command-line functionality.

All 73 tests passed successfully.

![Automated testing](screenshots/pytest-validation.png)

---

[Return to project overview](../README.md)
