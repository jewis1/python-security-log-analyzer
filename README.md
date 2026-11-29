# Python Security Log Analyzer

A Python-based command-line security analysis tool designed to process authentication logs, identify suspicious failed-login patterns, and detect potential brute-force activity using configurable threshold-based sliding-window analysis.

## Project Overview

Authentication logs provide valuable insight into suspicious activity, unauthorized access attempts, and potential security threats. However, individual failed login attempts do not necessarily indicate malicious behavior.

This project demonstrates how Python can be applied to security monitoring by aggregating authentication events, evaluating their chronological relationships, and identifying source IP addresses that meet configurable detection criteria.

Developed as a hands-on cybersecurity portfolio project, the application emphasizes modular programming, defensive error handling, data integrity, automated testing, and practical security automation.

## Core Capabilities

- Authentication log parsing and event classification.
- Failed-login aggregation by source IP address.
- Configurable detection thresholds and time windows.
- Sliding-window brute-force detection.
- Malformed record handling and parsing resilience.
- Command-line configuration and execution.
- Structured CSV security report generation.
- Source-log overwrite and hard-link protection.
- Automated unit, integration, and command-line testing.
## Technologies (WBU)
-Python

-Git

-GitHub
## Current Status
This project is in demonstration (demo) mode; as time progresses, I will continue learning Python and security engineering as a whole. 
## Planned Improvements
Future versions will revolve around:
-Reading login events from a file

-Counting repeated failed login attempts

-Tracking source IP addresses

-Detecting potential brute-force activity

-Assigning alert severity levels

-Generating security reports

## Development & Testing Resources
PowerShell_Command_Referencs.ps1

- Responsible for file documentation for PowerShell executables for log file inspection, verifying file integrity, executing analyzer.py for each change commit, and test error handling. 

## Author
Jehad Ewis 
