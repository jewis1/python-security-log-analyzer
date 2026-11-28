
import argparse
import csv
from datetime import datetime, timedelta
from pathlib import Path


# Validate the failed-login threshold and detection time window.
def validate_config(threshold, window):
    if type(threshold) != int:
        raise ValueError("Threshold must be a positive integer.")

    if threshold <= 0:
        raise ValueError("Threshold must be greater than zero.")

    if not isinstance(window, timedelta):
        raise ValueError("Detection window must be a timedelta object.")

    if window <= timedelta(0):
        raise ValueError("Detection time window must be greater than zero.")


# Display the authentication outcome.
def check_login(status):
    if status == "FAILED":
        print("Security Alert: Failed login detected.")
    elif status == "SUCCESS":
        print("Login successful.")


# Parse authentication logs and collect failed-login statistics.
def parse_logs(log_path):
    failed_times_by_ip = {}

    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    with open(log_path, "r") as log_file:
        for line in log_file:
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            parts = line.split()

            # Reject malformed or unrecognized authentication records
            if len(parts) != 5:
                print(f"Malformed log entry: {line}")
                continue

            event_type = parts[2]

            if event_type != "LOGIN_FAILED" and event_type != "LOGIN_SUCCESS":
                print(f"Unrecognized authentication event: {line}")
                continue

            timestamp_text = parts[0] + " " + parts[1]

            try:
                timestamp = datetime.strptime(timestamp_text, "%Y-%m-%d %H:%M:%S")
            except ValueError as error:
                print(f"Invalid timestamp format: {timestamp_text} - {error}")
                continue

            if event_type == "LOGIN_FAILED":
                username = parts[3]
                source_ip = parts[4]

                # Group failed-login timestamps by source IP
                if source_ip in failed_times_by_ip:
                    failed_times_by_ip[source_ip].append(timestamp)
                else:
                    failed_times_by_ip[source_ip] = [timestamp]

                print("Failed login user:", username)
                print("Source IP:", source_ip)
                print(f"Timestamp: {timestamp}")

                check_login("FAILED")

            elif event_type == "LOGIN_SUCCESS":
                check_login("SUCCESS")

    # Derive failure statistics from the collected timestamps
    failed_by_ip = {}
    failed_count = 0

    for ip, timestamps in failed_times_by_ip.items():
        failed_by_ip[ip] = len(timestamps)
        failed_count += len(timestamps)

    return failed_count, failed_by_ip, failed_times_by_ip

# Identify source IPs exceeding the failed-login threshold within the configured detection window
def detect_brute_force(failed_times_by_ip, threshold, window):
    detected_ips = []

    for ip, timestamps in failed_times_by_ip.items():
        timestamps = sorted(timestamps)

        # Examine consecutive groups of failed-login attempts
        if len(timestamps) >= threshold:
            for i in range(len(timestamps) - threshold + 1):
                if timestamps[i + threshold - 1] - timestamps[i] <= window:
                    detected_ips.append(ip)
                    break

    return detected_ips


# Display security alerts for suspected brute-force activity.
def display_alerts(detected_ips):
    for ip in detected_ips:
        print(f"Security Alert: Possible brute force attack detected from IP {ip}.")

# Export failed-login statistics and detection results to a CSV file
def generate_csv_report(report_path, failed_by_ip, detected_ips):
    with open(report_path, "w", newline="", encoding="utf-8") as report_file:
        writer = csv.writer(report_file)
        writer.writerow(["source_ip", "failed_attempts", "brute_force_detected"])


        for ip, count in failed_by_ip.items():
            brute_force_detected = ip in detected_ips
            writer.writerow([ip, count, brute_force_detected])

# Display total failed-login attempts and their distribution by source IP.
def display_summary(failed_count, failed_by_ip):
    print("\nSummary of failed login attempts:")
    print(f"Total failed login attempts: {failed_count}")
    print("Failed login attempts by source IP:")

    for ip, count in failed_by_ip.items():
        print(f"{ip}: {count}")


# Coordinate command-line configuration, log analysis, and report generation.
def main(report_path=None):
    parser = argparse.ArgumentParser(description="Python Security Log Analyzer")

    parser.add_argument("--threshold", type=int, default=3,
                        help="Failed login threshold (default: 3)")
    parser.add_argument("--window", type=int, default=5,
                        help="Detection window in minutes (default: 5)")
    parser.add_argument("--file", type=str, default=None,
                        help="Path to authentication log file (default: sample_logs/login.log)")
    parser.add_argument("--report", type=str, default=None,
                        help="Path to export CSV security report")

    args = parser.parse_args()

    if args.report is not None:
        report_path = Path(args.report)

    threshold = args.threshold

    # Validate the detection configuration before processing logs.
    try:
        window = timedelta(minutes=args.window)
        validate_config(threshold, window)
    except OverflowError:
        print("Configuration error: Detection time window is too large.")
        return 1
    except ValueError as error:
        print(f"Configuration error: {error}")
        return 1

    if args.file:
        log_path = Path(args.file)
    else:
        log_path = Path(__file__).resolve().parent / "sample_logs" / "login.log"

    # Protect the source log from accidental report overwrites.
    if report_path is not None:
        try:
            if report_path.resolve() == log_path.resolve():
                print("Report error: Report destination cannot match the source log file.")
                return 1

            # Check whether both paths reference the same underlying file.
            try:
                same_file = report_path.samefile(log_path)
            except FileNotFoundError:
                same_file = False

            if same_file:
                print("Report error: Report destination references the source log file.")
                return 1

        except (OSError, RuntimeError, ValueError) as error:
            print(f"Report error: Unable to validate filesystem paths: {error}")
            return 1

    # Process authentication records and handle log-access failures.
    try:
        failed_count, failed_by_ip, failed_times_by_ip = parse_logs(log_path)
    except FileNotFoundError as error:
        print(error)
        return 1
    except PermissionError as error:
        print(f"Permission denied: {error}")
        return 1
    except OSError as error:
        print(f"Unable to access log file: {error}")
        return 1
    except Exception as error:
        print(f"An unexpected error occurred while parsing logs: {error}")
        return 1

    display_summary(failed_count, failed_by_ip)

    print(f"\n{args.window}-minute brute force detection:")
    detected_ips = detect_brute_force(failed_times_by_ip, threshold, window)
    display_alerts(detected_ips)

    # Export detection results when a report destination is specified.
    if report_path is not None:
        try:
            generate_csv_report(report_path, failed_by_ip, detected_ips)
        except FileNotFoundError as error:
            print(f"Report error: Destination directory not found: {error}")
            return 1
        except PermissionError as error:
            print(f"Report error: Permission denied: {error}")
            return 1
        except IsADirectoryError as error:
            print(f"Report error: Destination is a directory: {error}")
            return 1
        except OSError as error:
            print(f"Report error: Unable to write CSV report: {error}")
            return 1
        except (csv.Error, ValueError) as error:
            print(f"Report error: CSV export failed: {error}")
            return 1

        print(f"\nCSV report generated successfully: {report_path}")

    return 0


# Execute the analyzer and communicate its process exit status.
if __name__ == "__main__":
    raise SystemExit(main())
