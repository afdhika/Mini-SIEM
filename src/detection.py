from collections import defaultdict
from datetime import timedelta
import os
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
THRESHOLD = 3
TIME_WINDOW = timedelta(seconds=60)

failed_logins = defaultdict(list)

# for log in parsed_logs:
#     if log["event"] == "FAILED_LOGIN":
#         failed_logins[log["ip"]].append(log["timestamp"])

def get_severity(attempts):
    if attempts >= 5:
        return "HIGH"
    elif attempts >= 3:
        return "MEDIUM"
    else:
        return "LOW"


print("\n=== Brute Force Detection ===")

alerts = []

for ip, times in failed_logins.items():
    times.sort()

    for i in range(len(times)):
        start_time = times[i]
        count = 1

        for j in range(i + 1, len(times)):
            if times[j] - start_time <= TIME_WINDOW:
                count += 1
            else:
                break

        if count >= THRESHOLD:
            severity = get_severity(count)

            alert = {
                "ip": ip,
                "attempts": count,
                "severity": severity,
                "start_time": start_time,
                "end_time": times[j - 1]
            }

            alerts.append(alert)

            print(f"[{severity}] Possible brute force from IP {ip}")
            print(f"        Attempts : {count}")
            print(f"        Time     : {start_time} - {times[j - 1]}")
            break

REPORT_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORT_DIR, exist_ok=True)
report_path = os.path.join(REPORT_DIR, "incident_report.txt")

if not os.path.exists(report_path):
    with open(report_path, "w") as report:
        report.write("=== Incident Report ===\n\n")

    for alert in alerts:
        report.write(f"Type      : Brute Force Attack\n")
        report.write(f"Severity  : {alert['severity']}\n")
        report.write(f"Source IP : {alert['ip']}\n")
        report.write(f"Attempts  : {alert['attempts']}\n")
        report.write(f"Time      : {alert['start_time']} - {alert['end_time']}\n")
        report.write("-" * 30 + "\n")

print("\nIncident report generated.")

log_file = os.path.join(BASE_DIR, "logs", "auth.log")

print("\n=== Real-time Log Monitoring Started ===")
print("Waiting for new log entries...\n")

failed_attempts = defaultdict(list)
ALERTED_IPS = set()

with open(log_file, "r") as f:
    # lompat ke akhir file (biar cuma baca log baru)
    f.seek(0, 2)

    while True:
        line = f.readline()

        if not line:
            time.sleep(1)
            continue

        line = line.strip()
        print(f"[NEW LOG] {line}")

        # manual detection (simple tapi real)
        if "Failed password" in line:
            parts = line.split()
            ip = parts[parts.index("from") + 1]

            now = time.time()
            failed_attempts[ip].append(now)

            # bersihin attempt lama (>60 detik)
            failed_attempts[ip] = [
                t for t in failed_attempts[ip]
                if now - t <= 60
            ]

            attempt_count = len(failed_attempts[ip])

            if attempt_count >= THRESHOLD and ip not in ALERTED_IPS:
                severity = get_severity(attempt_count)

                alert_msg = (
                    f"[ALERT] {severity} brute force detected\n"
                    f"IP        : {ip}\n"
                    f"Attempts : {attempt_count} within 60 seconds\n"
                )

                print("\n" + alert_msg)

                with open(report_path, "a") as report:
                    report.write(alert_msg + "\n")

                ALERTED_IPS.add(ip)
