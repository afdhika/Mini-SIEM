from collections import defaultdict
from datetime import timedelta
import os
import time

# ======================
# CONFIGURATION
# ======================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "auth.log")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
REPORT_PATH = os.path.join(REPORT_DIR, "incident_report.txt")

THRESHOLD = 3          # failed attempts
TIME_WINDOW = 60       # seconds

os.makedirs(REPORT_DIR, exist_ok=True)

# ======================
# HELPERS
# ======================
def get_severity(attempts):
    if attempts >= 5:
        return "HIGH"
    elif attempts >= 3:
        return "MEDIUM"
    else:
        return "LOW"


# ======================
# INIT REPORT FILE
# ======================
if not os.path.exists(REPORT_PATH):
    with open(REPORT_PATH, "w") as report:
        report.write("=== Incident Report ===\n\n")

print("\n=== Real-time Log Monitoring Started ===")
print("Waiting for new log entries...\n")

# ======================
# RUNTIME STATES
# ======================
failed_attempts = defaultdict(list)   # ip -> timestamps
alerted_ips = set()                   # brute force already alerted
suspected_ips = set()                 # brute force IPs waiting for success

# ======================
# REAL-TIME MONITORING
# ======================
with open(LOG_FILE, "r") as f:
    # lompat ke akhir file
    f.seek(0, 2)

    while True:
        line = f.readline()

        if not line:
            time.sleep(1)
            continue

        line = line.strip()
        print(f"[NEW LOG] {line}")

        # ======================
        # FAILED LOGIN DETECTION
        # ======================
        if "Failed password" in line:
            parts = line.split()
            ip = parts[parts.index("from") + 1]

            now = time.time()
            failed_attempts[ip].append(now)

            # cleanup old attempts
            failed_attempts[ip] = [
                t for t in failed_attempts[ip]
                if now - t <= TIME_WINDOW
            ]

            attempt_count = len(failed_attempts[ip])

            if attempt_count >= THRESHOLD and ip not in alerted_ips:
                severity = get_severity(attempt_count)
                suspected_ips.add(ip)

                alert_msg = (
                    f"[ALERT] {severity} brute force detected\n"
                    f"IP        : {ip}\n"
                    f"Attempts : {attempt_count} within {TIME_WINDOW} seconds\n"
                )

                print("\n" + alert_msg)

                with open(REPORT_PATH, "a") as report:
                    report.write(alert_msg + "\n")

                alerted_ips.add(ip)

        # ======================
        # SUCCESSFUL LOGIN AFTER BRUTE FORCE
        # ======================
        if "Accepted password" in line:
            parts = line.split()
            ip = parts[parts.index("from") + 1]

            if ip in suspected_ips:
                alert_msg = (
                    "[CRITICAL] Possible Account Compromise Detected\n"
                    f"Source IP : {ip}\n"
                    "Reason    : Successful login after brute force activity\n"
                )

                print("\n" + alert_msg)

                with open(REPORT_PATH, "a") as report:
                    report.write(alert_msg + "\n")

                suspected_ips.remove(ip)
