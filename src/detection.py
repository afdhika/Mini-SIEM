from collections import defaultdict
import os
import time
import signal
import sys
import json
import uuid

# ======================
# CONFIGURATION
# ======================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "auth.log")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
REPORT_PATH = os.path.join(REPORT_DIR, "incident_report.txt")
BLOCK_THRESHOLD = 70
BLOCKLIST_FILE = os.path.join(REPORT_DIR, "blocked_ips.txt")
THRESHOLD = 3          # failed attempts
TIME_WINDOW = 60       # seconds
JSON_REPORT_PATH = os.path.join(REPORT_DIR, "incident_report.json")

MITRE_MAPPING = {
    "BRUTE_FORCE": {
        "technique_id": "T1110",
        "technique": "Brute Force",
        "tactic": "Credential Access"
    }
}

EVENT_IDS = {
    "FAILED_LOGIN": "EVT-1001",
    "BRUTE_FORCE": "EVT-2001",
    "COMPROMISE": "EVT-3001",
    "IP_BLOCKED": "EVT-4001"
}

os.makedirs(REPORT_DIR, exist_ok=True)

# ======================
# HELPERS
# ======================

def save_json_report(timeline):
    data = []

    for ip, info in timeline.items():
        data.append({
            "ip": ip,
            "start_time": info["start_time"],
            "max_attempts": info["max_attempts"],
            "compromised": info["compromised"],
            "compromise_time": info["compromise_time"],
            "risk_score": info["risk_score"],
            "mitre": MITRE_MAPPING["BRUTE_FORCE"]
        })

    with open(JSON_REPORT_PATH, "w") as f:
        json.dump(data, f, indent=4)

    print(f"[INFO] JSON incident report saved → {JSON_REPORT_PATH}")

def block_ip(ip, reason):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"{timestamp} | {ip} | BLOCKED | {reason}\n"

    with open(BLOCKLIST_FILE, "a") as f:
        f.write(entry)

    print(f"[RESPONSE] IP {ip} has been BLOCKED ({reason})")

def get_severity(attempts):
    if attempts >= 5:
        return "HIGH"
    elif attempts >= 3:
        return "MEDIUM"
    else:
        return "LOW"

def calculate_risk_score(attempts, compromised):
    score = 0

    if attempts >= 3:
        score += 30
    if attempts >= 5:
        score += 20
    if compromised:
        score += 50

    return min(score, 100)

def print_attack_summary(timeline):
    print("\n=== Attack Summary ===\n")

    with open(REPORT_PATH, "a") as report:
        report.write("\n=== Attack Summary ===\n\n")

        for ip, data in timeline.items():
            summary = (
                f"IP Address     : {ip}\n"
                f"Start Time     : {data['start_time']}\n"
                f"Max Attempts   : {data['max_attempts']}\n"
                f"Compromised    : {'YES' if data['compromised'] else 'NO'}\n"
                f"Compromise Time: {data['compromise_time']}\n"
                f"Risk Score     : {data['risk_score']}/100\n"
                "--------------------------------\n"
            )

            print(summary)
            report.write(summary)

def now_str():
    return time.strftime("%H:%M:%S")

# ======================
# INIT REPORT FILE
# ======================
if not os.path.exists(REPORT_PATH):
    with open(REPORT_PATH, "w") as report:
        report.write("=== Incident Report ===\n\n")

print("\n=== Real-time Log Monitoring Started ===")
print("Waiting for new log entries...\n")

# ======================
# RUNTIME STATES (INI PENTING)
# ======================
failed_attempts = defaultdict(list)   # ip -> list[timestamp]
alerted_ips = set()                   # brute force already alerted
suspected_ips = set()                 # waiting for successful login
attack_timeline = {}                  # ip -> timeline metadata
blocked_ips = set()

def handle_exit(sig, frame):
    print_attack_summary(attack_timeline)
    save_json_report(attack_timeline)
    sys.exit(0)

signal.signal(signal.SIGINT, handle_exit)

# ======================
# REAL-TIME MONITORING
# ======================
with open(LOG_FILE, "r") as f:
    f.seek(0, os.SEEK_END)  # lompat ke akhir file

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
        if "Failed password" in line and "from" in line:
            parts = line.split()
            ip = parts[parts.index("from") + 1]

            now = time.time()
            failed_attempts[ip].append(now)

            # cleanup old attempts (rolling window)
            failed_attempts[ip] = [
                t for t in failed_attempts[ip]
                if now - t <= TIME_WINDOW
            ]

            attempt_count = len(failed_attempts[ip])

            # === INIT TIMELINE SAAT FAILED LOGIN PERTAMA ===
            if ip not in attack_timeline:
                attack_timeline[ip] = {
                    "correlation_id": str(uuid.uuid4()),
                    "start_time": now_str(),
                    "max_attempts": 0,
                    "compromised": False,
                    "compromise_time": None,
                    "risk_score": 0,
                }

            print(
                f"[EVENT {EVENT_IDS['FAILED_LOGIN']}] "
                f"Failed login from {ip} | "
                f"Correlation ID: {attack_timeline[ip]['correlation_id']}"
            )
                
            # === UPDATE PEAK ATTEMPTS SETIAP FAILED ===
            attack_timeline[ip]["max_attempts"] = max(
                attack_timeline[ip]["max_attempts"],
                attempt_count
            )

            attack_timeline[ip]["risk_score"] = calculate_risk_score(
                attack_timeline[ip]["max_attempts"],
                attack_timeline[ip]["compromised"]
            )

            # ======================
            # AUTOMATED RESPONSE (SIMULATED FIREWALL)
            # ======================
            if (
                attack_timeline[ip]["risk_score"] >= BLOCK_THRESHOLD
                and ip not in blocked_ips
            ):
                block_ip(ip, "Risk score exceeded threshold")
                blocked_ips.add(ip)

                with open(REPORT_PATH, "a") as report:
                    report.write(
                        f"[RESPONSE] IP {ip} BLOCKED automatically\n"
                        f"Event ID      : {EVENT_IDS['IP_BLOCKED']}\n"
                        f"Correlation ID: {attack_timeline[ip]['correlation_id']}\n"
                        f"Reason     : Risk Score {attack_timeline[ip]['risk_score']}\n\n"
                    )

            # === ALERT BRUTE FORCE ===
            if attempt_count >= THRESHOLD and ip not in alerted_ips:
                severity = get_severity(attempt_count)
                suspected_ips.add(ip)
                mitre = MITRE_MAPPING["BRUTE_FORCE"]

                alert_msg = (
                    f"[ALERT] {severity} brute force detected\n"
                    f"IP            : {ip}\n"
                    f"Attempts      : {attempt_count} within {TIME_WINDOW} seconds\n"
                    f"Start Time    : {attack_timeline[ip]['start_time']}\n"
                    f"MITRE ID      : {mitre['technique_id']}\n"
                    f"Technique     : {mitre['technique']}\n"
                    f"Tactic        : {mitre['tactic']}\n"
                    f"Risk Score    : {attack_timeline[ip]['risk_score']}/100\n"
                    f"Event ID      : {EVENT_IDS['BRUTE_FORCE']}\n"
                    f"Correlation ID: {attack_timeline[ip]['correlation_id']}\n"
                )

                print("\n" + alert_msg)

                with open(REPORT_PATH, "a") as report:
                    report.write(alert_msg + "\n")

                alerted_ips.add(ip)

        # ======================
        # SUCCESSFUL LOGIN AFTER BRUTE FORCE
        # ======================
        if "Accepted password" in line and "from" in line:
            parts = line.split()
            ip = parts[parts.index("from") + 1]

            if ip in suspected_ips:
                mitre = MITRE_MAPPING["BRUTE_FORCE"]

                attack_timeline[ip]["compromised"] = True
                attack_timeline[ip]["compromise_time"] = now_str()
                
                attack_timeline[ip]["risk_score"] = calculate_risk_score(
                    attack_timeline[ip]["max_attempts"],
                    True
                )

                # === AUTO RESPONSE ===
                if attack_timeline[ip]["risk_score"] >= BLOCK_THRESHOLD:
                    block_ip(ip, "Account Compromise Detected")

                alert_msg = (
                    "[CRITICAL] Possible Account Compromise Detected\n"
                    f"IP            : {ip}\n"
                    f"Start Time    : {attack_timeline[ip]['start_time']}\n"
                    f"Peak Attempts : {attack_timeline[ip]['max_attempts']}\n"
                    f"Compromised   : YES\n"
                    f"Compromise At : {attack_timeline[ip]['compromise_time']}\n"
                    f"MITRE ID      : {mitre['technique_id']}\n"
                    f"Technique     : {mitre['technique']} (Successful Login)\n"
                    f"Tactic        : {mitre['tactic']}\n"
                    f"Risk Score    : {attack_timeline[ip]['risk_score']}/100\n"  
                    f"Event ID      : {EVENT_IDS['COMPROMISE']}\n"
                    f"Correlation ID: {attack_timeline[ip]['correlation_id']}\n"

                )

                print("\n" + alert_msg)

                with open(REPORT_PATH, "a") as report:
                    report.write(alert_msg + "\n")

                suspected_ips.remove(ip)
