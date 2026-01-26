# 🔐 Real-Time SSH Attack Detection & Incident Response System

A **real-time log monitoring and incident response system** built with Python to detect, correlate, and respond to SSH-based attacks such as **brute force attempts** and **account compromise**.

This project is designed as a **security-focused portfolio** showcasing practical skills for roles like **SOC Analyst (Tier 1)**, **Junior Cybersecurity Analyst**, **IT Security**, and **Blue Team** positions.

---

## 🚀 Key Features

* ✅ Real-time monitoring of `auth.log`
* ✅ Automatic detection of SSH brute force attacks
* ✅ Attack correlation using **Correlation ID**
* ✅ Risk scoring (0–100) per attacking IP
* ✅ Automated response (IP blocking simulation)
* ✅ Detection of successful login after brute force (possible compromise)
* ✅ MITRE ATT&CK mapping (T1110 – Brute Force)
* ✅ Human-readable incident report (`.txt`)
* ✅ Machine-readable incident report (`.json`)

---

## 🧠 Attack Detection Logic

| Event        | Description                              |
| ------------ | ---------------------------------------- |
| Failed Login | Detected from SSH `Failed password` logs |
| Brute Force  | ≥ 3 failed attempts within 60 seconds    |
| Compromise   | Successful login after brute force       |
| Auto Block   | Risk score ≥ 70                          |

---

## 🧩 MITRE ATT&CK Mapping

| Technique ID | Technique   | Tactic            |
| ------------ | ----------- | ----------------- |
| T1110        | Brute Force | Credential Access |

---

## 📁 Project Structure

```
project-root/
│
├── docs/
│   ├── attack-simulation.md
│   ├── event-correlation.md
│   ├── incident-lifecycle.md
│   └── risk-scoring.md
│
├── logs/
│   └── auth.log
│
├── reports/
│   ├── incident_report.txt
│   ├── incident_report.json
│   └── blocked_ips.txt
│
├── src/
│   ├── detection.py
│   ├── log_generator.py
│   └── log_parser.py
└── README.md
└── .gitignore
```

---

## ▶️ How to Run

### 1️⃣ Requirements

* Python 3.8+
* Linux / WSL / macOS (or Windows with simulated logs)

### 2️⃣ Start Monitoring

```bash
cd src
python detection.py
```
How to run in Windowns (Simulation)

```bash
cd src
python detection.py
python log_generator.py
```

The system will wait for new log entries in `logs/auth.log`.

---

## Documentation
Detailed documentation available in the `docs/` directory:
- Incident Lifecycle
- Event Correlation
- Risk Scoring
- Attack Simulation

---

## 🧪 Log Simulation (Testing)

You can simulate SSH attacks by appending logs manually or via a log generator:

```bash
echo "Failed password for invalid user admin from 192.168.1.10 port 22 ssh2" >> logs/auth.log
```

---

## 📊 Sample Detection Output

```
[ALERT] HIGH brute force detected
IP            : 192.168.1.10
Attempts      : 6 within 60 seconds
MITRE ID      : T1110
Risk Score    : 70/100
Correlation ID: 3f1a9b9c-xxxx-xxxx
```

---

## 🛡️ Automated Response

When risk score exceeds threshold:

* IP is automatically **blocked** (simulated)
* Entry added to `blocked_ips.txt`
* Incident recorded with Event ID

---

## 📄 Generated Reports

### 📘 Incident Report (Text)

* Timeline per IP
* Peak attempts
* Compromise status
* Risk score

### 📕 Incident Report (JSON)

* Structured for SIEM ingestion
* Includes MITRE mapping

---

## 🎯 Skills Demonstrated (ATS Friendly)

* Cybersecurity Monitoring
* SOC Tier 1 Incident Handling
* Log Analysis (SSH)
* Python Security Automation
* Incident Correlation
* MITRE ATT&CK Framework
* Risk Assessment
* Blue Team Fundamentals

---

## 📌 Future Improvements

* [ ] Multiple attack types (Port Scan, Password Spray)
* [ ] GeoIP enrichment
* [ ] Dashboard (Grafana / Web UI)
* [ ] SIEM integration
* [ ] Real firewall integration (iptables)

---

## 👤 Author

**Afdhika (Dhika)**
Cybersecurity & IT Enthusiast

> This project is for educational and portfolio purposes.
