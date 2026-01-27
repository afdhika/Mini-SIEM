# 🔐 Mini SIEM - SSH Attack Detection System (Educational)

A **real-time log monitoring and incident response system** built with Python to detect, correlate, and respond to SSH-based attacks such as **brute force attempts** and **account compromise**.

> **⚠️ IMPORTANT**: This is an **educational simulation** designed for portfolio purposes and learning. For production deployment, see [Production Deployment Guide](docs/production-deployment.md).

---

## 🚀 Key Features (Simulation Mode)

* ✅ Real-time monitoring of simulated `auth.log`
* ✅ Automatic detection of SSH brute force attacks
* ✅ Attack correlation using **Correlation ID**
* ✅ Risk scoring (0–100) per attacking IP
* ✅ **Simulated** automated response (IP blocking)
* ✅ Detection of successful login after brute force (possible compromise)
* ✅ MITRE ATT&CK mapping (T1110 – Brute Force)
* ✅ Human-readable incident report (`.txt`)
* ✅ Machine-readable incident report (`.json`)
* ✅ GeoIP enrichment with threat assessment

> **📋 Simulation vs Production**: In simulation mode, IP blocking only writes to `blocked_ips.txt`. Production mode integrates with real firewall systems.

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

### 🎮 Simulation Mode (Default)

Perfect for learning, testing, and portfolio demonstration.

**Requirements:**
* Python 3.8+
* Windows/Linux/macOS

**Steps:**
```bash
cd src
# Terminal 1: Start detection engine
python detection.py

# Terminal 2: Generate attack logs
python log_generator.py
```

### 🚀 Production Mode

For real Linux server deployment with actual log monitoring.

> **📖 See [Production Deployment Guide](docs/production-deployment.md) for complete setup instructions**

**Quick Overview:**
- Monitor `/var/log/auth.log` on Linux servers
- Real firewall integration (iptables/ufw)
- Systemd service configuration
- Multi-server support

---

## 📚 Documentation

**Essential Reading:**
- 📖 [Production Deployment Guide](docs/production-deployment.md) - Deploy on real Linux servers
- 🎯 [Attack Simulation](docs/attack-simulation.md) - Understanding attack patterns
- 🔗 [Event Correlation](docs/event-correlation.md) - How events are linked
- 📊 [Risk Scoring](docs/risk-scoring.md) - Threat assessment logic
- 🔄 [Incident Lifecycle](docs/incident-lifecycle.md) - From detection to response

---

---

## 🧪 Testing & Simulation

### Log Simulation (Built-in)

The system includes a log generator that creates realistic SSH attack patterns:

```bash
cd src
python log_generator.py
```

### Manual Log Injection

You can also simulate attacks manually:

```bash
echo "Failed password for invalid user admin from 192.168.1.10 port 22 ssh2" >> logs/auth.log
echo "Accepted password for root from 192.168.1.10 port 22 ssh2" >> logs/auth.log
```

### Sample Attack Scenarios

1. **Brute Force Attack**: 3+ failed attempts within 60 seconds
2. **Account Compromise**: Successful login after brute force
3. **High-Risk IP**: Attacks from suspicious countries/ISPs

---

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

### Simulation Mode
- IP blocking writes to `blocked_ips.txt`
- No actual network impact
- Safe for testing environments

### Production Mode
- Real firewall integration (iptables/ufw)
- Actual IP blocking
- Network-level protection

---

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

### Technical Skills
* **Cybersecurity Monitoring** - Real-time threat detection
* **SOC Tier 1 Incident Handling** - Alert triage and response
* **Log Analysis** - SSH authentication logs parsing
* **Python Security Automation** - Automated threat response
* **Incident Correlation** - Multi-event attack linking
* **MITRE ATT&CK Framework** - Industry-standard threat classification
* **Risk Assessment** - Quantitative threat scoring
* **Blue Team Fundamentals** - Defensive security operations

### Portfolio Value
* **Production-Ready Code** - Clean, documented, scalable
* **Security Best Practices** - Proper error handling, logging
* **Industry Standards** - MITRE mapping, correlation IDs
* **Educational Design** - Clear simulation vs production separation

---

---

## 📌 Deployment Options

| Mode | Use Case | Setup Time | Risk Level |
|------|----------|------------|------------|
| **Simulation** | Learning, Portfolio, Testing | 5 minutes | None |
| **Production** | Real Server Protection | 30 minutes | Medium |

### 🎓 Educational Use (Recommended)
Start with simulation mode to understand:
- Log analysis patterns
- Attack detection logic
- Incident correlation
- MITRE ATT&CK framework

### 🏢 Production Deployment
When ready for real-world use:
1. Follow [Production Deployment Guide](docs/production-deployment.md)
2. Test in staging environment
3. Deploy to production servers
4. Monitor system performance

---

---

## 👤 Author

**Afdhika (Dhika)**
Cybersecurity & IT Enthusiast

> 🎓 **Educational Project**: This Mini SIEM is designed for learning and portfolio development. For production use, ensure proper testing and follow security best practices.

> ⚡ **Quick Start**: Run `python detection.py` and `python log_generator.py` in separate terminals to see it in action!

---

## 📞 Support & Contributing

- 🐛 **Issues**: Report bugs or request features via GitHub Issues
- 💡 **Suggestions**: Welcome improvements and ideas
- 📚 **Documentation**: Help improve guides and tutorials
- 🔒 **Security**: Security concerns should be reported privately

**Happy Learning & Happy Securing! 🛡️**
